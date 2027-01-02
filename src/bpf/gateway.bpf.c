#include "abi.h"
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/limits.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>

char engwiz_license[] SEC("license") = "GPL";
const volatile struct engwiz_config engwiz_cfg SEC(".rodata.cfg");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} engwiz_events SEC(".maps");

#define ENGWIZ_MAP(kind, count, key_t, value_t) \
    __uint(type, BPF_MAP_TYPE_##kind);          \
    __uint(max_entries, count);                 \
    __type(key, key_t);                         \
    __type(value, value_t)

#define ENGWIZ_LAZY_MAP(kind, count, key_t, value_t) \
    ENGWIZ_MAP(kind, count, key_t, value_t);          \
    __uint(map_flags, BPF_F_NO_PREALLOC)

// Key/value budgets exclude kernel bookkeeping.
#define ENGWIZ_FLOW_CAPACITY (64 * 1024)
#define ENGWIZ_AUX_FLOW_CAPACITY (8 * 1024)
#define ENGWIZ_LOCAL_CAPACITY (32 * 1024 / (sizeof(struct engwiz_address) + sizeof(__u8)))
#define ENGWIZ_UDP_STREAM_IDLE_NS (120ULL * 1000000000)
#define ENGWIZ_UDP_IDLE_NS (30ULL * 1000000000) // Linux's default unreplied UDP timeout.

struct { ENGWIZ_LAZY_MAP(HASH, 1, __u32, struct engwiz_iface); } engwiz_ifaces SEC(".maps");
struct { ENGWIZ_MAP(SOCKMAP, 4, __u32, __u64); } engwiz_sockets SEC(".maps");
struct { ENGWIZ_MAP(LRU_HASH, ENGWIZ_FLOW_CAPACITY, struct engwiz_flow, struct engwiz_path); } engwiz_paths SEC(".maps");
struct { ENGWIZ_MAP(LRU_HASH, ENGWIZ_FLOW_CAPACITY, struct engwiz_flow, struct engwiz_cached_route); } engwiz_routes SEC(".maps");
// Live multi-LAN sessions retain their ingress even if both LRUs are evicted.
struct { ENGWIZ_LAZY_MAP(HASH, ENGWIZ_FLOW_CAPACITY, struct engwiz_flow, __u32); } engwiz_owners SEC(".maps");
struct { ENGWIZ_MAP(LRU_HASH, ENGWIZ_FLOW_CAPACITY, struct engwiz_flow, __u64); } engwiz_udp SEC(".maps");
struct { ENGWIZ_MAP(LRU_HASH, ENGWIZ_AUX_FLOW_CAPACITY, struct engwiz_udp_endpoint, struct engwiz_udp_return); } engwiz_udp_return SEC(".maps");
// Only live EIF sessions own pins. Neither route nor path LRU eviction can change their exit.
struct { ENGWIZ_LAZY_MAP(HASH, ENGWIZ_AUX_FLOW_CAPACITY, struct engwiz_flow, __u32); } engwiz_inbound SEC(".maps");
struct { ENGWIZ_MAP(LRU_HASH, ENGWIZ_AUX_FLOW_CAPACITY, struct engwiz_flow, __be32); } engwiz_syn SEC(".maps");
struct { ENGWIZ_MAP(ARRAY, ENGWIZ_WORDS * 64, __u32, struct engwiz_route); } engwiz_actions SEC(".maps");
struct {
    ENGWIZ_LAZY_MAP(HASH, 1, struct engwiz_service, struct engwiz_service_rules);
} engwiz_services SEC(".maps");
struct {
    ENGWIZ_LAZY_MAP(HASH, 1, struct engwiz_hijack_key, __u8);
} engwiz_hijack SEC(".maps");
struct {
    ENGWIZ_LAZY_MAP(HASH, ENGWIZ_LOCAL_CAPACITY, struct engwiz_address, __u8);
} engwiz_local SEC(".maps");
struct {
    ENGWIZ_LAZY_MAP(HASH, ENGWIZ_DOMAIN_CAPACITY, struct engwiz_address, struct engwiz_projection);
} engwiz_domains SEC(".maps");
struct {
    ENGWIZ_LAZY_MAP(LPM_TRIE, 1, struct engwiz_cidr4, struct engwiz_projection);
} engwiz_v4 SEC(".maps");
struct {
    ENGWIZ_LAZY_MAP(LPM_TRIE, 1, struct engwiz_cidr6, struct engwiz_projection);
} engwiz_v6 SEC(".maps");

struct {
    ENGWIZ_LAZY_MAP(SK_STORAGE, 0, __u32, struct engwiz_process_name);
} engwiz_sk_process SEC(".maps");
struct {
    ENGWIZ_LAZY_MAP(HASH, 1, struct engwiz_process_name, struct engwiz_projection);
} engwiz_processes SEC(".maps");
struct {
    ENGWIZ_MAP(LRU_HASH, ENGWIZ_AUX_FLOW_CAPACITY, struct engwiz_flow, struct engwiz_process_name);
} engwiz_flow_process SEC(".maps");

struct mm_struct {
    unsigned long arg_start;
} __attribute__((preserve_access_index));

struct task_struct {
    struct mm_struct *mm;
    struct task_struct *group_leader;
    char comm[16];
} __attribute__((preserve_access_index));

// argv[0] may be much longer than a path. Bound capture work per socket.
#define ENGWIZ_ARG_STEP 256
#define ENGWIZ_ARG_SIZE (ENGWIZ_ARG_STEP + ENGWIZ_PROCESS_MAX + 2)

struct engwiz_argv {
    // Keep a full basename and its preceding slash across the forced NUL.
    __u8 arg[ENGWIZ_ARG_SIZE];
    const char *start;
    __s32 n;
    __u32 base;
};

static long engwiz_next_arg_chunk(__u32 i, struct engwiz_argv *ctx)
{
    ctx->start += ENGWIZ_ARG_STEP;
    if (i == PATH_MAX / ENGWIZ_ARG_STEP - 2) {
        // One extra byte distinguishes a fitting NUL from a truncated last chunk.
        ctx->n = bpf_probe_read_user_str(ctx->arg, ENGWIZ_ARG_STEP + 1, ctx->start);
        if (ctx->n > ENGWIZ_ARG_STEP)
            ctx->n = 0;
        return 1;
    }
    ctx->n = bpf_probe_read_user_str(ctx->arg, sizeof(ctx->arg), ctx->start);
    return ctx->n != sizeof(ctx->arg);
}

static long engwiz_basename(__u32 i, struct engwiz_argv *ctx)
{
    __u32 pos = ctx->n - 2 - i;
    if (pos >= sizeof(ctx->arg))
        return 1;
    if (ctx->arg[pos] != '/')
        return 0;
    ctx->base = pos + 1;
    return 1;
}

static __always_inline int engwiz_tag_process(struct bpf_sock *sk)
{
    if (!sk || bpf_sk_storage_get(&engwiz_sk_process, sk, NULL, 0))
        return 1;

    struct task_struct *task = bpf_get_current_task_btf();
    struct engwiz_argv ctx = { .start = (const char *)BPF_CORE_READ(task, mm, arg_start) };
    ctx.n = bpf_probe_read_user_str(ctx.arg, sizeof(ctx.arg), ctx.start);
    if (ctx.n == sizeof(ctx.arg))
        bpf_loop(PATH_MAX / ENGWIZ_ARG_STEP - 1, engwiz_next_arg_chunk, &ctx, 0);
    int n = ctx.n;
    struct engwiz_process_name name = {};
    if (n > 1 && n < ENGWIZ_ARG_SIZE) {
        bpf_loop(ENGWIZ_PROCESS_MAX + 1, engwiz_basename, &ctx, 0);
        __u32 base = ctx.base;
        __u32 len = n - 1 - base;
        if (len && len <= ENGWIZ_PROCESS_MAX)
            bpf_probe_read_user(name.bytes, len, ctx.start + base);
    }
    if (!name.bytes[0]) {
        struct task_struct *leader = BPF_CORE_READ(task, group_leader);
        if (bpf_core_read_str(name.bytes, sizeof(leader->comm), &leader->comm) <= 1)
            bpf_get_current_comm(name.bytes, sizeof(leader->comm));
    }
    if (name.bytes[0])
        bpf_sk_storage_get(&engwiz_sk_process, sk, &name, BPF_SK_STORAGE_GET_F_CREATE);
    return 1;
}

SEC("cgroup/sock_create")
int proc_create(struct bpf_sock *sk)
{
    return engwiz_tag_process(sk);
}

SEC("cgroup/connect4")
int proc_connect4(struct bpf_sock_addr *ctx)
{
    return engwiz_tag_process(ctx->sk);
}

SEC("cgroup/connect6")
int proc_connect6(struct bpf_sock_addr *ctx)
{
    return engwiz_tag_process(ctx->sk);
}

SEC("cgroup/sendmsg4")
int proc_sendmsg4(struct bpf_sock_addr *ctx)
{
    return engwiz_tag_process(ctx->sk);
}

SEC("cgroup/sendmsg6")
int proc_sendmsg6(struct bpf_sock_addr *ctx)
{
    return engwiz_tag_process(ctx->sk);
}

struct engwiz_packet {
    struct engwiz_flow flow;
    __be32 seq;
    __u8 syn;
};

enum engwiz_parse_result {
    ENGWIZ_PARSED,
    ENGWIZ_FIRST_UDP_FRAGMENT,
    ENGWIZ_UNRELATED,
    ENGWIZ_UNSUPPORTED,
    ENGWIZ_MALFORMED,
};

static __always_inline int engwiz_extension(__u8 next)
{
    return next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
           next == IPPROTO_DSTOPTS || next == IPPROTO_AH || next == IPPROTO_FRAGMENT;
}

// Only a GSO skb may omit a length that exceeds the 16-bit field.
static __always_inline __u32 engwiz_length(struct __sk_buff *skb, __be16 field, __u32 available)
{
    return !field && skb->gso_size ? available : bpf_ntohs(field);
}

// Only the first fragment carries ports. The UDP length describes the full datagram.
static __always_inline enum engwiz_parse_result
engwiz_first_udp(struct __sk_buff *skb, struct engwiz_flow *flow, __u32 offset, __u32 end)
{
    struct udphdr udp;
    if (end > skb->len || offset + sizeof(udp) > end || (end - offset) % 8 ||
        bpf_skb_load_bytes(skb, offset, &udp, sizeof(udp)) || bpf_ntohs(udp.len) <= end - offset)
        return ENGWIZ_UNSUPPORTED;
    flow->protocol = IPPROTO_UDP;
    flow->sport = udp.source;
    flow->dport = udp.dest;
    return ENGWIZ_FIRST_UDP_FRAGMENT;
}

static __always_inline enum engwiz_parse_result
engwiz_parse(struct __sk_buff *skb, int ethernet, struct engwiz_packet *pkt, int udp_only)
{
    __u32 offset = ethernet ? ETH_HLEN : 0;
    __u32 end;
    struct engwiz_flow *flow = &pkt->flow;
    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;
        if (bpf_skb_load_bytes(skb, offset, &ip, sizeof(ip)) || ip.version != 4 || ip.ihl < 5)
            return ENGWIZ_MALFORMED;
        flow->version = 4;
        flow->protocol = ip.protocol;
        __builtin_memcpy(&flow->src, &ip.saddr, 4);
        __builtin_memcpy(&flow->dst, &ip.daddr, 4);
        end = offset + engwiz_length(skb, ip.tot_len, skb->len - offset);
        offset += ip.ihl * 4;
        if (ip.protocol != IPPROTO_TCP && ip.protocol != IPPROTO_UDP)
            return ENGWIZ_UNRELATED;
        if (ip.protocol == IPPROTO_UDP && (ip.frag_off & bpf_htons(0x3fff)) == bpf_htons(0x2000))
            return engwiz_first_udp(skb, flow, offset, end);
        if (ip.frag_off & bpf_htons(0x3fff))
            return ENGWIZ_UNSUPPORTED;
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr ip;
        if (bpf_skb_load_bytes(skb, offset, &ip, sizeof(ip)) || ip.version != 6)
            return ENGWIZ_MALFORMED;
        flow->version = 6;
        flow->protocol = ip.nexthdr;
        __builtin_memcpy(&flow->src, &ip.saddr, 16);
        __builtin_memcpy(&flow->dst, &ip.daddr, 16);
        offset += sizeof(ip);
        end = offset + engwiz_length(skb, ip.payload_len, skb->len - offset);
        // Bound verifier work even for repeated headers outside the RFC 8200 order.
        for (int i = 0; i < 8 && engwiz_extension(flow->protocol); i++) {
            __u8 ext[4];
            if (bpf_skb_load_bytes(skb, offset, ext, sizeof(ext)))
                return ENGWIZ_MALFORMED;
            if (flow->protocol == IPPROTO_FRAGMENT) {
                if (offset + 8 > end || end > skb->len)
                    return ENGWIZ_MALFORMED;
                if (ext[0] == IPPROTO_UDP && !ext[2] && (ext[3] & 0xf9) == 1)
                    return engwiz_first_udp(skb, flow, offset + 8, end);
                if (ext[2] || (ext[3] & 0xf9)) {
                    if (ext[0] != IPPROTO_TCP && ext[0] != IPPROTO_UDP && !engwiz_extension(ext[0]))
                        return ENGWIZ_UNRELATED;
                    flow->protocol = ext[0];
                    return ENGWIZ_UNSUPPORTED;
                }
                offset += 8;
            } else if (flow->protocol == IPPROTO_AH) {
                offset += (ext[1] + 2) * 4;
            } else {
                offset += (ext[1] + 1) * 8;
            }
            flow->protocol = ext[0];
            if (offset > end)
                return ENGWIZ_MALFORMED;
        }
        if (engwiz_extension(flow->protocol))
            return ENGWIZ_UNSUPPORTED;
    } else {
        return ENGWIZ_UNRELATED;
    }

    if (end > skb->len || offset > end)
        return ENGWIZ_MALFORMED;
    if (!udp_only && flow->protocol == IPPROTO_TCP) {
        struct tcphdr tcp;
        if (bpf_skb_load_bytes(skb, offset, &tcp, sizeof(tcp)) ||
            tcp.doff < 5 || offset + tcp.doff * 4 > end)
            return ENGWIZ_MALFORMED;
        pkt->syn = tcp.syn && !tcp.ack;
        pkt->seq = tcp.seq;
        flow->sport = tcp.source;
        flow->dport = tcp.dest;
    } else if (flow->protocol == IPPROTO_UDP) {
        struct udphdr udp;
        if (bpf_skb_load_bytes(skb, offset, &udp, sizeof(udp)))
            return ENGWIZ_MALFORMED;
        __u32 length = engwiz_length(skb, udp.len, end - offset);
        if (length < sizeof(udp) || length > end - offset)
            return ENGWIZ_MALFORMED;
        flow->sport = udp.source;
        flow->dport = udp.dest;
    } else {
        return ENGWIZ_UNRELATED;
    }
    return ENGWIZ_PARSED;
}

static __always_inline struct engwiz_flow engwiz_reverse(const struct engwiz_flow *flow)
{
    return (struct engwiz_flow){
        .src = flow->dst, .dst = flow->src,
        .sport = flow->dport, .dport = flow->sport,
        .version = flow->version, .protocol = flow->protocol,
    };
}

static __always_inline int engwiz_special(const struct engwiz_flow *flow)
{
    const __u8 *ip = flow->dst.bytes;
    if (flow->version == 4)
        return !ip[0] || ip[0] == 127 || ip[0] >= 224 ||
               (ip[0] == 169 && ip[1] == 254);
    __u8 high = 0;
#pragma unroll
    for (int i = 0; i < 15; i++)
        high |= ip[i];
    return ip[0] == 0xff ||
           (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) ||
           !high;
}

static __always_inline void engwiz_merge(struct engwiz_bitmap *bits, const struct engwiz_bitmap *other)
{
#pragma unroll
    for (int i = 0; i < ENGWIZ_WORDS; i++)
        bits->words[i] |= other->words[i];
}

static __always_inline void engwiz_service_hits(struct engwiz_service_rules *rules,
                                                const struct engwiz_service *key)
{
    const struct engwiz_service_rules *service = bpf_map_lookup_elem(&engwiz_services, key);
    if (!service)
        return;
    engwiz_merge(&rules->bits, &service->bits);
    if (service->protocol_slot < rules->protocol_slot)
        rules->protocol_slot = service->protocol_slot;
    if (service->domain_slot < rules->domain_slot)
        rules->domain_slot = service->domain_slot;
}

static __always_inline int engwiz_dns_match(const struct engwiz_flow *flow)
{
    if (flow->version == engwiz_cfg.dns_upstream.version) {
        __u8 diff = 0;
#pragma unroll
        for (int i = 0; i < 16; i++)
            diff |= flow->src.bytes[i] ^ engwiz_cfg.dns_upstream.ip.bytes[i];
        if (!diff)
            return 0;
    }
    struct engwiz_hijack_key key = {
        .ip = flow->dst, .port = flow->dport, .version = flow->version, .protocol = flow->protocol,
    };
    if (bpf_map_lookup_elem(&engwiz_hijack, &key))
        return 1;
    // Version zero is "any", distinct from either family's unspecified address.
    key.version = 0;
    __builtin_memset(&key.ip, 0, sizeof(key.ip));
    return bpf_map_lookup_elem(&engwiz_hijack, &key) != NULL;
}

static __always_inline struct engwiz_route engwiz_classify(const struct engwiz_flow *flow,
                                                           const struct engwiz_address *dst,
                                                           const struct engwiz_process_name *process)
{
    if (engwiz_cfg.hijack && engwiz_dns_match(flow))
        return (struct engwiz_route){ .action = ENGWIZ_DNS };
    struct engwiz_service_rules rules = {
        .protocol_slot = ENGWIZ_NO_CONFLICT, .domain_slot = ENGWIZ_NO_CONFLICT,
    };
    struct engwiz_service key = { .port = bpf_ntohs(flow->dport), .protocol = flow->protocol };
    engwiz_service_hits(&rules, &key);
    key.port = 0;
    engwiz_service_hits(&rules, &key);

    const struct engwiz_projection *ip;
    if (flow->version == 4) {
        struct engwiz_cidr4 cidr = { .prefix = 32 };
        __builtin_memcpy(cidr.bytes, &flow->dst, 4);
        ip = bpf_map_lookup_elem(&engwiz_v4, &cidr);
    } else {
        struct engwiz_cidr6 cidr = { .prefix = 128 };
        __builtin_memcpy(cidr.bytes, &flow->dst, 16);
        ip = bpf_map_lookup_elem(&engwiz_v6, &cidr);
    }
    if (ip)
        engwiz_merge(&rules.bits, &ip->bits);
    const struct engwiz_projection *domain = bpf_map_lookup_elem(&engwiz_domains, dst);
    int skip = (ip && ip->skip) || (domain && domain->skip);
    if (process) {
        const struct engwiz_projection *hits = bpf_map_lookup_elem(&engwiz_processes, process);
        if (hits) {
            engwiz_merge(&rules.bits, &hits->bits);
            skip |= hits->skip;
        }
    }
    __u32 pending = skip ? ENGWIZ_NO_CONFLICT : rules.protocol_slot;
    int resolve = !skip && rules.domain_slot < ENGWIZ_NO_CONFLICT;
    if (domain && (!resolve || domain->conflict_slot == ENGWIZ_NO_CONFLICT)) {
        engwiz_merge(&rules.bits, &domain->bits);
    } else if (resolve) {
        __u32 slot = domain ? domain->conflict_slot : rules.domain_slot;
        if (slot < pending)
            pending = slot;
    }

#pragma unroll
    for (int i = 0; i < ENGWIZ_WORDS; i++) {
        if (!rules.bits.words[i])
            continue;
        __u32 index = 64 * i + __builtin_ctzll(rules.bits.words[i]);
        // A definite hit at the same coalesced slot already has the same action.
        if (pending < index)
            return (struct engwiz_route){ .action = ENGWIZ_PROXY };
        const struct engwiz_route *route = bpf_map_lookup_elem(&engwiz_actions, &index);
        if (route)
            return *route;
    }
    if (pending < ENGWIZ_NO_CONFLICT)
        return (struct engwiz_route){ .action = ENGWIZ_PROXY };
    return engwiz_cfg.fallback;
}

static __always_inline int engwiz_udp_recent(__u64 now, __u64 seen)
{
    // Another CPU can publish a newer timestamp after we sampled now.
    return now < seen + ENGWIZ_UDP_IDLE_NS;
}

static __always_inline int engwiz_udp_reply(const struct engwiz_flow *flow, int observing)
{
    struct engwiz_flow reverse = engwiz_reverse(flow);
    // A late direct or redirected reply must not become a new inbound initiator.
    if (observing && (bpf_map_lookup_elem(&engwiz_routes, &reverse) ||
                      bpf_map_lookup_elem(&engwiz_paths, &reverse)))
        return 1;
    __u64 now = bpf_ktime_get_ns();
    __u64 *seen = bpf_map_lookup_elem(&engwiz_udp, &reverse);
    if (seen && engwiz_udp_recent(now, *seen))
        return 1;
    if (!observing && engwiz_cfg.multi_lan) {
        const struct engwiz_cached_route *request = bpf_map_lookup_elem(&engwiz_routes, &reverse);
        if (request && request->ifindex && request->route.action == ENGWIZ_DIRECT &&
            engwiz_udp_recent(now, request->seen_ns)) {
            // Preserve the request timestamp: replies cannot extend the direction lifetime.
            __u64 sent = request->seen_ns;
            bpf_map_update_elem(&engwiz_udp, &reverse, &sent, BPF_NOEXIST);
            return 1;
        }
    }
    bpf_map_update_elem(&engwiz_udp, flow, &now, BPF_ANY);
    return 0;
}

static __always_inline int engwiz_observe(struct __sk_buff *skb, int ethernet)
{
    struct engwiz_packet pkt = {};
    enum engwiz_parse_result result = engwiz_parse(skb, ethernet, &pkt, 1);
    if (result == ENGWIZ_PARSED || result == ENGWIZ_FIRST_UDP_FRAGMENT)
        engwiz_udp_reply(&pkt.flow, 1);
    return TCX_NEXT;
}

// A live peer socket, not an evictable userspace result, owns an established flow.
static __always_inline struct bpf_sock *engwiz_lookup_socket(struct __sk_buff *skb, const struct engwiz_flow *flow, int local)
{
    struct bpf_sock_tuple tuple = {};
    struct bpf_sock *sk;
    if (flow->version == 4) {
        __builtin_memcpy(&tuple.ipv4.saddr, &flow->src, 4);
        __builtin_memcpy(&tuple.ipv4.daddr, &flow->dst, 4);
        tuple.ipv4.sport = flow->sport;
        tuple.ipv4.dport = flow->dport;
        if (local && flow->protocol == IPPROTO_UDP)
            return bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        sk = local ? bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0)
                   : bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), engwiz_cfg.peer_nsid, 0);
    } else {
        __builtin_memcpy(tuple.ipv6.saddr, &flow->src, 16);
        __builtin_memcpy(tuple.ipv6.daddr, &flow->dst, 16);
        tuple.ipv6.sport = flow->sport;
        tuple.ipv6.dport = flow->dport;
        if (local && flow->protocol == IPPROTO_UDP)
            return bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
        sk = local ? bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0)
                   : bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv6), engwiz_cfg.peer_nsid, 0);
    }
    return sk;
}

// Invoked only via BPF_PROG_RUN, never attached. Recover the initiating
// socket's tag when the old policy had no per-flow process map.
SEC("tc")
int engwiz_process_lookup(struct __sk_buff *skb)
{
    struct engwiz_flow flow;
    if (bpf_skb_load_bytes(skb, ETH_HLEN, &flow, sizeof(flow)))
        return 0;
    struct engwiz_flow reverse = engwiz_reverse(&flow);
    struct bpf_sock *sk = engwiz_lookup_socket(skb, &reverse, 1);
    if (!sk)
        return 0;
    const struct engwiz_process_name *name = bpf_sk_storage_get(&engwiz_sk_process, sk, NULL, 0);
    int found = name && !bpf_skb_store_bytes(skb, ETH_HLEN, name, sizeof(*name), 0);
    bpf_sk_release(sk);
    return found;
}

static __always_inline int engwiz_peer_tcp(struct __sk_buff *skb, const struct engwiz_flow *flow, int local)
{
    struct bpf_sock *sk = engwiz_lookup_socket(skb, flow, 0);
    if (!sk)
        return 0;
    int connected = sk->state != BPF_TCP_LISTEN && (!local || sk->state != BPF_TCP_TIME_WAIT);
    bpf_sk_release(sk);
    return connected;
}

static __always_inline void engwiz_event(const struct engwiz_flow *flow, __u32 ifindex,
                                          __u8 kind, __u8 reason, const struct engwiz_process_name *process)
{
    struct engwiz_event *event = bpf_ringbuf_reserve(&engwiz_events, sizeof(*event), 0);
    if (!event)
        return;
    event->flow = *flow;
    event->ifindex = ifindex;
    event->kind = kind;
    event->reason = reason;
    event->reserved = 0;
    if (process)
        event->process = *process;
    else
        __builtin_memset(&event->process, 0, sizeof(event->process));
    bpf_ringbuf_submit(event, 0);
}

static __always_inline int engwiz_drop(const struct engwiz_flow *flow, __u32 ifindex, __u8 reason)
{
    if (engwiz_cfg.trace)
        engwiz_event(flow, ifindex, ENGWIZ_DROP, reason, NULL);
    return TCX_DROP;
}

static __always_inline const struct engwiz_process_name *engwiz_socket_process(struct __sk_buff *skb)
{
    struct bpf_sock *sk = skb->sk;
    if (sk)
        sk = bpf_sk_fullsock(sk);
    return sk ? bpf_sk_storage_get(&engwiz_sk_process, sk, NULL, 0) : NULL;
}

static __always_inline int engwiz_first_decision(const struct engwiz_packet *pkt, __u32 index, __u64 now, __u32 action)
{
    const struct engwiz_flow *flow = &pkt->flow;
    if (flow->protocol == IPPROTO_UDP) {
        const struct engwiz_cached_route *prior = bpf_map_lookup_elem(&engwiz_routes, flow);
        return !prior || prior->ifindex != index || prior->route.action != action ||
               !engwiz_udp_recent(now, prior->seen_ns);
    }
    // Retransmissions keep the initial sequence number; a reused tuple need not.
    const __be32 *seq = bpf_map_lookup_elem(&engwiz_syn, flow);
    if (seq && *seq == pkt->seq)
        return 0;
    bpf_map_update_elem(&engwiz_syn, flow, &pkt->seq, BPF_ANY);
    return 1;
}

static __always_inline struct engwiz_udp_endpoint engwiz_endpoint(const struct engwiz_flow *flow)
{
    return (struct engwiz_udp_endpoint){ .src = flow->src, .sport = flow->sport, .version = flow->version };
}

static __always_inline void engwiz_remember_udp(const struct engwiz_flow *flow, const struct engwiz_path *path)
{
    struct engwiz_udp_endpoint key = engwiz_endpoint(flow);
    struct engwiz_udp_return entry = {
        .ifindex = path->ifindex, .local = path->local, .ethernet = path->ethernet, .seen_ns = path->seen_ns,
    };
    __builtin_memcpy(entry.src, path->src, ETH_ALEN);
    __builtin_memcpy(entry.dst, path->dst, ETH_ALEN);
    if (engwiz_cfg.multi_lan) {
        struct engwiz_udp_return *old = bpf_map_lookup_elem(&engwiz_udp_return, &key);
        if (!old) {
            if (!bpf_map_update_elem(&engwiz_udp_return, &key, &entry, BPF_NOEXIST))
                return;
            old = bpf_map_lookup_elem(&engwiz_udp_return, &key);
            if (!old)
                return;
        }
        if (path->seen_ns < old->seen_ns + ENGWIZ_UDP_STREAM_IDLE_NS) {
            // A concurrent refresh on the original LAN must not clear ambiguity.
            if (old->ifindex != path->ifindex || old->local != path->local) {
                old->ambiguous = 1;
            } else {
                old->ethernet = path->ethernet;
                __builtin_memcpy(old->src, path->src, ETH_ALEN);
                __builtin_memcpy(old->dst, path->dst, ETH_ALEN);
            }
            old->seen_ns = path->seen_ns;
            return;
        }
    }
    bpf_map_update_elem(&engwiz_udp_return, &key, &entry, BPF_ANY);
}

static __always_inline int engwiz_route_packet(struct __sk_buff *skb, int local, const struct engwiz_iface *iface)
{
    int ethernet = iface->ethernet;
    struct engwiz_packet pkt = {};
    struct engwiz_flow *flow = &pkt.flow;
    if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST)
        return TCX_NEXT;
    enum engwiz_parse_result result = engwiz_parse(skb, ethernet, &pkt, 0);
    if (result == ENGWIZ_UNRELATED)
        return TCX_NEXT;
    __u32 index = local ? 0 : skb->ifindex;
    if (result == ENGWIZ_MALFORMED)
        return engwiz_drop(flow, index, ENGWIZ_BAD_PACKET);
    struct engwiz_address dst = { .ip = flow->dst, .version = flow->version };
    if (bpf_map_lookup_elem(&engwiz_local, &dst)) {
        // A local UDP service replies through the WAN hook on a shared interface.
        if (!local && (iface->role & ENGWIZ_IFACE_WAN) && flow->protocol == IPPROTO_UDP &&
            (result == ENGWIZ_PARSED || result == ENGWIZ_FIRST_UDP_FRAGMENT))
            engwiz_udp_reply(flow, 1);
        return TCX_NEXT;
    }
    if (engwiz_special(flow))
        return TCX_NEXT;
    // TCX precedes reassembly. Do not forward an unclassifiable fragment as direct.
    if (result != ENGWIZ_PARSED)
        return engwiz_drop(flow, index, ENGWIZ_FRAGMENT);

    int guard = !local && engwiz_cfg.multi_lan;
    int established = flow->protocol == IPPROTO_TCP && !pkt.syn;
    const struct engwiz_cached_route *cached = NULL;
    if (guard || established)
        cached = bpf_map_lookup_elem(&engwiz_routes, flow);
    __u64 now = bpf_ktime_get_ns();
    if (guard) {
        const __u32 *owner = bpf_map_lookup_elem(&engwiz_owners, flow);
        if (owner && *owner != skb->ifindex)
            return engwiz_drop(flow, index, ENGWIZ_MULTI_LAN);
        if (!owner) {
            // Cover the interval before accept/recvmsg claims this tuple.
            if (cached && cached->ifindex != skb->ifindex && engwiz_udp_recent(now, cached->seen_ns))
                return engwiz_drop(flow, index, ENGWIZ_MULTI_LAN);
            const struct engwiz_path *old = bpf_map_lookup_elem(&engwiz_paths, flow);
            if (old && old->ifindex != skb->ifindex &&
                (engwiz_udp_recent(now, old->seen_ns) ||
                 (flow->protocol == IPPROTO_TCP && engwiz_peer_tcp(skb, flow, 0))))
                return engwiz_drop(flow, index, ENGWIZ_MULTI_LAN);
        }
    }

    struct engwiz_route route;
    int inbound = 0;
    if (established) {
        // A local tuple may have been reused while this WAN was unmanaged.
        if (local && cached && cached->seen_ns < iface->wan_since_ns)
            cached = NULL;
        if (cached) {
            route = cached->route;
        } else {
            if (!engwiz_peer_tcp(skb, flow, local))
                return TCX_NEXT;
            const struct engwiz_path *path = bpf_map_lookup_elem(&engwiz_paths, flow);
            // The peer owns this connection even if both LRUs lost its original decision.
            route = path ? path->route : (struct engwiz_route){ .action = ENGWIZ_PROXY };
        }
    } else {
        if (flow->protocol == IPPROTO_UDP) {
            const __u32 *pin = bpf_map_lookup_elem(&engwiz_inbound, flow);
            inbound = pin && *pin == index;
            if (!inbound && engwiz_udp_reply(flow, 0))
                return TCX_NEXT;
        }
        int has_process_rules = engwiz_cfg.has_process_rules;
        const struct engwiz_process_name *process = local && has_process_rules ? engwiz_socket_process(skb) : NULL;
        route = inbound ? (struct engwiz_route){ .action = ENGWIZ_PROXY } : engwiz_classify(flow, &dst, process);
        if (engwiz_cfg.trace && (route.action == ENGWIZ_DIRECT || route.action == ENGWIZ_BLOCK) &&
            engwiz_first_decision(&pkt, index, now, route.action)) {
            if (local && !has_process_rules)
                process = engwiz_socket_process(skb);
            engwiz_event(flow, index, ENGWIZ_DECISION, route.action, process);
        }
        if (local && has_process_rules && route.action == ENGWIZ_PROXY) {
            if (process) {
                if (bpf_map_update_elem(&engwiz_flow_process, flow, process, BPF_ANY))
                    return TCX_DROP;
            } else {
                bpf_map_delete_elem(&engwiz_flow_process, flow);
            }
        }
    }
    if (!established || !cached) {
        struct engwiz_cached_route entry = {
            .route = route, .ifindex = index, .seen_ns = now,
        };
        if (bpf_map_update_elem(&engwiz_routes, flow, &entry, guard && !cached ? BPF_NOEXIST : BPF_ANY) &&
            (route.action == ENGWIZ_PROXY || route.action == ENGWIZ_DNS))
            return TCX_DROP;
    }
    if (route.action == ENGWIZ_DIRECT) {
        if (route.mark)
            skb->mark = route.mark;
        return TCX_NEXT;
    }
    if (route.action != ENGWIZ_PROXY && route.action != ENGWIZ_DNS)
        return TCX_DROP;

    struct engwiz_path path = {
        .route = route, .ifindex = skb->ifindex, .local = local, .ethernet = ethernet, .inbound = inbound, .seen_ns = now,
    };
    if (ethernet) {
        struct ethhdr eth;
        if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)))
            return TCX_DROP;
        __builtin_memcpy(path.src, eth.h_source, ETH_ALEN);
        __builtin_memcpy(path.dst, eth.h_dest, ETH_ALEN);
    } else if (bpf_skb_change_head(skb, ETH_HLEN, 0)) {
        return TCX_DROP;
    }
    struct ethhdr internal = { .h_proto = skb->protocol };
    __builtin_memcpy(internal.h_dest, engwiz_peer_mac, ETH_ALEN);
    __builtin_memcpy(internal.h_source, engwiz_host_mac, ETH_ALEN);
    if (bpf_skb_store_bytes(skb, 0, &internal, sizeof(internal), 0) ||
        bpf_map_update_elem(&engwiz_paths, flow, &path, BPF_ANY))
        return TCX_DROP;
    if (flow->protocol == IPPROTO_UDP && route.action == ENGWIZ_PROXY)
        engwiz_remember_udp(flow, &path);
    skb->mark = engwiz_cfg.proxy_mark;
    return bpf_redirect(engwiz_cfg.host_index, 0);
}

SEC("tcx/ingress")
int iface_ingress(struct __sk_buff *skb)
{
    __u32 index = skb->ifindex;
    const struct engwiz_iface *iface = bpf_map_lookup_elem(&engwiz_ifaces, &index);
    if (!iface)
        return TCX_NEXT;
    if (iface->role & ENGWIZ_IFACE_LAN)
        return engwiz_route_packet(skb, 0, iface);
    return engwiz_observe(skb, iface->ethernet);
}

SEC("tcx/egress")
int iface_egress(struct __sk_buff *skb)
{
    __u32 index = skb->ifindex;
    const struct engwiz_iface *iface = bpf_map_lookup_elem(&engwiz_ifaces, &index);
    if (!iface)
        return TCX_NEXT;
    if ((iface->role & ENGWIZ_IFACE_WAN) && !skb->ingress_ifindex) {
        if (skb->mark == engwiz_cfg.bypass_mark)
            return TCX_NEXT;
        return engwiz_route_packet(skb, 1, iface);
    }
    if (iface->role & ENGWIZ_IFACE_LAN)
        return engwiz_observe(skb, iface->ethernet);
    return TCX_NEXT;
}

static __always_inline int engwiz_mac(const __u8 *mac, const __u8 *expected)
{
    __u8 diff = 0;
#pragma unroll
    for (int i = 0; i < ETH_ALEN; i++)
        diff |= mac[i] ^ expected[i];
    return !diff;
}

SEC("tcx/ingress")
int peer_ingress(struct __sk_buff *skb)
{
    // veth scrubs marks across namespaces; validate the private L2 tag and flow too.
    struct ethhdr eth;
    struct engwiz_packet pkt = {};
    if (skb->ifindex != engwiz_cfg.peer_index ||
        (engwiz_cfg.netkit && skb->mark != engwiz_cfg.proxy_mark) ||
        bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) ||
        !engwiz_mac(eth.h_source, engwiz_host_mac) || !engwiz_mac(eth.h_dest, engwiz_peer_mac) ||
        engwiz_parse(skb, 1, &pkt, 0) != ENGWIZ_PARSED)
        return TCX_DROP;
    const struct engwiz_path *path = bpf_map_lookup_elem(&engwiz_paths, &pkt.flow);
    if (!path)
        return TCX_DROP;
    skb->mark = engwiz_cfg.proxy_mark;
    if (pkt.flow.protocol == IPPROTO_TCP && !pkt.syn)
        return TCX_PASS;
    __u32 slot = pkt.syn ? ENGWIZ_TCP : ENGWIZ_UDP;
    if (path->route.action == ENGWIZ_DNS)
        slot = pkt.syn ? ENGWIZ_DNS_TCP : ENGWIZ_DNS_UDP;
    struct bpf_sock *sk = bpf_map_lookup_elem(&engwiz_sockets, &slot);
    if (!sk)
        return TCX_DROP;
    long result = bpf_sk_assign(skb, sk, 0);
    bpf_sk_release(sk);
    return result ? TCX_DROP : TCX_PASS;
}

SEC("tcx/ingress")
int host_ingress(struct __sk_buff *skb)
{
    struct engwiz_packet pkt = {};
    if (engwiz_parse(skb, 1, &pkt, 0) != ENGWIZ_PARSED)
        return TCX_DROP;
    struct engwiz_flow key = engwiz_reverse(&pkt.flow);
    struct engwiz_path *path = bpf_map_lookup_elem(&engwiz_paths, &key);
    struct engwiz_path created = {};
    if (key.protocol == IPPROTO_UDP) {
        __u64 now = bpf_ktime_get_ns();
        struct engwiz_udp_endpoint endpoint = engwiz_endpoint(&key);
        struct engwiz_udp_return *ret = bpf_map_lookup_elem(&engwiz_udp_return, &endpoint);
        __u64 seen = ret ? ret->seen_ns : 0;
        if (!path) {
            struct engwiz_address dst = { .ip = key.dst, .version = key.version };
            if (!ret || ret->ambiguous || now >= seen + ENGWIZ_UDP_STREAM_IDLE_NS ||
                engwiz_special(&key) || bpf_map_lookup_elem(&engwiz_local, &dst))
                return TCX_DROP;
            __u32 index = ret->local ? 0 : ret->ifindex;
            __u64 flags = BPF_ANY;
            if (engwiz_cfg.multi_lan) {
                const struct engwiz_cached_route *cached = bpf_map_lookup_elem(&engwiz_routes, &key);
                if (cached && cached->ifindex != index && engwiz_udp_recent(now, cached->seen_ns))
                    return TCX_DROP;
                if (!cached)
                    flags = BPF_NOEXIST;
                if (!ret->local) {
                    const __u32 *owner = bpf_map_lookup_elem(&engwiz_owners, &key);
                    if (!owner || *owner != index)
                        return TCX_DROP;
                }
            }
            created.route.action = ENGWIZ_PROXY;
            created.ifindex = ret->ifindex;
            created.local = ret->local;
            created.ethernet = ret->ethernet;
            const __u32 *pin = bpf_map_lookup_elem(&engwiz_inbound, &key);
            if (pin && *pin != index)
                return TCX_DROP;
            created.inbound = pin != NULL;
            created.seen_ns = now;
            __builtin_memcpy(created.src, ret->src, ETH_ALEN);
            __builtin_memcpy(created.dst, ret->dst, ETH_ALEN);
            struct engwiz_cached_route entry = {
                .route = created.route, .ifindex = index, .seen_ns = now,
            };
            if (bpf_map_update_elem(&engwiz_routes, &key, &entry, flags) ||
                bpf_map_update_elem(&engwiz_paths, &key, &created, BPF_NOEXIST))
                return TCX_DROP;
            path = &created;
        } else if (path->inbound) {
            path->seen_ns = now;
        }
        if (ret && ret->ifindex == path->ifindex && ret->local == path->local &&
            now > seen + 5ULL * 1000000000)
            __sync_val_compare_and_swap(&ret->seen_ns, seen, now);
    } else if (!path) {
        return TCX_DROP;
    }
    // bpf_redirect strips Ethernet for devices without a MAC header.
    if (path->ethernet) {
        __u8 macs[12];
        __builtin_memcpy(macs, path->src, ETH_ALEN);
        __builtin_memcpy(macs + ETH_ALEN, path->dst, ETH_ALEN);
        if (bpf_skb_store_bytes(skb, 0, macs, sizeof(macs), 0))
            return TCX_DROP;
    }
    skb->mark = 0;
    return bpf_redirect(path->ifindex, path->local ? BPF_F_INGRESS : 0);
}
