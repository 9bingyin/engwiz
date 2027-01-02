#pragma once
#include <linux/types.h>

static const __u8 engwiz_host_mac[6] = {2, 0, 0, 0, 0, 1};
static const __u8 engwiz_peer_mac[6] = {2, 0, 0, 0, 0, 2};

enum engwiz_action { ENGWIZ_DIRECT, ENGWIZ_BLOCK, ENGWIZ_PROXY, ENGWIZ_DNS };
enum engwiz_slot { ENGWIZ_TCP, ENGWIZ_UDP, ENGWIZ_DNS_TCP, ENGWIZ_DNS_UDP };

// Addresses and flow ports are network order. IPv4 uses the first four bytes.
struct engwiz_ip {
  __u8 bytes[16];
};

struct engwiz_address {
  struct engwiz_ip ip;
  __u8 version;
};

struct engwiz_hijack_key {
  struct engwiz_ip ip;
  __be16 port;
  __u8 version, protocol;
};

struct engwiz_flow {
  struct engwiz_ip src, dst;
  __be16 sport, dport;
  __u8 version, protocol;
  __u16 reserved;
};

#define ENGWIZ_PROCESS_MAX 64
struct engwiz_process_name {
  __u8 bytes[ENGWIZ_PROCESS_MAX];
};

enum engwiz_event_kind { ENGWIZ_DECISION, ENGWIZ_DROP };
enum engwiz_drop_reason {
  ENGWIZ_FRAGMENT,
  ENGWIZ_BAD_PACKET,
  ENGWIZ_MULTI_LAN
};

struct engwiz_event {
  struct engwiz_flow flow;
  __u32 ifindex;
  __u8 kind, reason;
  __u16 reserved;
  struct engwiz_process_name process;
};

#define ENGWIZ_WORDS 4
struct engwiz_bitmap {
  __u64 words[ENGWIZ_WORDS];
};

#define ENGWIZ_NO_CONFLICT (ENGWIZ_WORDS * 64)
struct engwiz_projection {
  struct engwiz_bitmap bits;
  __u32 conflict_slot, skip;
};

struct engwiz_service_rules {
  struct engwiz_bitmap bits;
  __u32 protocol_slot, domain_slot;
};

#define ENGWIZ_DOMAIN_CAPACITY                                                 \
  (2 * 1024 * 1024 /                                                           \
   (sizeof(struct engwiz_address) + sizeof(struct engwiz_projection)))

struct engwiz_route {
  __u32 action, outbound, mark;
};

struct engwiz_cached_route {
  struct engwiz_route route;
  __u32 ifindex;
  __u64 seen_ns;
};

struct engwiz_path {
  struct engwiz_route route;
  __u32 ifindex;
  __u8 src[6], dst[6];
  __u8 local, ethernet, inbound, reserved;
  __u64 seen_ns;
};

struct engwiz_udp_endpoint {
  struct engwiz_ip src;
  __be16 sport;
  __u8 version, pad;
};

struct engwiz_udp_return {
  __u32 ifindex;
  __u8 src[6], dst[6];
  __u8 local, ethernet, ambiguous, reserved;
  __u64 seen_ns;
};

struct engwiz_cidr4 {
  __u32 prefix;
  __u8 bytes[4];
};

struct engwiz_cidr6 {
  __u32 prefix;
  __u8 bytes[16];
};

struct engwiz_service {
  __u16 port;
  __u8 protocol, reserved;
};

enum engwiz_iface_role { ENGWIZ_IFACE_LAN = 1, ENGWIZ_IFACE_WAN = 2 };

struct engwiz_iface {
  __u8 role, ethernet;
  __u8 reserved[6];
  __u64 wan_since_ns;
};

struct engwiz_config {
  __u32 peer_nsid;
  __u32 host_index, peer_index;
  __u32 proxy_mark, bypass_mark;
  __u8 netkit, multi_lan, has_process_rules, hijack;
  struct engwiz_route fallback;
  struct engwiz_address dns_upstream;
  __u8 trace;
};
