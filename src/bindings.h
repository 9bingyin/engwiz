#include "abi.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

// translate-c treats __sk_buff as opaque because of its bitfields.
enum {
    ENGWIZ_SKB_WORDS = sizeof(struct __sk_buff) / sizeof(__u32),
    ENGWIZ_SKB_MARK = __builtin_offsetof(struct __sk_buff, mark) / sizeof(__u32),
    ENGWIZ_SKB_IFINDEX = __builtin_offsetof(struct __sk_buff, ifindex) / sizeof(__u32),
    ENGWIZ_SKB_GSO_SIZE = __builtin_offsetof(struct __sk_buff, gso_size) / sizeof(__u32),
};
