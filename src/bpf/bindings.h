#include "abi.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <linux/if_ether.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

// translate-c treats these structs as opaque because of their bitfields.
enum {
  ENGWIZ_LINK_WORDS = sizeof(struct bpf_link_info) / sizeof(__u32),
  ENGWIZ_TCX_IFINDEX = __builtin_offsetof(struct bpf_link_info, tcx.ifindex) /
      sizeof(__u32),
  ENGWIZ_SKB_WORDS = sizeof(struct __sk_buff) / sizeof(__u32),
  ENGWIZ_SKB_MARK = __builtin_offsetof(struct __sk_buff, mark) / sizeof(__u32),
  ENGWIZ_SKB_IFINDEX = __builtin_offsetof(struct __sk_buff, ifindex) /
      sizeof(__u32),
  ENGWIZ_SKB_GSO_SIZE = __builtin_offsetof(struct __sk_buff, gso_size) /
      sizeof(__u32),
};
