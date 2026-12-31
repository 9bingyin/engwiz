#pragma once
#include <linux/types.h>

static const __u8 engwiz_host_mac[6] = { 2, 0, 0, 0, 0, 1 };
static const __u8 engwiz_peer_mac[6] = { 2, 0, 0, 0, 0, 2 };

enum engwiz_action { ENGWIZ_DIRECT, ENGWIZ_BLOCK, ENGWIZ_PROXY };
enum engwiz_slot { ENGWIZ_TCP, ENGWIZ_UDP };

// Addresses and flow ports are network order. IPv4 uses the first four bytes.
struct engwiz_ip {
    __u8 bytes[16];
};

struct engwiz_address {
    struct engwiz_ip ip;
    __u8 version;
};

struct engwiz_flow {
    struct engwiz_ip src, dst;
    __be16 sport, dport;
    __u8 version, protocol;
    __u16 reserved;
};

#define ENGWIZ_WORDS 4
struct engwiz_bitmap {
    __u64 words[ENGWIZ_WORDS];
};

struct engwiz_route {
    __u32 action, outbound, mark;
};

struct engwiz_path {
    struct engwiz_route route;
    __u32 ifindex;
    __u8 src[6], dst[6];
    __u8 local, ethernet;
    __u16 reserved;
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

struct engwiz_config {
    __u32 peer_nsid;
    __u32 host_index, peer_index;
    __u32 proxy_mark, bypass_mark;
    __u32 lan_index, wan_index;
    __u8 lan_l2, wan_l2, netkit, reserved;
    struct engwiz_route fallback;
};
