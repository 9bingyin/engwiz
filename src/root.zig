const std = @import("std");
pub const log = @import("log.zig");
pub const Policy = @import("route/policy.zig").Policy;
pub const errors = @import("errors.zig");
pub const quic = @import("sniff/quic.zig");
pub const transparent = @import("net/transparent.zig");
pub const resolver = @import("dns/resolver.zig");
pub const dns_wire = @import("dns/wire.zig");
pub const dns = @import("dns/service.zig");
pub const config = @import("config/compile.zig");
pub const abi = @import("net/abi.zig");
pub const network = @import("net/network.zig");
pub const Controller = @import("net/controller.zig");
pub const Proxy = @import("proxy/proxy.zig");
pub const update = @import("update/update.zig");
pub const notify = @import("notify.zig");

test {
    std.testing.refAllDecls(Controller);
    std.testing.refAllDecls(network);
    _ = abi;
    _ = @import("sniff/sniff.zig");
    _ = quic;
    _ = @import("proxy/socks5.zig");
    _ = transparent;
    _ = Proxy;
    _ = @import("proxy/proxy_test.zig");
    _ = notify;
    _ = update;
    _ = @import("route/rule_set.zig");
    _ = @import("update/download.zig");
    _ = dns;
    _ = dns_wire;
    _ = @import("dns/io.zig");
    _ = config;
    _ = @import("config/config_test.zig");
    _ = @import("route/domain_index_test.zig");
    _ = Policy;
}
