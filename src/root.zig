const std = @import("std");
pub const Policy = @import("routing.zig").Policy;
pub const sniff = @import("sniff.zig");
pub const dns = @import("dns.zig");
pub const config = @import("config.zig");
pub const abi = @import("abi.zig");
pub const network = @import("network.zig");
pub const Controller = @import("controller.zig");
pub const Proxy = @import("proxy.zig");
pub const update = @import("update.zig");
pub const notify = @import("notify.zig");

test {
    std.testing.refAllDecls(Controller);
    std.testing.refAllDecls(network);
    _ = abi;
    _ = sniff;
    _ = @import("quic.zig");
    _ = @import("socks5.zig");
    _ = @import("transparent.zig");
    _ = Proxy;
    _ = notify;
    _ = update;
    _ = @import("rule_set.zig");
    _ = @import("download.zig");
    _ = dns;
    _ = @import("dns_wire.zig");
    _ = @import("dns_io.zig");
    _ = config;
    _ = @import("config_test.zig");
    _ = @import("domain_index_test.zig");
    _ = Policy;
}
