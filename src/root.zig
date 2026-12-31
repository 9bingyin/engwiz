const std = @import("std");
pub const Policy = @import("routing.zig").Policy;
pub const sniff = @import("sniff.zig");
pub const dns = @import("dns.zig");
pub const config = @import("config.zig");
pub const abi = @import("abi.zig");
pub const network = @import("network.zig");
pub const Controller = @import("controller.zig");

test {
    std.testing.refAllDecls(Controller);
    std.testing.refAllDecls(network);
    _ = abi;
    _ = sniff;
    _ = @import("quic.zig");
    _ = dns;
    _ = @import("dns_wire.zig");
    _ = @import("dns_io.zig");
    _ = config;
    _ = @import("config_test.zig");
    _ = Policy;
}
