const std = @import("std");
const mem = std.mem;
const parse = @import("parse.zig");
const Result = parse.Result;
const prefix = parse.prefix;
const tcp = std.os.linux.IPPROTO.TCP;
const udp = std.os.linux.IPPROTO.UDP;
const be16 = parse.be16;

pub fn stun(l4: u8, b: []const u8) Result {
    const incomplete: Result = if (l4 == tcp) .need_more else .not_applicable;
    if (b.len != 0 and b[0] & 0xc0 != 0) return .not_applicable;
    if (b.len < 4) return incomplete;
    const len = @as(usize, be16(b[2..])) + 20;
    if (len % 4 != 0 or !prefix(b[4..], "\x21\x12\xa4\x42")) return .not_applicable;
    if (l4 == udp and b.len != len) return .not_applicable;
    var pos: usize = 20;
    while (pos < len) {
        if (b.len < pos + 4) return incomplete;
        pos += 4 + mem.alignForward(usize, be16(b[pos + 2 ..]), 4);
        if (pos > len) return .not_applicable;
    }
    return if (b.len < len) incomplete else .{ .found = null };
}

pub fn ntp(b: []const u8) Result {
    const found: Result = .{ .found = null };
    if (b.len < 48 or b.len % 4 != 0 or b[0] & 7 != 3 or b[1] > 16) return .not_applicable;
    const version = b[0] >> 3 & 7;
    if (version == 0 or version > 4) return .not_applicable;

    var rest = b[48..];
    while (rest.len != 0) {
        // RFC 7822: without a MAC, the final extension must be at least 28 octets.
        switch (rest.len) {
            4 => return if (mem.allEqual(u8, rest, 0)) found else .not_applicable,
            20, 24 => return found,
            else => {},
        }
        const len = be16(rest[2..]);
        if (version != 4 or len < 16 or len % 4 != 0 or len > rest.len) return .not_applicable;
        if (len == rest.len and len < 28) return .not_applicable;
        rest = rest[len..];
    }
    return found;
}
