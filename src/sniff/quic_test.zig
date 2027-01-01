const std = @import("std");
const State = @import("quic.zig");
const Initial = State.testing;
const packet = Initial.packet;
const expect = std.testing.expect;
const expectBytes = std.testing.expectEqualSlices;
const v2 = 0x6b3343cf;

test "RFC 9001 and RFC 9369 A.2 client Initial" {
    var hello: [241]u8 = undefined;
    _ = try std.fmt.hexToBytes(&hello, "010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868" ++
        "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578" ++
        "616d706c652e636f6dff01000100000a00080006001d00170018001000070005" ++
        "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba" ++
        "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400" ++
        "0d0010000e0403050306030203080408050806002d00020101001c0002400100" ++
        "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000" ++
        "75300901100f088394c8f03e51570806048000ffff");
    const cases = [_]struct { version: u32, header: []const u8, tag: []const u8 }{
        .{ .version = 1, .header = "c000000001088394c8f03e5157080000449e7b9aec34", .tag = "e221af44860018ab0856972e194cd934" },
        .{ .version = v2, .header = "d76b3343cf088394c8f03e5157080000449ea0c95e82", .tag = "a18b2faa745b6fe189cf772a9f84cbfc" },
    };
    for (cases) |case| {
        var buf: [1200]u8 = undefined;
        const datagram = packet(&buf, case.version, 2, 0, &hello);
        var expected: [22]u8 = undefined;
        try expectBytes(u8, try std.fmt.hexToBytes(&expected, case.header), datagram[0..22]);
        try expectBytes(u8, try std.fmt.hexToBytes(&expected, case.tag), datagram[1184..]);
        var state: State = .{};
        try expectBytes(u8, hello[4..], state.feed(datagram).hello);
    }
}

test "out-of-order split header, retransmission, conflict and coalesced Initials" {
    var buf: [2400]u8 = undefined;
    var state: State = .{};
    const tail = packet(&buf, v2, 3, 5, "bcde");
    try expect(state.feed(tail) == .need_more);
    try expect(state.feed(tail) == .need_more);
    try expect(state.feed(packet(&buf, v2, 4, 4, "aX")) == .not_applicable);
    try expect(state.feed(packet(&buf, 1, 0, 0, "\x01\x00\x00\x05a")) == .not_applicable);
    _ = packet(&buf, v2, 2, 2, "\x00\x05ab");
    _ = packet(buf[1200..], v2, 1, 0, "\x01\x00");
    try expectBytes(u8, "abcde", state.feed(&buf).hello);
}

test "16 KiB CRYPTO in 64 reverse-order fragments" {
    var hello: [16384]u8 = undefined;
    hello[0..4].* = .{ 1, 0, 0x3f, 0xfc };
    for (hello[4..], 4..) |*b, i| b.* = @truncate(i / 256);
    var state: State = .{};
    var buf: [1200]u8 = undefined;
    for (0..64) |i| {
        const offset = (63 - i) * 256;
        const result = state.feed(packet(&buf, 1, @intCast(63 - i), @intCast(offset), hello[offset..][0..256]));
        if (offset != 0) try expect(result == .need_more) else try expectBytes(u8, hello[4..], result.hello);
    }
    try expect(state.feed(packet(&buf, 1, 64, 1, hello[1..257])) == .not_applicable);
}

test "Initial budget applies to each packet, not the whole datagram" {
    var buf: [20000]u8 = @splat(0);
    var state: State = .{};
    const large: Initial = .{ .token = &@as([19000]u8, @splat(1)) };
    try expect(state.feed(large.build(&buf, 1, 0, 0, "\x01\x00\x00\x01a")) == .not_applicable);
    _ = packet(&buf, 1, 0, 0, "\x01\x00\x00\x01a");
    try expectBytes(u8, "a", state.feed(&buf).hello);
}

test "invalid header, truncation, length, authentication and CRYPTO limits" {
    var buf: [1200]u8 = undefined;
    var state: State = .{};
    const datagram = packet(&buf, 1, 0, 0, "\x01\x00\x00\x01a");
    try expect(state.feed(datagram[0..1199]) == .not_applicable);
    for ([_]usize{ 0, 4, 5, 14, 15, 16, 17, 18, 30, 1199 }) |i| {
        buf[i] ^= 0xff;
        try expect(state.feed(datagram) == .not_applicable);
        buf[i] ^= 0xff;
    }
    try expect(state.feed(packet(&buf, 1, 1, 16383, "ab")) == .not_applicable);
    try expect(state.feed(packet(&buf, 1, 2, 0, "\x01\xff\xff\xff")) == .not_applicable);
    try expect(state.feed(packet(&buf, 1, 3, 0, "\x02\x00\x00\x01b")) == .not_applicable);
    try expectBytes(u8, "a", state.feed(packet(&buf, 1, 4, 0, "\x01\x00\x00\x01a")).hello);
}

test "server Initial changes wire DCID only; other connections cannot fill gaps" {
    var buf: [1200]u8 = undefined;
    const first: Initial = .{ .scid = "client" };
    const changed: Initial = .{ .scid = "client", .dcid = "server", .key_dcid = Initial.original };
    const head = "\x01\x00\x00\x03a";
    var state: State = .{};
    try expect(state.feed(first.build(&buf, 1, 0, 0, head)) == .need_more);
    for ([_]Initial{
        .{ .scid = "other" },
        .{ .scid = "client", .dcid = "another1" },
        .{ .scid = "client", .token = "new" },
        .{ .scid = "client", .dcid = "server", .token = "new", .key_dcid = Initial.original },
    }) |other| {
        try expect(state.feed(other.build(&buf, 1, 9, 5, "xy")) == .not_applicable);
    }
    try expect(state.expected == 1);
    try expect(state.feed(changed.build(&buf, 1, 2, 6, "c")) == .need_more);
    const third: Initial = .{ .scid = "client", .dcid = "other", .key_dcid = Initial.original };
    try expect(state.feed(third.build(&buf, 1, 3, 5, "x")) == .not_applicable);
    try expectBytes(u8, "abc", state.feed(first.build(&buf, 1, 1, 5, "b")).hello);
}

test "Retry replaces token, keys and CRYPTO only after successful authentication and parsing" {
    var buf: [1200]u8 = undefined;
    const first: Initial = .{ .token = "saved" };
    const retry: Initial = .{ .dcid = "", .token = "retry" };
    const head = "\x01\x00\x00\x03a";
    var state: State = .{};
    try expect(state.feed(first.build(&buf, v2, 7, 0, head)) == .need_more);
    const bad = retry.build(&buf, v2, 100, 5, "bc");
    buf[bad.len - 1] ^= 1;
    try expect(state.feed(bad) == .not_applicable);
    try expect(state.feed(retry.build(&buf, v2, 101, 0, "\x02")) == .not_applicable);
    try expect(state.feed(retry.build(&buf, v2, 0, 5, "bc")) == .not_applicable);
    try expect(state.expected == 8);
    try expect(state.feed(first.build(&buf, v2, 8, 5, "b")) == .need_more);
    try expect(state.feed(retry.build(&buf, v2, 10, 5, "bc")) == .need_more);
    try expect(state.feed(first.build(&buf, v2, 9, 0, head)) == .not_applicable);
    const again: Initial = .{ .dcid = "another", .token = "again" };
    try expect(state.feed(again.build(&buf, v2, 11, 0, head)) == .not_applicable);
    const changed: Initial = .{ .dcid = "server", .token = "retry", .key_dcid = "" };
    try expectBytes(u8, "abc", state.feed(changed.build(&buf, v2, 11, 0, head)).hello);
}

test "CID and CRYPTO boundaries, rejected packets leave the flow usable" {
    var buf: [65536]u8 = undefined;
    var state: State = .{};
    for ([_]Initial{
        .{ .dcid = "1234567" },
        .{ .dcid = "123456789012345678901" },
        .{ .scid = "123456789012345678901" },
    }) |invalid| {
        try expect(state.feed(invalid.build(&buf, 1, 0, 4, "a")) == .not_applicable);
    }
    const id = "12345678901234567890";
    const valid: Initial = .{ .dcid = id, .scid = id };
    try expect(state.feed(&buf) == .not_applicable);
    try expect(state.feed(valid.build(&buf, 1, 1, 16384, "")) == .need_more);
    try expect(state.feed(valid.build(&buf, 1, 2, 16384, "a")) == .not_applicable);
    try expect(state.feed(valid.build(&buf, 1, 3, 0, "\x01\x00\x00\x00")) == .not_applicable);
    try expect(state.feed(valid.build(&buf, 1, 4, 0, "\x01\x00\x3f\xfd")) == .not_applicable);
    try expectBytes(u8, "z", state.feed(valid.build(&buf, 1, 5, 0, "\x01\x00\x00\x01z")).hello);
}

test "fuzz authenticated Initial sequences against CRYPTO byte coverage" {
    const length = "\xff\xff\x00\x00";
    try std.testing.fuzz({}, fuzzCrypto, .{ .corpus = &.{
        length ++ "\x01\x03\x00\x04\x00\x00",
        length ++ "\x00\x40\x02\x05\x01\x00\x00\x44\x00\x00",
    } });
}

fn fuzzCrypto(_: void, smith: *std.testing.Smith) !void {
    var state: State = .{};
    var buf: [1200]u8 = undefined;
    var hello: [68]u8 = undefined;
    hello[0..4].* = .{ 1, 0, 0, 64 };
    var input: [2 + 8 * 4 + 64]u8 = undefined;
    const size = smith.slice(&input);
    @memset(input[size..], 0);
    const version: u32 = if (input[0] & 1 != 0) v2 else 1;
    const split: u16 = @intCast(1 + input[1] % (hello.len - 1));
    hello[4..].* = input[input.len - 64 ..].*;
    const tail = packet(&buf, version, 1, split, hello[split..]);
    try expect(state.feed(tail) == .need_more);
    try expect(state.feed(tail) == .need_more);
    const conflict = [_]u8{hello[split] ^ 1};
    try expect(state.feed(packet(&buf, version, 2, split, &conflict)) == .not_applicable);

    var covered: [hello.len]bool = @splat(false);
    @memset(covered[split..], true);
    for (0..@min(8, (size -| 2) / 4)) |i| {
        const op = input[2 + i * 4 ..][0..4];
        const start: u16 = @intCast(op[0] % (hello.len + 1));
        const end = @min(hello.len, start + op[1]);
        const datagram = packet(&buf, version, @intCast(i + 3), start, hello[start..end]);
        const mutation = std.mem.readInt(u16, op[2..4], .little);
        if (mutation & 1 != 0) {
            buf[(mutation >> 1) % datagram.len] ^= 1;
            try expect(state.feed(datagram) == .not_applicable);
            continue;
        }
        @memset(covered[start..end], true);
        const result = state.feed(datagram);
        if (std.mem.allEqual(bool, &covered, true)) {
            try expectBytes(u8, hello[4..], result.hello);
        } else try expect(result == .need_more);
    }
    try expectBytes(u8, hello[4..], state.feed(packet(&buf, version, 0, 0, hello[0..split])).hello);
}
