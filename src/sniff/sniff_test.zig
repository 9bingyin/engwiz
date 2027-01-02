const std = @import("std");
const t = std.testing;
const sniff = @import("sniff.zig");
const Protocol = sniff.Protocol;
const tcp = std.os.linux.IPPROTO.TCP;
const udp = std.os.linux.IPPROTO.UDP;

fn check(result: sniff.Result, protocol: Protocol, domain: ?[]const u8) !void {
    try t.expect(result == .found);
    try t.expectEqual(protocol, result.found.protocol);
    if (domain) |name| {
        try t.expect(result.found.domain != null);
        try t.expectEqualStrings(name, result.found.domain.?);
    } else try t.expect(result.found.domain == null);
}

fn positive(protocol: Protocol, l4: u8, bytes: []const u8, domain: ?[]const u8) !void {
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    const entries = &[_]sniff.Entry{.{ .protocol = protocol }};
    for (0..bytes.len) |n| {
        const result = try engine.feed(t.allocator, entries, l4, 1, bytes[0..n]);
        if (l4 == tcp) try t.expect(result == .need_more) else try t.expect(result == .not_applicable);
    }
    try check(try engine.feed(t.allocator, entries, l4, 1, bytes), protocol, domain);
}

fn negative(protocol: Protocol, l4: u8, bytes: []const u8) !void {
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    try t.expect(try engine.feed(t.allocator, &.{.{ .protocol = protocol }}, l4, 1, bytes) == .not_applicable);
}

test "entry filters, ordered match and pending candidate" {
    const entry: sniff.Entry = .{ .protocol = .http, .ports = &.{ .{ .first = 80, .last = 80 }, .{ .first = 8000, .last = 8001 } } };
    try t.expect(entry.accepts(tcp, 8000) and entry.accepts(tcp, 8001));
    try t.expect(!entry.accepts(udp, 80) and !entry.accepts(tcp, 8002));
    try t.expect(Protocol.quic.hasDomain() and !Protocol.stun.hasDomain());
    try t.expect(!Protocol.bittorrent.supports(1));
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    const entries = &[_]sniff.Entry{ .{ .protocol = .tls }, entry };
    try t.expect(try engine.feed(t.allocator, entries, tcp, 80, request) == .need_more);
    try check(try engine.feed(t.allocator, entries, tcp, 80, request ++ "Host: a.test\r\nContent-Length: 2\r\n\r\n\x00\xff"), .http, "a.test");
    try t.expect(try engine.feed(t.allocator, entries, tcp, 81, request) == .not_applicable);
    const both = "\x23\x01\x00\x1c" ++ binding[4..] ++ "\x00\x01\x00\x18" ++ zeros[0..24];
    try check(try engine.feed(t.allocator, &.{ .{ .protocol = .stun }, .{ .protocol = .ntp } }, udp, 123, both), .stun, null);
    try check(try engine.feed(t.allocator, &.{ .{ .protocol = .ntp }, .{ .protocol = .stun } }, udp, 123, both), .ntp, null);
}

const zeros: [48]u8 = @splat(0);
const random = zeros[0..32];
const params = "\x00\x02\xc0\x2f\x01\x00";
const sni = "\x00\x00\x00\x10\x00\x0e\x00\x00\x0bexample.org";
const extensions = "\x00\x14" ++ sni;
const body = "\x03\x03" ++ random ++ "\x00" ++ params ++ extensions;
const handshake = "\x01\x00\x00\x3f" ++ body;
const record = "\x16\x03\x01\x00\x43" ++ handshake;

test "TLS ClientHello body, single record and one byte per record" {
    try check(sniff.clientHello(body), .tls, "example.org");
    try positive(.tls, tcp, record, "example.org");
    try positive(.tls, tcp, "\x16\x03\x00" ++ record[3..], "example.org");
    try positive(.tls, tcp, "\x16\x03\xff" ++ record[3..], "example.org");
    try negative(.tls, tcp, "\x16\x04");
    var fragmented: [6 * handshake.len]u8 = undefined;
    for (handshake, 0..) |c, i| {
        @memcpy(fragmented[i * 6 ..][0..5], "\x16\x03\x03\x00\x01");
        fragmented[i * 6 + 5] = c;
    }
    try positive(.tls, tcp, &fragmented, "example.org");
    try check(sniff.clientHello(body[0..41]), .tls, null);
    try negative(.tls, tcp, "\x16\x03\x01\x40\x01");
    try negative(.tls, tcp, "\x16\x03\x01\x00\x04\x01\xff\xff\xff");
    try negative(.tls, tcp, "\x16\x03\x01\x00\x01\x01\x17");
    for ([_]usize{ 0, 34, 35, 39, 41, 45, 47, 50 }) |i| {
        var bad = body.*;
        bad[i] = 0xff;
        try t.expect(sniff.clientHello(&bad) == .not_applicable);
    }
    try check(sniff.clientHello(body[0..52] ++ "192.168.1.1"), .tls, null);
    try check(sniff.clientHello(body[0..52] ++ "2001:db8::1"), .tls, null);
    try check(sniff.clientHello(body[0..52] ++ "example.or."), .tls, null);
    try check(sniff.clientHello(body[0..52] ++ "exa_ple.org"), .tls, "exa_ple.org");
    try t.expect(sniff.clientHello(body ++ "x") == .not_applicable);
}

inline fn vector(comptime T: type, comptime data: []const u8) *const [@bitSizeOf(T) / 8 + data.len]u8 {
    comptime {
        var len: [@bitSizeOf(T) / 8]u8 = undefined;
        std.mem.writeInt(T, &len, data.len, .big);
        return &len ++ data;
    }
}

// RFC 9001 A.2 random and X25519 share, with h3 and the fixture's empty source CID.
const tls13_prefix = "\x03\x03" ++
    "\xeb\xf8\xfa\x56\xf1\x29\x39\xb9\x58\x4a\x38\x96\x47\x2e\xc4\x0b" ++
    "\xb8\x63\xcf\xd3\xe8\x68\x04\xfe\x3a\x47\xf0\x6a\x2b\x69\x48\x4c" ++
    "\x00\x00\x04\x13\x01\x13\x02\x01\x00";
const versions = "\x00\x2b\x00\x03\x02\x03\x04";
const groups = "\x00\x0a\x00\x04\x00\x02\x00\x1d";
const share = "\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20" ++
    "\x93\x70\xb2\xc9\xca\xa4\x7f\xba\xba\xf4\x55\x9f\xed\xba\x75\x3d" ++
    "\xe1\x71\xfa\x71\xf5\x0f\x1c\xe1\x5d\x43\xe9\x94\xec\x74\xd7\x48";
const signatures = "\x00\x0d\x00\x06\x00\x04\x04\x03\x08\x04";
const auth = groups ++ share ++ signatures;
const quic_params = "\x00\x39\x00\x02\x0f\x00";
const quic_ext = sni ++ auth ++ "\x00\x10\x00\x05\x00\x03\x02h3" ++ quic_params;
const quic_body = tls13_prefix ++ vector(u16, quic_ext ++ versions);
const quic_hello = "\x01" ++ vector(u24, quic_body);

test "TLS compression, duplicate extensions and TLS 1.3 extension requirements" {
    const multiple = "\x02\x01\x00";
    try check(sniff.clientHello(body[0..39] ++ multiple), .tls, null);
    try t.expect(sniff.clientHello(body[0..39] ++ "\x01\x01") == .not_applicable);
    const unknown = "\xff\xff\x00\x00";
    const ech_outer = "\xfe\x0d\x00\x04\x00\x02\x00\x00"; // RFC 9849 outer ECH extension
    try check(sniff.clientHello(tls13_prefix ++ vector(u16, auth ++ versions ++ unknown)), .tls, null);
    try check(sniff.clientHello(tls13_prefix ++ vector(u16, sni ++ auth ++ versions ++ ech_outer)), .tls, "example.org");
    inline for (.{
        sni ++ sni,
        unknown ++ sni ++ unknown,
        versions ++ auth ++ versions,
        auth ++ "\x00\x2b\x00\x01\x00",
        auth ++ "\x00\x2b\x00\x04\x03\x03\x04\x03",
        auth ++ "\x00\x2b\x00\x04\x02\x03\x04\x00",
        versions ++ groups ++ signatures,
        versions ++ share ++ signatures,
        versions ++ groups ++ share,
        versions ++ auth ++ "\x00\x29\x00\x00" ++ sni,
        versions ++ auth ++ quic_params,
    }) |ext| {
        try t.expect(sniff.clientHello(tls13_prefix ++ vector(u16, ext)) == .not_applicable);
    }
    const empty_share = "\x00\x33\x00\x02\x00\x00";
    const psk_modes = "\x00\x2d\x00\x02\x01\x00";
    const psk = "\x00\x29" ++ vector(u16, "\x00\x07\x00\x01a" ++ zeros[0..4] ++ "\x00\x21\x20" ++ zeros[0..32]);
    inline for (.{ groups ++ empty_share ++ signatures, psk_modes ++ psk }) |mode| {
        try check(sniff.clientHello(tls13_prefix ++ vector(u16, sni ++ versions ++ mode)), .tls, "example.org");
    }
    const ext13 = vector(u16, auth ++ versions);
    try t.expect(sniff.clientHello("\x03\x02" ++ tls13_prefix[2..] ++ ext13) == .not_applicable);
    try t.expect(sniff.clientHello(tls13_prefix[0 .. tls13_prefix.len - 2] ++ multiple ++ ext13) == .not_applicable);
}

test "Telegram iOS ML-KEM768+GREASE Fake-TLS, Cloudflare RFC 9849 ECH, IP/no-SNI and QUIC ECH" {
    // Realistic post-quantum X25519MLKEM768 (0x11ec) key_share (~1263B) + GREASE + RFC 9849 ECH outer (0xfe0d).
    const mlkem_share = "\x00\x33" ++ vector(u16, vector(u16, "\x4a\x4a\x00\x01\x00" ++ "\x11\xec" ++ vector(u16, &@as([1216]u8, @splat(0x55))) ++ "\x00\x1d" ++ vector(u16, &@as([32]u8, @splat(0x33)))));
    const pq_groups = "\x00\x0a" ++ vector(u16, vector(u16, "\x4a\x4a\x11\xec\x00\x1d\x00\x17"));
    const grease_versions = "\x00\x2b" ++ vector(u16, vector(u8, "\x6a\x6a\x03\x04\x03\x03"));
    const grease_ext1 = "\x0a\x0a\x00\x00";
    const grease_ext2 = "\x2a\x2a\x00\x01\x00";
    const padding = "\x00\x15" ++ vector(u16, &@as([64]u8, @splat(0)));
    const tg_sni = "\x00\x00" ++ vector(u16, vector(u16, "\x00" ++ vector(u16, "www.google.com")));
    const tg_body = tls13_prefix[0..34] ++ "\x20" ++ zeros[0..32] ++ tls13_prefix[35..] ++
        vector(u16, grease_ext1 ++ tg_sni ++ pq_groups ++ signatures ++ mlkem_share ++ grease_versions ++ grease_ext2 ++ padding);
    try check(sniff.clientHello(tg_body), .tls, "www.google.com");

    // Multi-record split of the >1500B Telegram Fake-TLS ClientHello.
    const tg_hs = "\x01" ++ vector(u24, tg_body);
    const tg_split = "\x16\x03\x01" ++ vector(u16, tg_hs[0..60]) ++ "\x16\x03\x03" ++ vector(u16, tg_hs[60..900]) ++ "\x16\x03\x03" ++ vector(u16, tg_hs[900..]);
    try positive(.tls, tcp, tg_split, "www.google.com");

    // RFC 9849 §5.1 Cloudflare ECH ClientHelloOuter (0xfe0d type=0 outer, kdf=1, aead=1, enc=32B, payload=256B).
    const ech_sni = "\x00\x00" ++ vector(u16, vector(u16, "\x00" ++ vector(u16, "cloudflare-ech.com")));
    const ech_ext = "\xfe\x0d" ++ vector(u16, "\x00\x00\x01\x00\x01\x42" ++ vector(u16, &@as([32]u8, @splat(0x77))) ++ vector(u16, &@as([256]u8, @splat(0x88))));
    const psk_modes = "\x00\x2d\x00\x02\x01\x00";
    const psk = "\x00\x29" ++ vector(u16, "\x00\x07\x00\x01a" ++ zeros[0..4] ++ "\x00\x21\x20" ++ zeros[0..32]);
    const ech_outer = tls13_prefix ++ vector(u16, ech_sni ++ pq_groups ++ signatures ++ mlkem_share ++ versions ++ ech_ext ++ psk_modes ++ psk);
    try check(sniff.clientHello(ech_outer), .tls, "cloudflare-ech.com");
    // RFC 8446 §4.2.11: ECH extension placed after pre_shared_key must be rejected.
    const ech_after_psk = tls13_prefix ++ vector(u16, ech_sni ++ pq_groups ++ signatures ++ mlkem_share ++ versions ++ psk_modes ++ psk ++ ech_ext);
    try t.expect(sniff.clientHello(ech_after_psk) == .not_applicable);

    // IP literal in SNI (RFC 6066 forbids it) and ClientHello without SNI: valid TLS, null domain.
    const ip_sni = "\x00\x00" ++ vector(u16, vector(u16, "\x00" ++ vector(u16, "149.154.167.50")));
    try check(sniff.clientHello(tls13_prefix ++ vector(u16, ip_sni ++ auth ++ versions)), .tls, null);
    try check(sniff.clientHello(tls13_prefix ++ vector(u16, auth ++ versions)), .tls, null);

    // QUIC v1 & v2 Initial carrying >1600B ML-KEM768 + ECH + GREASE version across 2 out-of-order packets.
    const Initial = @import("quic.zig").testing;
    const initial: Initial = .{ .token = "saved" };
    const early: Initial = .{ .token = "saved", .grease_quic_bit = true };
    const quic_grease_ver = "\x00\x2b" ++ vector(u16, vector(u8, "\x2a\x2a\x03\x04"));
    const q_ech_body = tls13_prefix ++ vector(u16, ech_sni ++ pq_groups ++ signatures ++ mlkem_share ++ quic_grease_ver ++ ech_ext ++ quic_params);
    const q_ech_hs = "\x01" ++ vector(u24, q_ech_body);
    try t.expect(q_ech_hs.len > 1500);
    const entries = &[_]sniff.Entry{.{ .protocol = .quic }};
    for ([_]u32{ 1, 0x6b3343cf }) |version| {
        var engine: sniff.Engine = .{};
        defer engine.deinit(t.allocator);
        var buf: [1200]u8 = undefined;
        try t.expect(try engine.feed(t.allocator, entries, udp, 443, initial.build(&buf, version, 1, 900, q_ech_hs[900..])) == .need_more);
        for ([_]usize{ 64, 1200 }) |size| {
            try t.expect(try engine.feed(t.failing_allocator, entries, udp, 443, early.zeroRtt(buf[0..size], version)) == .need_more);
        }
        try check(try engine.feed(t.allocator, entries, udp, 443, early.build(&buf, version, 0, 0, q_ech_hs[0..900])), .quic, "cloudflare-ech.com");
    }
}

test "QUIC v1 and v2 Initial authentication and reverse order CRYPTO to SNI" {
    const packet = @import("quic.zig").testing.packet;
    const entries = &[_]sniff.Entry{ .{ .protocol = .quic }, .{ .protocol = .dtls } };
    for ([_]u32{ 1, 0x6b3343cf }) |version| {
        var engine: sniff.Engine = .{};
        defer engine.deinit(t.allocator);
        var buf: [1200]u8 = undefined;
        try t.expect(try engine.feed(t.allocator, entries, udp, 443, packet(&buf, version, 1, 60, quic_hello[60..])) == .need_more);
        try t.expect(try engine.feed(t.allocator, entries, udp, 443, dtls_packet) == .not_applicable);
        try check(try engine.feed(t.allocator, entries, udp, 443, packet(&buf, version, 0, 0, quic_hello[0..60])), .quic, "example.org");
        buf[100] ^= 1;
        try negative(.quic, udp, &buf);
    }
}

test "QUIC requires TLS 1.3 without older versions, empty session ID and transport parameters" {
    const packet = @import("quic.zig").testing.packet;
    var buf: [1200]u8 = undefined;
    inline for (.{
        body[0..41],
        tls13_prefix ++ vector(u16, quic_ext),
        tls13_prefix ++ vector(u16, quic_ext ++ "\x00\x2b\x00\x03\x02\x03\x03"),
        tls13_prefix ++ vector(u16, quic_ext ++ "\x00\x2b\x00\x05\x04\x03\x04\x03\x03"),
        tls13_prefix ++ vector(u16, auth ++ versions),
        tls13_prefix[0..34] ++ "\x01x" ++ quic_body[35..],
    }) |bad| {
        try negative(.quic, udp, packet(&buf, 1, 0, 0, "\x01" ++ vector(u24, bad)));
    }
}

fn dtlsPacket(comptime data: []const u8) []const u8 {
    const msg = "\x01" ++ vector(u24, data)[0..3] ++ "\x00\x01\x00\x00\x00" ++ vector(u24, data);
    return "\x16\xfe\xff" ++ zeros[0..8] ++ vector(u16, msg);
}

const dtls_body = "\xfe\xfd" ++ random ++ "\x00\x02ab" ++ params ++ extensions;
const dtls_packet = dtlsPacket(dtls_body);
const dtls_header = dtls_packet[0..11] ++ "\x00\x2d" ++ dtls_packet[13..19];
const dtls_head = dtls_header ++ "\x00\x00\x00" ++ vector(u24, dtls_body[0..33]);
const dtls_tail = dtls_header ++ "\x00\x00\x21" ++ vector(u24, dtls_body[33..]);
const dtls_entries = &[_]sniff.Entry{.{ .protocol = .dtls }};

test "DTLS epoch zero, cookie and complete fragments" {
    try positive(.dtls, udp, dtls_packet, "example.org");
    for ([_]usize{ 2, 4, 12, 21, 24, 60 }) |i| {
        var bad = dtls_packet[0..dtls_packet.len].*;
        bad[i] = 0x80;
        try negative(.dtls, udp, &bad);
    }
    const ext = vector(u16, sni ++ auth ++ "\x00\x2b\x00\x03\x02\xfe\xfc");
    const rest = tls13_prefix[35..] ++ ext;
    try positive(.dtls, udp, comptime dtlsPacket("\xfe\xfd" ++ random ++ "\x00\x00" ++ rest), "example.org");
    try negative(.dtls, udp, comptime dtlsPacket("\xfe\xff" ++ random ++ "\x00\x00" ++ rest));
    try negative(.dtls, udp, comptime dtlsPacket(dtls_body[0..38] ++ rest));
}

test "DTLS rejects an empty datagram without losing pending fragments" {
    var state: @import("tls.zig").Dtls = .{};
    var name: [std.Io.net.HostName.max_len]u8 = undefined;
    try t.expect(try state.feed(dtls_head, &name) == .need_more);
    try t.expectError(error.Invalid, state.feed("", &name));
    const result = try state.feed(dtls_tail, &name);
    try t.expectEqualStrings("example.org", result.found.?);
}

test "DTLS reversed fragments, identical overlaps and complete retransmissions" {
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    try t.expect(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_tail) == .need_more);
    try t.expect(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_tail) == .need_more);
    try check(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_head), .dtls, "example.org");
    try check(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_packet), .dtls, "example.org");
    try negative(.dtls, udp, dtls_packet ++ "x");
}

test "stream sniffing and unrelated UDP traffic need no reassembly allocation" {
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.failing_allocator);
    const entries = &[_]sniff.Entry{ .{ .protocol = .quic }, .{ .protocol = .dtls }, .{ .protocol = .tls }, .{ .protocol = .http } };
    try check(try engine.feed(t.failing_allocator, entries, tcp, 443, record), .tls, "example.org");
    try check(try engine.feed(t.failing_allocator, entries, tcp, 80, request ++ "Host: a.test\r\n\r\n"), .http, "a.test");
    var buf: [1200]u8 = @splat(0);
    try t.expect(try engine.feed(t.failing_allocator, entries, udp, 443, &buf) == .not_applicable);
    const packet = @import("quic.zig").testing.packet(&buf, 1, 0, 0, quic_hello);
    try check(try engine.feed(t.failing_allocator, entries, udp, 443, packet), .quic, "example.org");
    try check(try engine.feed(t.failing_allocator, entries, udp, 443, dtls_packet), .dtls, "example.org");
    buf[buf.len - 1] ^= 1;
    try t.expect(try engine.feed(t.failing_allocator, entries, udp, 443, packet) == .not_applicable);
}

test "only QUIC and DTLS reassembly allocate datagram state" {
    try t.checkAllAllocationFailures(t.allocator, checkReassembly, .{});
}

fn checkReassembly(gpa: std.mem.Allocator) !void {
    var buf: [1200]u8 = undefined;
    const initial = @import("quic.zig").testing.packet(&buf, 1, 1, 60, quic_hello[60..]);
    for ([_][]const u8{ initial, dtls_tail }) |chunk| {
        var session: sniff.Session = .{
            .entries = &.{ .{ .protocol = .quic }, .{ .protocol = .dtls } },
            .l4 = udp,
            .port = 443,
            .deadline_ms = 1,
        };
        defer session.deinit(gpa);
        try t.expect(try session.feed(gpa, 0, chunk) == .need_more);
        const size = session.engine.bufferedBytes();
        try t.expect(try session.feedLimited(t.failing_allocator, 0, chunk, 0) == .need_more);
        session.deinit(gpa);
        try t.expect(try session.feedLimited(t.failing_allocator, 0, chunk, size - 1) == .not_applicable);
        try t.expectEqual(0, session.engine.bufferedBytes());
        try t.expect(try session.feedLimited(gpa, 0, chunk, size) == .need_more);
    }
}

test "DTLS rejects conflicting retransmissions and rolls back the entire datagram" {
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    try t.expect(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_head ++ "x") == .not_applicable);
    try t.expect(engine.datagram == .none);
    try t.expect(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_head) == .need_more);
    for ([_][]const u8{
        dtls_packet[0..18] ++ "\x02" ++ dtls_packet[19..],
        comptime dtlsPacket(dtls_body[0 .. dtls_body.len - extensions.len]),
        dtls_packet[0..27] ++ "x" ++ dtls_packet[28..],
        dtls_tail[0 .. dtls_tail.len - 1] ++ "\x00",
        dtls_tail[0 .. dtls_tail.len - 1] ++ "x" ++ "!",
        dtls_tail ++ dtls_head[0 .. dtls_head.len - 1] ++ "x",
    }) |bad| {
        try t.expect(try engine.feed(t.allocator, dtls_entries, udp, 443, bad) == .not_applicable);
        try t.expect(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_head) == .need_more);
    }
    try check(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_packet), .dtls, "example.org");
}

test "fuzz DTLS fragment sequences and recovery after rejected datagrams" {
    const length = "\xff\xff\x00\x00";
    const fragment_len = &[_]u8{ dtls_head.len, 0, 0, 0 };
    try t.fuzz({}, fuzzDtls, .{ .corpus = &.{
        length ++ dtls_tail,                                                             length ++ dtls_packet,                                                           length ++ dtls_tail ++ "x", length ++ dtls_head ++ dtls_tail,
        fragment_len ++ dtls_head ++ fragment_len ++ dtls_tail ++ length ++ dtls_packet, fragment_len ++ dtls_tail[0 .. dtls_tail.len - 1] ++ "." ++ length ++ dtls_tail,
    } });
}

fn fuzzDtls(_: void, smith: *t.Smith) !void {
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    try t.expect(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_head) == .need_more);
    var buf: [4096]u8 = undefined;
    for (0..3) |step| {
        const result = try engine.feed(t.allocator, dtls_entries, udp, 443, buf[0..smith.slice(&buf)]);
        if (step == 0 and result == .not_applicable) {
            try check(try engine.feed(t.allocator, dtls_entries, udp, 443, dtls_tail), .dtls, "example.org");
        } else if (result == .found) {
            try t.expectEqual(Protocol.dtls, result.found.protocol);
            if (result.found.domain) |name| _ = try @import("../domain.zig").domainName(name);
        }
    }
}

const request = "GET /path?q=a HTTP/1.1\r\n";
test "HTTP request line, unique Host and authority validation" {
    for ([_][]const u8{ "GEX", "HELO", "POSTX", "get", "CUSTOM /" }) |bad| try negative(.http, tcp, bad);
    try positive(.http, tcp, request ++ "Host: foo_bar.test.\r\n\r\n", "foo_bar.test");
    try positive(.http, tcp, request ++ "X: y\r\nhOsT:\tExample.org.:443 \r\n\r\n", "Example.org");
    try positive(.http, tcp, "OPTIONS * HTTP/1.0\r\n\r\n", null);
    try positive(.http, tcp, request ++ "Host: 127.0.0.1\r\n\r\n", null);
    try positive(.http, tcp, request ++ "Host: [::1]:80\r\n\r\n", null);
    try negative(.http, tcp, "GET invalid HTTP/1.1\r\nHost: x\r\n\r\n");
    for ([_][]const u8{ "", "a..b", "-a", "a-", "a:65536", "a:1_0", "[::1]:1_0", "[::1]:+80", "a:", "a\r\nHost: b", &@as([64]u8, @splat('a')) }) |value| {
        var buf: [160]u8 = undefined;
        try negative(.http, tcp, try std.mem.print(&buf, request ++ "Host: {s}\r\n\r\n", .{value}));
    }
    try negative(.http, tcp, request ++ "\r\n");
    try negative(.http, tcp, "GET  HTTP/1.1\r\nHost: a\r\n\r\n");
    try negative(.http, tcp, "GET / HTTP/2.0\r\nHost: a\r\n\r\n");
    try negative(.http, tcp, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); // RFC 9113 cleartext preface
}

test "HTTP target authority overrides Host even for IP literals" {
    const headers = " HTTP/1.1\r\nHost: proxy.test\r\n\r\n";
    try positive(.http, tcp, "GET http://Example.org.:8080/path?q=1" ++ headers, "Example.org");
    try positive(.http, tcp, "GET https://a.test?x=/ HTTP/1.0\r\n\r\n", "a.test");
    try positive(.http, tcp, "CONNECT tunnel.test:443" ++ headers, "tunnel.test");
    try positive(.http, tcp, "CONNECT [2001:db8::1]:443" ++ headers, null);
    try positive(.http, tcp, "GET http://127.0.0.1/" ++ headers, null);
    try positive(.http, tcp, "GET https://[::1]:8443/" ++ headers, null);
    try negative(.http, tcp, "GET http://a.test/ HTTP/1.1\r\n\r\n");
    try negative(.http, tcp, "CONNECT a.test:443 HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n");
    try negative(.http, tcp, "GET http://a.test/ HTTP/1.1\r\nHost: a:bad\r\n\r\n");
    inline for (.{ "CONNECT a.test", "CONNECT [::1]", "CONNECT a:65536", "GET http:///foo", "GET http://a:1_0/", "GET http://user@a/", "GET http://[::1]b/" }) |line| {
        try negative(.http, tcp, line ++ headers);
    }
}

const ping = "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";
const syn = "\x41\x01" ++ zeros[0..18] ++ "\x02\x04abcd\x00\x02xy";
test "BitTorrent handshake, DHT envelopes and uTP SYN extensions" {
    try positive(.bittorrent, tcp, "\x13BitTorrent protocol", null);
    try negative(.bittorrent, tcp, "\x13BitTorrent Protocol");
    try positive(.bittorrent, udp, ping, null);
    try positive(.bittorrent, udp, "d1:rd2:id20:abcdefghij01234567895:nodes0:e1:t1:x1:y1:re", null);
    try negative(.bittorrent, udp, "d1:rde1:t1:x1:y1:re");
    try negative(.bittorrent, udp, "d1:rd2:id19:abcdefghij012345678e1:t1:x1:y1:re");
    try negative(.bittorrent, udp, "d1:ade1:q4:ping1:t2:aa1:y1:qe");
    try negative(.bittorrent, udp, "d1:ad2:id21:abcdefghij01234567890e1:q4:ping1:t2:aa1:y1:qe");
    try negative(.bittorrent, udp, "d1:ad2:idi20ee1:q4:ping1:t2:aa1:y1:qe");
    inline for (.{ "le", "li201ee", "l3:2013:bade", "li201ei2ee", "li201e3:bad0:e" }) |list| {
        try negative(.bittorrent, udp, "d1:e" ++ list ++ "1:t1:x1:y1:ee");
    }
    try positive(.bittorrent, udp, "d1:eli201e3:bade1:t1:x1:y1:ee", null);
    try negative(.bittorrent, udp, "d1:t1:x1:y1:qe");
    try negative(.bittorrent, udp, "d9999999999999999999999999:xe");
    try negative(.bittorrent, udp, ping ++ "e");
    try positive(.bittorrent, udp, syn, null);
    try positive(.bittorrent, udp, "\x41" ++ zeros[0..19], null);
    try negative(.bittorrent, udp, "\x11" ++ zeros[0..19]);
    try negative(.bittorrent, udp, syn[0..20] ++ "\x00\x02xy");
}

const binding = "\x00\x01\x00\x00\x21\x12\xa4\x42" ++ zeros[0..12];
test "STUN TCP framing and padded attributes" {
    const padded = "\x00\x01\x00\x0c" ++ binding[4..] ++ "\x00\x06\x00\x01xabc\x00\x24\x00\x00";
    try positive(.stun, tcp, binding, null);
    try positive(.stun, tcp, padded, null);
    try positive(.stun, udp, padded, null);
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    try check(try engine.feed(t.allocator, &.{.{ .protocol = .stun }}, tcp, 3478, padded ++ binding), .stun, null);
    try negative(.stun, udp, padded ++ binding);
    try negative(.stun, tcp, "\x00\x01\x00\x00\x20");
    try negative(.stun, tcp, "\x00\x01\x00\x03");
    try negative(.stun, tcp, padded[0..22] ++ "\x00\x09");
    for ([_]u8{ tcp, udp }) |l4| {
        try negative(.stun, l4, padded[0..30] ++ "\x00\x01");
        try negative(.stun, l4, padded[0..22] ++ "\xff\xff" ++ zeros[0..8]);
    }
    try positive(.stun, udp, binding, null);
    try negative(.stun, udp, "\x80" ++ binding[1..]);
    try negative(.stun, udp, binding ++ "abcd");
    try negative(.stun, udp, "\x00\x01\x00\x01" ++ binding[4..] ++ "x");
    try negative(.stun, udp, zeros[0..20]);
}

test "NTP client stratum, extension fields and MAC boundaries" {
    const client = "\x23\x02" ++ zeros[0..46];
    const ext = "\x01\x02\x00\x10" ++ zeros[0..12];
    const last = "\x01\x02\x00\x1c" ++ zeros[0..24];
    const entries = &[_]sniff.Entry{.{ .protocol = .ntp }};
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    try positive(.ntp, udp, "\x23" ++ zeros[0..47], null);
    try positive(.ntp, udp, "\x1b\x01" ++ zeros[0..46], null);
    try positive(.ntp, udp, "\x23\x10" ++ zeros[0..46], null);
    // A shorter UDP datagram can itself be a complete NTP request.
    inline for (.{ zeros[0..4], zeros[0..20], zeros[0..24], last, ext ++ last, ext ++ zeros[0..20], ext ++ zeros[0..24] }) |tail| {
        try check(try engine.feed(t.allocator, entries, udp, 123, client ++ tail), .ntp, null);
    }
    try negative(.ntp, udp, client ++ ext);
    try negative(.ntp, udp, client ++ ext ++ ext);
    try negative(.ntp, udp, client ++ "abcd");
    try negative(.ntp, udp, client ++ zeros[0..12]);
    try negative(.ntp, udp, client ++ "\x00\x00\x00\x0c" ++ zeros[0..8] ++ last);
    try negative(.ntp, udp, client ++ "\x00\x00\x00\x1d" ++ zeros[0..28]);
    try negative(.ntp, udp, client ++ "\x00\x00\x00\x20" ++ zeros[0..24]);
    try negative(.ntp, udp, "\x2b" ++ zeros[0..47]);
    try negative(.ntp, udp, "\x24" ++ zeros[0..47]);
    try negative(.ntp, udp, "\x23\x11" ++ zeros[0..46]);
}

const cr = "\x03\x00\x00\x0b\x06\xe0" ++ zeros[0..5];
test "fuzz fragment overlap and contiguous prefix" {
    const length = "\xff\xff\x00\x00";
    const first = "\x00\x03abc";
    const second = "\x02\x03cde";
    const conflict = "\x00\x01x";
    try t.fuzz({}, struct {
        fn run(_: void, smith: *t.Smith) !void {
            var parts: @import("fragments.zig") = .{};
            var model: [128]?u8 = @splat(null);
            var bytes: [4096]u8 = undefined;
            var input = bytes[0..smith.slice(&bytes)];
            for (0..parts.ranges.len) |_| {
                if (input.len < 3) break;
                const start = input[0] % model.len;
                const len = @min(input[1], input.len - 2, model.len - start);
                const fragment = input[2..][0..len];
                input = input[2 + len ..];
                const region = model[start..][0..fragment.len];
                for (region, fragment) |old, b| {
                    if (old != null and old.? != b) {
                        try t.expectError(error.Invalid, parts.add(start, fragment));
                        break;
                    }
                } else {
                    try parts.add(start, fragment);
                    for (region, fragment) |*cell, b| cell.* = b;
                }
                const prefix = parts.contiguous();
                const end = std.mem.findScalar(?u8, &model, null) orelse model.len;
                try t.expectEqual(end, prefix.len);
                for (prefix, 0..) |b, i| try t.expectEqual(model[i].?, b);
            }
        }
    }.run, .{ .corpus = &.{ length ++ second ++ first ++ conflict ++ first, length ++ first ++ second ++ second } });
}

test "fuzz sniffers individually without priority masking" {
    const length = "\xff\xff\x00\x00";
    try t.fuzz({}, fuzzSniff, .{ .corpus = &.{
        length ++ record, length ++ body, length ++ dtls_packet, length ++ request ++ "Host: a.test\r\n\r\n",
        length ++ ping,   length ++ syn,  length ++ binding,     length ++ "\x23" ++ zeros[0..47],
    } });
}

fn fuzzSniff(_: void, smith: *t.Smith) !void {
    var buf: [4096]u8 = undefined;
    const bytes = buf[0..smith.slice(&buf)];
    _ = sniff.clientHello(bytes);
    var engine: sniff.Engine = .{};
    defer engine.deinit(t.allocator);
    inline for (std.meta.tags(Protocol)) |protocol| {
        inline for (.{ tcp, udp }) |l4| {
            if (protocol.supports(l4)) {
                const entries = &[_]sniff.Entry{.{ .protocol = protocol }};
                if (l4 == tcp) {
                    var n: usize = 0;
                    while (n < bytes.len) {
                        if (try engine.feed(t.allocator, entries, tcp, 1, bytes[0..n]) != .need_more) break;
                        n += 1 + smith.index(bytes.len - n);
                    }
                }
                const result = try engine.feed(t.allocator, entries, l4, 1, bytes);
                if (result == .found) {
                    try t.expectEqual(protocol, result.found.protocol);
                    if (result.found.domain) |name| _ = try @import("../domain.zig").domainName(name);
                }
            }
        }
    }
}
