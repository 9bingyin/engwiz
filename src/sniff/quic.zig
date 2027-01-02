const std = @import("std");
const State = @This();
const Aes = std.crypto.core.aes.Aes128;
const Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const expand = std.crypto.tls.hkdfExpandLabel;
const v2 = 0x6b3343cf;
const Fragments = @import("fragments.zig");
const max_crypto = Fragments.capacity;
const max_datagram = 65535;
// Per-Initial sniffing budget, including headers, token, tag and padding.
const max_initial = max_crypto + 2048;
const Invalid = error{Invalid};

pub const Result = union(enum) { hello: []const u8, need_more, not_applicable };

version: u32 = 0,
keys: Keys = undefined,
scid: Cid = undefined,
key_dcid: Cid = undefined,
server_dcid: ?Cid = null,
token_hash: [32]u8 = undefined,
retried: bool = false,
expected: u64 = 0,
crypto: Fragments = .{},

const Cid = struct {
    bytes: [20]u8,
    len: u8,

    fn init(id: []const u8) Cid {
        var cid: Cid = .{ .bytes = undefined, .len = @intCast(id.len) };
        @memcpy(cid.bytes[0..id.len], id);
        return cid;
    }

    fn matches(cid: Cid, id: []const u8) bool {
        return std.mem.eql(u8, cid.bytes[0..cid.len], id);
    }
};

const Reader = struct {
    rest: []const u8,

    fn take(r: *Reader, n: u64) Invalid![]const u8 {
        if (n > r.rest.len) return error.Invalid;
        const bytes = r.rest[0..@intCast(n)];
        r.rest = r.rest[bytes.len..];
        return bytes;
    }

    fn byte(r: *Reader) Invalid!u8 {
        return (try r.take(1))[0];
    }

    fn varInt(r: *Reader) Invalid!u64 {
        const first = try r.byte();
        const len = @as(u8, 1) << @intCast(first >> 6);
        var value: u64 = first & 0x3f;
        for (try r.take(len - 1)) |b| value = value << 8 | b;
        return value;
    }

    fn cid(r: *Reader) Invalid![]const u8 {
        const len = try r.byte();
        if (len > 20) return error.Invalid;
        return r.take(len);
    }

    fn ack(r: *Reader, ecn: bool) Invalid!void {
        var largest = try r.varInt();
        _ = try r.varInt();
        var ranges = try r.varInt();
        while (true) {
            const range = try r.varInt();
            if (range > largest) return error.Invalid;
            if (ranges == 0) break;
            const gap = try r.varInt();
            if (gap + 2 > largest - range) return error.Invalid;
            largest -= range + gap + 2;
            ranges -= 1;
        }
        if (ecn) for (0..3) |_| {
            _ = try r.varInt();
        };
    }
};

const Keys = struct {
    key: [16]u8,
    iv: [12]u8,
    hp: [16]u8,

    fn init(version: u32, dcid: []const u8) Keys {
        const salt = if (version == v2)
            "\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9"
        else
            "\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a";
        const client = expand(Hkdf, Hkdf.extract(salt, dcid), "client in", "", 32);
        return .{
            .key = expand(Hkdf, client, if (version == v2) "quicv2 key" else "quic key", "", 16),
            .iv = expand(Hkdf, client, if (version == v2) "quicv2 iv" else "quic iv", "", 12),
            .hp = expand(Hkdf, client, if (version == v2) "quicv2 hp" else "quic hp", "", 16),
        };
    }

    fn mask(keys: Keys, sample: *const [16]u8) [16]u8 {
        var block: [16]u8 = undefined;
        Aes.initEnc(keys.hp).encrypt(&block, sample);
        return block;
    }

    fn nonce(keys: Keys, pn: u64) [12]u8 {
        var iv = keys.iv;
        std.mem.writeInt(u64, iv[4..], std.mem.readInt(u64, iv[4..], .big) ^ pn, .big);
        return iv;
    }
};

// RFC 9000 Appendix A.3: select the packet number nearest the next expected one.
fn packetNumber(expected: u64, bytes: []const u8) Invalid!u64 {
    const low = std.mem.readVarInt(u64, bytes, .big);
    const window = @as(u64, 1) << @intCast(bytes.len * 8);
    const candidate = (expected & ~(window - 1)) | low;
    const limit = 1 << 62;
    if (candidate + window / 2 <= expected and candidate + window < limit) return candidate + window;
    if (candidate > expected + window / 2 and candidate >= window) return candidate - window;
    if (candidate >= limit) return error.Invalid;
    return candidate;
}

fn frames(crypto: *Fragments, plaintext: []const u8) Invalid!?usize {
    const previous_count = crypto.count;
    errdefer crypto.count = previous_count;
    var r: Reader = .{ .rest = plaintext };
    while (r.rest.len != 0) {
        const kind = try r.byte();
        switch (kind) {
            0, 1 => {},
            2, 3 => try r.ack(kind == 3),
            6 => {
                const offset = try r.varInt();
                try crypto.add(offset, try r.take(try r.varInt()));
            },
            else => return error.Invalid,
        }
    }
    const prefix = crypto.contiguous();
    if (prefix.len != 0 and prefix[0] != 1) return error.Invalid;
    if (prefix.len < 4) return null;
    const len = std.mem.readInt(u24, prefix[1..4], .big);
    if (len == 0 or len > max_crypto - 4) return error.Invalid;
    if (prefix.len < len + 4) return null;
    return len;
}

// RFC 9287: ignore the QUIC bit for dispatch only. It remains part of the AAD.
fn packetKind(first: u8, version: u32) enum { initial, zero_rtt, other } {
    const initial: u8, const zero_rtt: u8 = switch (version) {
        1 => .{ 0x80, 0x90 },
        v2 => .{ 0x90, 0xa0 },
        else => return .other,
    };
    const kind = first & 0xb0;
    if (kind == initial) return .initial;
    if (kind == zero_rtt) return .zero_rtt;
    return .other;
}

fn readPacket(self: *State, r: *Reader, datagram_dcid: *?[]const u8) !Result {
    const packet = r.rest;
    const first = try r.byte();
    const version = std.mem.readInt(u32, (try r.take(4))[0..4], .big);
    const first_initial = self.version == 0;
    if (!first_initial and self.version != version) return error.Invalid;
    const kind = packetKind(first, version);
    if (kind == .other or (first_initial and kind != .initial)) return error.Invalid;
    const dcid = try r.cid();
    const scid = try r.cid();

    // RFC 9000 §17.2.3 and RFC 9369 §3.2: skip opaque 0-RTT by Length,
    // without reading a token or touching Initial packet numbers and CRYPTO.
    const token = if (kind == .initial) try r.take(try r.varInt()) else "";
    const length = try r.varInt();
    const pn_start = packet.len - r.rest.len;
    const body = try r.take(length);
    // RFC 9000 §12.2: only combine packets with the first packet's wire DCID.
    if (datagram_dcid.*) |id| {
        if (!std.mem.eql(u8, id, dcid)) return .need_more;
    } else datagram_dcid.* = dcid;
    if (!first_initial and !self.scid.matches(scid)) return error.Invalid;
    if (body.len < 4 + 16) return error.Invalid;
    if (kind == .zero_rtt) return .need_more;
    if (pn_start + body.len > max_initial) return error.Invalid;
    if (first_initial and token.len == 0 and dcid.len < 8) return error.Invalid;

    // RFC 9000 §§7.2, 8.1.3, 17.2.5; RFC 9001 §5.2. A server Initial
    // changes only the wire DCID. Retry replaces the token and key DCID
    // once, without resetting the packet number space.
    var token_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &token_hash, .{});
    const retry = !first_initial and !std.mem.eql(u8, &self.token_hash, &token_hash);
    const changed = !first_initial and !self.key_dcid.matches(dcid);
    if (retry) {
        if (!changed or token.len == 0 or self.retried or self.server_dcid != null) return error.Invalid;
    } else if (changed) {
        if (self.server_dcid) |id| if (!id.matches(dcid)) return error.Invalid;
    }
    const keys = if (first_initial or retry) Keys.init(version, dcid) else self.keys;
    const mask = keys.mask(body[4..20]);
    const clear = first ^ (mask[0] & 0x0f);
    if (clear & 0x0c != 0) return error.Invalid;
    const pn_len = (clear & 3) + 1;
    const tag_start = body.len - Gcm.tag_length;
    if (pn_len >= tag_start) return error.Invalid;

    var scratch: [max_initial]u8 = undefined;
    const header = scratch[0 .. pn_start + pn_len];
    @memcpy(header, packet[0..header.len]);
    header[0] = clear;
    for (header[pn_start..], 1..) |*b, i| b.* ^= mask[i];
    const pn = try packetNumber(self.expected, header[pn_start..]);
    const plaintext = scratch[header.len .. pn_start + tag_start];
    try Gcm.decrypt(plaintext, body[pn_len..tag_start], body[tag_start..][0..16].*, header, keys.nonce(pn), keys.key);
    if (retry and pn < self.expected) return error.Invalid;
    var fresh: Fragments = .{};
    const hello_len = try frames(if (retry) &fresh else &self.crypto, plaintext);
    if (retry) self.crypto = fresh;
    self.expected = @max(self.expected, pn + 1);
    if (first_initial or retry) {
        self.version = version;
        self.keys = keys;
        self.scid = .init(scid);
        self.key_dcid = .init(dcid);
        self.token_hash = token_hash;
        self.retried = retry;
    } else if (changed and self.server_dcid == null) {
        self.server_dcid = .init(dcid);
    }
    const len = hello_len orelse return .need_more;
    return .{ .hello = self.crypto.bytes[4..][0..len] };
}

/// One client-to-server flow per State. Without server packets we can
/// infer, not validate, Retry. Initial keys are public: identical client
/// IDs, token and key context cannot distinguish a reused flow or forgery.
pub fn feed(self: *State, datagram: []const u8) Result {
    // RFC 9000 §14.1 requires 1200 bytes for every client Initial datagram.
    // As a passive sniffer, tolerate short continuations only after authentication.
    if (datagram.len > max_datagram or (self.version == 0 and datagram.len < 1200)) return .not_applicable;
    var r: Reader = .{ .rest = datagram };
    var dcid: ?[]const u8 = null;
    while (true) {
        const packet = r.rest;
        const result = self.readPacket(&r, &dcid) catch {
            // RFC 9000 §14.1 permits invalid padding packets, not a damaged
            // Initial identified by either the flow version or the wire version.
            if (packet.len == datagram.len or packetKind(packet[0], self.version) == .initial) return .not_applicable;
            if (packet.len >= 5 and packetKind(packet[0], std.mem.readInt(u32, packet[1..5], .big)) == .initial) return .not_applicable;
            return .need_more;
        };
        if (result != .need_more or r.rest.len == 0) return result;
    }
}

pub const testing = if (@import("builtin").is_test or @hasDecl(@import("root"), "engwiz_integration")) struct {
    pub const original = "\x83\x94\xc8\xf0\x3e\x51\x57\x08";
    dcid: []const u8 = original,
    scid: []const u8 = "",
    token: []const u8 = "",
    key_dcid: ?[]const u8 = null,
    grease_quic_bit: bool = false,
    pad: bool = true,

    fn varInt(out: []u8, value: usize) usize {
        if (value < 64) {
            out[0] = @intCast(value);
            return 1;
        }
        if (value < 16384) {
            std.mem.writeInt(u16, out[0..2], @intCast(value | 0x4000), .big);
            return 2;
        }
        std.mem.writeInt(u32, out[0..4], @intCast(value | 0x80000000), .big);
        return 4;
    }

    pub fn packet(out: []u8, version: u32, pn: u32, offset: u16, crypto: []const u8) []const u8 {
        return build(.{}, out, version, pn, offset, crypto);
    }

    fn longHeader(opts: @This(), out: []u8, version: u32, flags: u8) usize {
        out[0] = if (opts.grease_quic_bit) flags & ~@as(u8, 0x40) else flags;
        std.mem.writeInt(u32, out[1..5], version, .big);
        var i: usize = 5;
        for ([_][]const u8{ opts.dcid, opts.scid }) |field| {
            i += varInt(out[i..], field.len);
            @memcpy(out[i..][0..field.len], field);
            i += field.len;
        }
        return i;
    }

    pub fn zeroRtt(opts: @This(), out: []u8, version: u32) []const u8 {
        const i = opts.longHeader(out, version, if (version == v2) 0xe3 else 0xd3);
        const len = out.len - i - 2;
        std.debug.assert(len < 16384);
        std.mem.writeInt(u16, out[i..][0..2], @intCast(0x4000 | len), .big);
        @memset(out[i + 2 ..], 0xa5);
        return out;
    }

    pub fn build(opts: @This(), out: []u8, version: u32, pn: u32, offset: u16, crypto: []const u8) []const u8 {
        var i = opts.longHeader(out, version, if (version == v2) 0xd3 else 0xc3);
        i += varInt(out[i..], opts.token.len);
        @memcpy(out[i..][0..opts.token.len], opts.token);
        i += opts.token.len;

        var payload: [max_crypto + 9]u8 = undefined;
        payload[0] = 6;
        var pos = 1 + varInt(payload[1..], offset);
        pos += varInt(payload[pos..], crypto.len);
        @memcpy(payload[pos..][0..crypto.len], crypto);
        pos += crypto.len;

        const overhead = i + 2 + 4 + Gcm.tag_length;
        const len = if (opts.pad) @max(pos, 1200 -| overhead) else pos;
        @memset(payload[pos..len], 0);
        const pn_start = i + varInt(out[i..], 4 + len + Gcm.tag_length);
        const header = out[0 .. pn_start + 4];
        std.mem.writeInt(u32, header[pn_start..][0..4], pn, .big);
        const keys = Keys.init(version, opts.key_dcid orelse opts.dcid);
        const body = out[header.len..];
        Gcm.encrypt(body[0..len], body[len..][0..16], payload[0..len], header, keys.nonce(pn), keys.key);
        const mask = keys.mask(body[0..16]);
        header[0] ^= mask[0] & 0x0f;
        for (header[pn_start..], 1..) |*b, j| b.* ^= mask[j];
        return out[0 .. header.len + len + Gcm.tag_length];
    }
} else void;

test "short packet numbers across a wrap" {
    try std.testing.expectEqual(256, try packetNumber(255, "\x00"));
    try std.testing.expectEqual(254, try packetNumber(257, "\xfe"));
}

test "ACK_ECN and multiple CRYPTO frames, rollback on truncated varint" {
    var state: State = .{};
    try std.testing.expectError(error.Invalid, frames(&state.crypto, "\x06\x04\x01x\x06\xff"));
    const len = try frames(&state.crypto, "\x03\x05\x00\x01\x01\x00\x02\x00\x00\x00" ++
        "\x06\x04\x01a\x01\x06\x00\x04\x01\x00\x00\x01");
    try std.testing.expectEqualStrings("a", state.crypto.bytes[4..][0..len.?]);
}

test {
    _ = @import("quic_test.zig");
}
