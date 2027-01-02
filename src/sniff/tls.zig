const std = @import("std");
const mem = std.mem;
const parse = @import("parse.zig");
const Result = parse.Result;
const prefix = parse.prefix;
const HostName = std.Io.net.HostName;
const Fragments = @import("fragments.zig");
const be16 = parse.be16;
const domainName = parse.domainName;
const Protocol = enum { tls, dtls, quic };

const ParseError = error{ Invalid, Incomplete };

// A bounded view of handshake bytes. Only TCP has record headers between chunks.
const Cursor = struct {
    chunk: []const u8,
    records: ?[]const u8 = null,
    left: usize,

    fn init(bytes: []const u8) Cursor {
        return .{ .chunk = bytes, .left = bytes.len };
    }

    fn refill(self: *Cursor) ParseError!void {
        const b = self.records orelse return error.Invalid;
        if (!prefix(b, "\x16\x03")) return error.Invalid;
        if (b.len < 5) return error.Incomplete;
        const len: usize = be16(b[3..]);
        if (len == 0 or len > 1 << 14) return error.Invalid;
        if (b.len - 5 < len) return error.Incomplete;
        self.chunk = b[5..][0..len];
        self.records = b[5 + len ..];
    }

    fn int(self: *Cursor, comptime T: type) ParseError!T {
        const n = @bitSizeOf(T) / 8;
        if (n > self.left) return error.Invalid;
        self.left -= n;
        var bytes: [n]u8 = undefined;
        for (&bytes) |*byte| {
            if (self.chunk.len == 0) try self.refill();
            byte.* = self.chunk[0];
            self.chunk = self.chunk[1..];
        }
        return mem.readInt(T, &bytes, .big);
    }

    fn take(self: *Cursor, len: usize) ParseError!Cursor {
        if (len > self.left) return error.Invalid;
        var part = self.*;
        part.left = len;
        self.left -= len;
        var remaining = len;
        while (remaining != 0) {
            if (self.chunk.len == 0) try self.refill();
            const n = @min(remaining, self.chunk.len);
            self.chunk = self.chunk[n..];
            remaining -= n;
        }
        return part;
    }

    fn vector(self: *Cursor, comptime T: type) ParseError!Cursor {
        const len = try self.int(T);
        return self.take(len);
    }
};

pub fn detect(bytes: []const u8, scratch: *[HostName.max_len]u8) Result {
    return records(bytes, scratch) catch |err| switch (err) {
        error.Incomplete => .need_more,
        error.Invalid => .not_applicable,
    };
}

fn records(bytes: []const u8, scratch: *[HostName.max_len]u8) ParseError!Result {
    var stream: Cursor = .{ .chunk = "", .records = bytes, .left = 4 };
    if (try stream.int(u8) != 1) return error.Invalid;
    const len = try stream.int(u24);
    const max_client_hello_len = 34 + 33 + 65536 + 256 + 65537;
    if (len < 41 or len > max_client_hello_len) return error.Invalid;
    stream.left = len;
    return .{ .found = try parseHello(.tls, stream, scratch) };
}

pub const Dtls = struct {
    seq: u16 = 0,
    len: u24 = 0,
    body: Fragments = .{},

    // A zero aggregate initializer can clear the entire reassembly buffer.
    pub fn init() Dtls {
        var state: Dtls = undefined;
        state.seq = 0;
        state.len = 0;
        state.body.count = 0;
        return state;
    }

    pub fn feed(state: *Dtls, bytes: []const u8, scratch: *[HostName.max_len]u8) ParseError!Result {
        if (bytes.len < 13 + 12 + 1 or bytes[0] != 22) return error.Invalid;
        const previous = state.body.count;
        // Fragments.add only appends ranges and never changes covered bytes.
        errdefer state.body.count = previous;

        var packet = Cursor.init(bytes);
        while (packet.left != 0) {
            if (try packet.int(u8) != 22 or !dtlsVersion(try packet.int(u16)) or try packet.int(u16) != 0) return error.Invalid;
            _ = try packet.take(6);
            var record = try packet.vector(u16);
            if (record.left == 0 or record.left > 1 << 14) return error.Invalid;
            while (record.left != 0) {
                if (try record.int(u8) != 1) return error.Invalid;
                const len = try record.int(u24);
                const seq = try record.int(u16);
                const offset = try record.int(u24);
                const part = try record.vector(u24);
                if (len < 42 or len > Fragments.capacity or offset > len or part.left == 0 or part.left > len - offset) return error.Invalid;
                if (state.len == 0) {
                    state.seq = seq;
                    state.len = len;
                }
                if (state.seq != seq or state.len != len) return error.Invalid;
                try state.body.add(offset, part.chunk[0..part.left]);
            }
        }
        const joined = state.body.contiguous();
        std.debug.assert(joined.len <= state.len);
        if (joined.len == state.len) return datagramHello(.dtls, joined, scratch);
        return .need_more;
    }
};

fn dtlsVersion(version: u16) bool {
    return version == 0xfeff or version == 0xfefd;
}

pub fn clientHello(body: []const u8) ParseError!?[]const u8 {
    return parseHello(.tls, Cursor.init(body), null);
}

pub fn datagramHello(protocol: Protocol, body: []const u8, scratch: *[HostName.max_len]u8) ParseError!Result {
    if (try parseHello(protocol, Cursor.init(body), null)) |name| {
        @memcpy(scratch[0..name.len], name);
        return .{ .found = scratch[0..name.len] };
    }
    return .{ .found = null };
}

fn parseHello(protocol: Protocol, body: Cursor, scratch: ?[]u8) ParseError!?[]const u8 {
    var hello = body;
    const version = try hello.int(u16);
    if (protocol == .dtls) {
        if (!dtlsVersion(version)) return error.Invalid;
    } else if (version < 0x0301 or version > 0x0303) return error.Invalid;
    _ = try hello.take(32);
    const session = try hello.vector(u8);
    if (session.left > 32 or (protocol == .quic and session.left != 0)) return error.Invalid;
    const cookie_len = if (protocol == .dtls) (try hello.vector(u8)).left else 0;
    const suites = try hello.vector(u16);
    if (suites.left == 0 or suites.left % 2 != 0) return error.Invalid;
    var compression = try hello.vector(u8);
    const compression_len = compression.left;
    var has_null = false;
    while (compression.left != 0) {
        if (try compression.int(u8) == 0) has_null = true;
    }
    if (!has_null) return error.Invalid;
    if (hello.left == 0 and protocol != .quic) return null;
    var extensions = try hello.vector(u16);
    if (hello.left != 0) return error.Invalid;
    const Extension = std.crypto.tls.ExtensionType;
    var seen: std.bit_set.Static(1 << 16) = .empty;
    var domain: ?[]const u8 = null;
    var offers_13 = false;
    while (extensions.left != 0) {
        const kind = try extensions.int(u16);
        if (seen.isSet(kind)) return error.Invalid;
        seen.set(kind);
        var ext = try extensions.vector(u16);
        switch (@as(Extension, @fromBackingInt(kind))) {
            .server_name => domain = try serverName(&ext, scratch),
            .supported_versions => offers_13 = try supportedVersions(protocol, &ext),
            .pre_shared_key => if (extensions.left != 0) return error.Invalid,
            else => {},
        }
    }
    if (seen.isSet(@backingInt(Extension.quic_transport_parameters)) != (protocol == .quic)) return error.Invalid;
    if (protocol == .quic and !offers_13) return error.Invalid;
    if (offers_13) {
        const legacy: u16 = if (protocol == .dtls) 0xfefd else 0x0303;
        if (version != legacy or compression_len != 1 or cookie_len != 0) return error.Invalid;
        const groups = seen.isSet(@backingInt(Extension.supported_groups));
        if (groups != seen.isSet(@backingInt(Extension.key_share))) return error.Invalid;
        if (seen.isSet(@backingInt(Extension.pre_shared_key))) {
            if (!seen.isSet(@backingInt(Extension.psk_key_exchange_modes))) return error.Invalid;
        } else if (!groups or !seen.isSet(@backingInt(Extension.signature_algorithms))) return error.Invalid;
    }
    return domain;
}

fn supportedVersions(protocol: Protocol, ext: *Cursor) ParseError!bool {
    var versions = try ext.vector(u8);
    if (ext.left != 0 or versions.left == 0 or versions.left % 2 != 0) return error.Invalid;
    const version_13: u16 = if (protocol == .dtls) 0xfefc else 0x0304;
    var offers_13 = false;
    while (versions.left != 0) {
        const offered = try versions.int(u16);
        if (protocol == .quic and offered >= 0x0300 and offered < 0x0304) return error.Invalid;
        if (offered == version_13) offers_13 = true;
    }
    return offers_13;
}

fn serverName(ext: *Cursor, scratch: ?[]u8) ParseError!?[]const u8 {
    var names = try ext.vector(u16);
    if (ext.left != 0 or try names.int(u8) != 0) return error.Invalid;
    var name = try names.vector(u16);
    if (names.left != 0 or name.left == 0 or name.left > HostName.max_len) return error.Invalid;
    const raw = if (name.left <= name.chunk.len) name.chunk[0..name.left] else blk: {
        const out = (scratch orelse return error.Invalid)[0..name.left];
        for (out) |*c| c.* = try name.int(u8);
        break :blk out;
    };
    if (raw[raw.len - 1] == '.') return null;
    return domainName(raw);
}
