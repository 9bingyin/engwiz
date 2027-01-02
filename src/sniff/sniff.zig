const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const ascii = std.ascii;
const HostName = std.Io.net.HostName;
const tcp = std.os.linux.IPPROTO.TCP;
const udp = std.os.linux.IPPROTO.UDP;
const Quic = @import("quic.zig");
const Fragments = @import("fragments.zig");

pub const Protocol = enum {
    tls,
    http,
    quic,
    dtls,
    bittorrent,
    stun,
    ntp,

    pub fn supports(self: Protocol, l4: u8) bool {
        return switch (self) {
            .tls, .http => l4 == tcp,
            .quic, .dtls, .ntp => l4 == udp,
            .bittorrent, .stun => l4 == tcp or l4 == udp,
        };
    }

    pub fn hasDomain(self: Protocol) bool {
        return switch (self) {
            .tls, .http, .quic, .dtls => true,
            else => false,
        };
    }
};

pub const PortRange = struct { first: u16, last: u16 };
pub const Entry = struct {
    protocol: Protocol,
    ports: []const PortRange = &.{},

    pub fn accepts(self: Entry, l4: u8, port: u16) bool {
        if (!self.protocol.supports(l4)) return false;
        for (self.ports) |range| {
            if (port >= range.first and port <= range.last) return true;
        }
        return self.ports.len == 0;
    }
};

pub const Result = union(enum) {
    found: struct { protocol: Protocol, domain: ?[]const u8 },
    need_more,
    not_applicable,
};

fn found(protocol: Protocol, domain: ?[]const u8) Result {
    return .{ .found = .{ .protocol = protocol, .domain = domain } };
}

pub const Session = struct {
    entries: []const Entry,
    l4: u8,
    port: u16,
    deadline_ms: i64,
    projection: ?@import("../net/abi.zig").Projection = null,
    engine: Engine = .{},

    pub fn deinit(self: *Session, gpa: Allocator) void {
        self.engine.deinit(gpa);
    }

    pub fn feed(self: *Session, gpa: Allocator, now_ms: i64, bytes: []const u8) !Result {
        return self.feedLimited(gpa, now_ms, bytes, std.math.maxInt(usize));
    }

    pub fn feedLimited(self: *Session, gpa: Allocator, now_ms: i64, bytes: []const u8, room: usize) !Result {
        if (now_ms >= self.deadline_ms) return .not_applicable;
        return self.engine.feedLimited(gpa, self.entries, self.l4, self.port, bytes, room);
    }
};

pub const Engine = struct {
    const Dtls = struct { seq: u16, len: u24, body: Fragments = .{} };

    datagram: union(enum) { none, quic: *Quic, dtls: *Dtls } = .none,
    name: [HostName.max_len]u8 = undefined,

    pub fn bufferedBytes(self: *const Engine) usize {
        return switch (self.datagram) {
            .none => 0,
            inline else => |state| @sizeOf(@TypeOf(state.*)),
        };
    }

    pub fn deinit(self: *Engine, gpa: Allocator) void {
        switch (self.datagram) {
            .none => {},
            inline else => |state| gpa.destroy(state),
        }
        self.datagram = .none;
    }

    fn quic(self: *Engine, gpa: Allocator, bytes: []const u8, room: usize) !Result {
        var first: Quic = .{};
        const state = switch (self.datagram) {
            .dtls => return .not_applicable,
            .quic => |state| state,
            .none => &first,
        };
        switch (state.feed(bytes)) {
            .hello => |body| return self.hello(.quic, body) catch .not_applicable,
            .need_more => {
                if (state == &first) {
                    if (room < @sizeOf(Quic)) return error.ReassemblyLimit;
                    const saved = try gpa.create(Quic);
                    saved.* = first;
                    self.datagram = .{ .quic = saved };
                }
                return .need_more;
            },
            .not_applicable => return .not_applicable,
        }
    }

    fn hello(self: *Engine, protocol: Protocol, body: []const u8) ParseError!Result {
        var result = try parseHello(protocol, Cursor.init(body), null);
        if (result.found.domain) |name| {
            @memcpy(self.name[0..name.len], name);
            result.found.domain = self.name[0..name.len];
        }
        return result;
    }

    // Feed the cumulative TCP prefix or one UDP datagram. A domain borrows
    // the input or this flow's state until the next feed.
    pub fn feed(self: *Engine, gpa: Allocator, entries: []const Entry, l4: u8, port: u16, bytes: []const u8) !Result {
        return self.feedLimited(gpa, entries, l4, port, bytes, std.math.maxInt(usize));
    }

    fn feedLimited(self: *Engine, gpa: Allocator, entries: []const Entry, l4: u8, port: u16, bytes: []const u8, room: usize) !Result {
        for (entries) |entry| {
            if (!entry.accepts(l4, port)) continue;
            const result: Result = switch (entry.protocol) {
                .tls => tls(bytes, &self.name) catch |err| switch (err) {
                    error.Incomplete => .need_more,
                    error.Invalid => .not_applicable,
                },
                .quic => self.quic(gpa, bytes, room) catch |err| switch (err) {
                    error.ReassemblyLimit => return .not_applicable,
                    error.OutOfMemory => return err,
                },
                .dtls => dtls(self, gpa, bytes, room) catch |err| switch (err) {
                    error.ReassemblyLimit => return .not_applicable,
                    error.OutOfMemory => return err,
                    error.Invalid, error.Incomplete => .not_applicable,
                },
                .http => http(bytes),
                .bittorrent => bittorrent(l4, bytes),
                .stun => stun(l4, bytes),
                .ntp => if (ntp(bytes)) found(.ntp, null) else .not_applicable,
            };
            if (result != .not_applicable) return result;
        }
        return .not_applicable;
    }
};

fn domainName(raw: []const u8) error{Invalid}!?[]const u8 {
    const name = mem.cutSuffix(u8, raw, ".") orelse raw;
    if (std.Io.net.IpAddress.parse(name, 0)) |_| return null else |_| {}
    const valid = @import("../route/policy.zig").domainName(.exact, raw) catch return error.Invalid;
    var labels = mem.splitScalar(u8, valid, '.');
    while (labels.next()) |label| if (label[0] == '-' or label[label.len - 1] == '-') return error.Invalid;
    return valid;
}

fn be16(bytes: []const u8) u16 {
    return mem.readInt(u16, bytes[0..2], .big);
}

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

fn tls(bytes: []const u8, scratch: []u8) ParseError!Result {
    var stream: Cursor = .{ .chunk = "", .records = bytes, .left = 4 };
    if (try stream.int(u8) != 1) return error.Invalid;
    const len = try stream.int(u24);
    const max_client_hello_len = 34 + 33 + 65536 + 256 + 65537;
    if (len < 41 or len > max_client_hello_len) return error.Invalid;
    stream.left = len;
    return parseHello(.tls, stream, scratch);
}

fn dtls(engine: *Engine, gpa: Allocator, bytes: []const u8, room: usize) !Result {
    if (bytes.len < 13 + 12 + 1 or bytes[0] != 22) return error.Invalid;
    var first: Engine.Dtls = .{ .seq = 0, .len = 0 };
    const state = switch (engine.datagram) {
        .quic => return error.Invalid,
        .dtls => |state| state,
        .none => &first,
    };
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
    if (joined.len == state.len) return engine.hello(.dtls, joined);
    if (state == &first) {
        if (room < @sizeOf(Engine.Dtls)) return error.ReassemblyLimit;
        const saved = try gpa.create(Engine.Dtls);
        saved.* = first;
        engine.datagram = .{ .dtls = saved };
    }
    return .need_more;
}

fn dtlsVersion(version: u16) bool {
    return version == 0xfeff or version == 0xfefd;
}

pub fn clientHello(body: []const u8) Result {
    return parseHello(.tls, Cursor.init(body), null) catch .not_applicable;
}

fn parseHello(protocol: Protocol, body: Cursor, scratch: ?[]u8) ParseError!Result {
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
    if (hello.left == 0 and protocol != .quic) return found(protocol, null);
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
    return found(protocol, domain);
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

fn prefix(bytes: []const u8, expected: []const u8) bool {
    const len = @min(bytes.len, expected.len);
    return mem.eql(u8, bytes[0..len], expected[0..len]);
}

fn bittorrent(l4: u8, bytes: []const u8) Result {
    if (l4 == udp) return if (utp(bytes) or dht(bytes)) found(.bittorrent, null) else .not_applicable;
    const expected = "\x13BitTorrent protocol";
    if (!prefix(bytes, expected)) return .not_applicable;
    return if (bytes.len < expected.len) .need_more else found(.bittorrent, null);
}

fn token(bytes: []const u8) bool {
    for (bytes) |c| {
        if (!ascii.isAlphanumeric(c) and mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
    }
    return true;
}

fn digits(bytes: []const u8) bool {
    for (bytes) |c| if (!ascii.isDigit(c)) return false;
    return bytes.len != 0;
}

fn host(value: []const u8) error{Invalid}!?[]const u8 {
    if (mem.startsWith(u8, value, "[")) {
        if (mem.cut(u8, value, "]:")) |pair| {
            if (!digits(pair[1])) return error.Invalid;
        }
        _ = std.Io.net.IpAddress.parseLiteral(value) catch return error.Invalid;
        return null;
    }
    const name, const port = mem.cutScalar(u8, value, ':') orelse return domainName(value);
    if (!digits(port)) return error.Invalid;
    _ = std.fmt.parseUnsigned(u16, port, 10) catch return error.Invalid;
    return domainName(name);
}

fn targetAuthority(method: []const u8, target: []const u8) error{Invalid}!?[]const u8 {
    if (target.len == 0 or mem.findScalar(u8, target, '#') != null) return error.Invalid;
    if (mem.eql(u8, method, "CONNECT")) {
        const pair = mem.cutScalarLast(u8, target, ':') orelse return error.Invalid;
        if (!digits(pair[1])) return error.Invalid;
        return target;
    }
    if (target[0] == '/') return null;
    if (mem.eql(u8, target, "*") and mem.eql(u8, method, "OPTIONS")) return null;

    const uri = std.Uri.parse(target) catch return error.Invalid;
    if (uri.host == null or uri.user != null) return error.Invalid;
    // Validate the original authority: Uri accepts signs and underscores in ports.
    const rest = target[uri.scheme.len + 3 ..];
    return rest[0 .. mem.findAny(u8, rest, "/?") orelse rest.len];
}

fn http(bytes: []const u8) Result {
    const methods = [_][]const u8{ "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE " };
    const method = for (methods) |candidate| {
        if (!prefix(bytes, candidate)) continue;
        if (bytes.len < candidate.len) return .need_more;
        break candidate[0 .. candidate.len - 1];
    } else return .not_applicable;
    const rest = bytes[method.len + 1 ..];
    const end = mem.findScalar(u8, rest, ' ') orelse rest.len;
    for (rest[0..end]) |c| if (!ascii.isPrint(c)) return .not_applicable;
    if (end == rest.len) return .need_more;
    const authority = targetAuthority(method, rest[0..end]) catch return .not_applicable;
    var domain = if (authority) |value| host(value) catch return .not_applicable else null;
    const version = rest[end + 1 ..];
    const http11 = "HTTP/1.1\r\n";
    const http10 = "HTTP/1.0\r\n";
    if (!prefix(version, http11) and !prefix(version, http10)) return .not_applicable;
    if (version.len < http11.len) return .need_more;

    var headers = version[http11.len..];
    var seen_host = false;
    while (mem.cut(u8, headers, "\r\n")) |pair| {
        const line, headers = pair;
        if (line.len == 0) {
            if (!seen_host and version[7] == '1') return .not_applicable;
            return found(.http, domain);
        }
        const key, const value = mem.cutScalar(u8, line, ':') orelse return .not_applicable;
        if (key.len == 0 or !token(key)) return .not_applicable;
        for (value) |c| if (ascii.isControl(c) and c != '\t') return .not_applicable;
        if (ascii.eqlIgnoreCase(key, "host")) {
            if (seen_host) return .not_applicable;
            seen_host = true;
            const header_domain = host(mem.trim(u8, value, " \t")) catch return .not_applicable;
            if (authority == null) domain = header_domain;
        }
    }
    const partial = mem.cutSuffix(u8, headers, "\r") orelse headers;
    return if (mem.findAny(u8, partial, "\r\n") != null) .not_applicable else .need_more;
}

fn stun(l4: u8, b: []const u8) Result {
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
    return if (b.len < len) incomplete else found(.stun, null);
}

fn ntp(b: []const u8) bool {
    if (b.len < 48 or b.len % 4 != 0 or b[0] & 7 != 3 or b[1] > 16) return false;
    const version = b[0] >> 3 & 7;
    if (version == 0 or version > 4) return false;

    var rest = b[48..];
    while (rest.len != 0) {
        // RFC 7822: without a MAC, the final extension must be at least 28 octets.
        switch (rest.len) {
            4 => return mem.allEqual(u8, rest, 0),
            20, 24 => return true,
            else => {},
        }
        const len = be16(rest[2..]);
        if (version != 4 or len < 16 or len % 4 != 0 or len > rest.len) return false;
        if (len == rest.len and len < 28) return false;
        rest = rest[len..];
    }
    return true;
}

fn utp(b: []const u8) bool {
    if (b.len < 20 or b[0] != 0x41) return false;
    var kind = b[1];
    var rest = b[20..];
    while (kind != 0) {
        if (rest.len < 2 or rest[1] > rest.len - 2) return false;
        if (kind == 1 and (rest[1] == 0 or rest[1] % 4 != 0)) return false;
        kind = rest[0];
        rest = rest[2..][rest[1]..];
    }
    return rest.len == 0;
}

const Bencode = struct {
    rest: []const u8,

    fn string(self: *Bencode) ?[]const u8 {
        const size, const tail = mem.cutScalar(u8, self.rest, ':') orelse return null;
        if (!digits(size) or (size.len > 1 and size[0] == '0')) return null;
        const len = std.fmt.parseUnsigned(usize, size, 10) catch return null;
        if (len > tail.len) return null;
        self.rest = tail[len..];
        return tail[0..len];
    }

    fn node(self: *Bencode) bool {
        self.rest = mem.cutPrefix(u8, self.rest, "d") orelse return false;
        var seen_id = false;
        while (self.rest.len != 0 and self.rest[0] != 'e') {
            const key = self.string() orelse return false;
            if (mem.eql(u8, key, "id")) {
                if (seen_id or (self.string() orelse return false).len != 20) return false;
                seen_id = true;
            } else if (!self.skip(15)) return false;
        }
        self.rest = mem.cutPrefix(u8, self.rest, "e") orelse return false;
        return seen_id;
    }

    fn errorList(self: *Bencode) bool {
        self.rest = mem.cutPrefix(u8, self.rest, "l") orelse return false;
        if (!self.integer() or self.string() == null) return false;
        self.rest = mem.cutPrefix(u8, self.rest, "e") orelse return false;
        return true;
    }

    fn integer(self: *Bencode) bool {
        const body = mem.cutPrefix(u8, self.rest, "i") orelse return false;
        const number, const tail = mem.cutScalar(u8, body, 'e') orelse return false;
        self.rest = tail;
        const magnitude = mem.cutPrefix(u8, number, "-") orelse number;
        return digits(magnitude) and (magnitude[0] != '0' or number.len == 1);
    }

    fn skip(self: *Bencode, depth: u8) bool {
        if (self.rest.len == 0 or depth == 0) return false;
        const kind = self.rest[0];
        switch (kind) {
            'i' => return self.integer(),
            'd', 'l' => {
                self.rest = self.rest[1..];
                while (self.rest.len > 0) {
                    if (self.rest[0] == 'e') {
                        self.rest = self.rest[1..];
                        return true;
                    }
                    if (kind == 'd' and self.string() == null) return false;
                    if (!self.skip(depth - 1)) return false;
                }
                return false;
            },
            else => return self.string() != null,
        }
    }
};

fn dht(b: []const u8) bool {
    var decoder = Bencode{ .rest = mem.cutPrefix(u8, b, "d") orelse return false };
    var transaction = false;
    var message: u8 = 0;
    var payload: u8 = 0;
    var args = false;
    while (decoder.rest.len != 0 and decoder.rest[0] != 'e') {
        const key = decoder.string() orelse return false;
        const field = if (key.len == 1) key[0] else 0;
        switch (field) {
            't' => {
                if (transaction or (decoder.string() orelse return false).len == 0) return false;
                transaction = true;
            },
            'y' => {
                const value = decoder.string() orelse return false;
                if (message != 0 or value.len != 1 or value[0] == 0) return false;
                message = value[0];
            },
            'q', 'r', 'e' => {
                if (payload != 0) return false;
                payload = field;
                const valid = switch (field) {
                    'q' => (decoder.string() orelse return false).len != 0,
                    'r' => decoder.node(),
                    'e' => decoder.errorList(),
                    else => unreachable,
                };
                if (!valid) return false;
            },
            'a' => {
                if (args or !decoder.node()) return false;
                args = true;
            },
            else => if (!decoder.skip(16)) return false,
        }
    }
    return transaction and message == payload and payload != 0 and
        (message == 'q') == args and mem.eql(u8, decoder.rest, "e");
}

test {
    _ = @import("sniff_test.zig");
}
