const std = @import("std");
const linux = std.os.linux;
const net = std.Io.net;
const errors = @import("../errors.zig");
const outbound = @import("outbound.zig");
const Target = outbound.Target;

pub const Config = struct {
    server: []const u8,
    port: u16,
    username: ?[]const u8 = null,
    password: ?[]const u8 = null,
    udp: bool = true,

    pub fn validate(self: *const Config) !void {
        if (self.port == 0) return error.InvalidPort;
        _ = net.IpAddress.parse(self.server, self.port) catch {
            if (std.mem.findNone(u8, self.server, "0123456789.") == null) return error.InvalidAddress;
            try net.HostName.validate(self.server);
        };
        // TODO: Remove once std.Io.net.IpAddress.parse rejects zero-width "::" (accepted in Zig 0.17.1).
        if (std.mem.find(u8, self.server, "::") != null) {
            var parts = std.mem.tokenizeScalar(u8, self.server, ':');
            var groups: usize = 0;
            while (parts.next() != null) groups += 1;
            if (std.mem.findScalar(u8, self.server, '.') != null) groups += 1; // IPv4 tail occupies two groups.
            if (groups >= 8) return error.InvalidAddress;
        }
        _ = try self.credentials();
    }

    fn credentials(self: *const Config) !?[2][]const u8 {
        if (self.username == null and self.password == null) return null;
        const user = self.username orelse return error.InvalidCredentials;
        const pass = self.password orelse return error.InvalidCredentials;
        if (user.len == 0 or user.len > 255 or pass.len == 0 or pass.len > 255) return error.InvalidCredentials;
        return .{ user, pass };
    }

    pub fn sameCredentials(self: *const Config, other: *const Config) bool {
        return std.mem.eql(u8, self.username orelse "", other.username orelse "") and
            std.mem.eql(u8, self.password orelse "", other.password orelse "");
    }
};

pub const max_udp_header: usize = 262;

fn checkDomain(domain: []const u8) !void {
    if (domain.len == 0 or domain.len > 255) return error.InvalidDomain;
}

fn header(buf: []u8, prefix: [3]u8, target: Target) !usize {
    const address: []const u8 = if (target.domain) |domain| blk: {
        try checkDomain(domain);
        break :blk domain;
    } else switch (target.ip) {
        .ip4 => |*ip| &ip.bytes,
        .ip6 => |*ip| &ip.bytes,
    };
    const start: usize = if (target.domain != null) 5 else 4;
    const end = start + address.len;
    if (buf.len < end + 2) return error.NoSpaceLeft;
    buf[0..3].* = prefix;
    if (target.domain != null) {
        buf[3] = 3;
        buf[4] = @intCast(address.len);
    } else {
        buf[3] = if (target.ip == .ip4) 1 else 4;
    }
    @memcpy(buf[start..end], address);
    std.mem.writeInt(u16, buf[end..][0..2], target.ip.getPort(), .big);
    return end + 2;
}

// For a domain, read the length byte before requesting the rest of the header.
fn headerLen(buf: []const u8) !usize {
    return switch (buf[3]) {
        1 => 10,
        4 => 22,
        3 => if (buf.len == 4) 5 else if (buf[4] == 0) error.InvalidDomain else 7 + @as(usize, buf[4]),
        else => error.InvalidAddressType,
    };
}

fn decode(buf: []const u8) Target {
    const port = std.mem.readInt(u16, buf[buf.len - 2 ..][0..2], .big);
    return switch (buf[3]) {
        1 => .{ .ip = .{ .ip4 = .{ .bytes = buf[4..8].*, .port = port } } },
        4 => .{ .ip = .{ .ip6 = .{ .bytes = buf[4..20].*, .port = port } } },
        3 => .{ .ip = .{ .ip4 = .unspecified(port) }, .domain = buf[5 .. buf.len - 2] },
        else => unreachable,
    };
}

pub fn udpHeader(buf: []u8, target: Target) !usize {
    return header(buf, .{ 0, 0, 0 }, target);
}

pub fn parseUdp(packet: []const u8) !outbound.Datagram {
    if (packet.len < 5 or packet[0] != 0 or packet[1] != 0) return error.InvalidUdpPacket;
    if (packet[2] != 0) return error.FragmentedUdp;
    const len = try headerLen(packet);
    if (packet.len < len) return error.InvalidUdpPacket;
    return .{ .target = decode(packet[0..len]), .data = packet[len..] };
}

pub const Handshake = struct {
    const Phase = enum { greeting, method, auth, status, request, reply };

    target: Target,
    command: u8,
    phase: Phase = .greeting,
    pos: usize = 0,
    end: usize = 3,
    hello: [3]u8 = .{ 5, 1, 0 },
    auth_len: usize = 0,
    buf: [513]u8 = undefined,

    pub fn init(out: *const Config, command: outbound.Command, target: Target) !Handshake {
        if (target.domain) |domain| try checkDomain(domain);
        var self: Handshake = .{ .target = target, .command = switch (command) {
            .connect => 1,
            .associate => 3,
        } };
        if (try out.credentials()) |fields| {
            self.hello[2] = 2;
            self.buf[0] = 1;
            self.auth_len = 1;
            for (fields) |value| {
                self.buf[self.auth_len] = @intCast(value.len);
                self.auth_len += 1;
                @memcpy(self.buf[self.auth_len..][0..value.len], value);
                self.auth_len += value.len;
            }
        }
        return self;
    }

    pub fn events(self: *const Handshake) i16 {
        return switch (self.phase) {
            .greeting, .auth, .request => linux.POLL.OUT,
            .method, .status, .reply => linux.POLL.IN,
        };
    }

    fn remaining(self: *Handshake) []u8 {
        const buf: []u8 = switch (self.phase) {
            .greeting, .method => &self.hello,
            else => &self.buf,
        };
        return buf[self.pos..self.end];
    }

    fn start(self: *Handshake, phase: Phase, len: usize) void {
        self.phase = phase;
        self.pos = 0;
        self.end = len;
    }

    fn request(self: *Handshake) !void {
        self.start(.request, try header(&self.buf, .{ 5, self.command, 0 }, self.target));
    }

    fn finish(self: *Handshake) !?Target {
        switch (self.phase) {
            .greeting => self.start(.method, 2),
            .method => {
                if (self.hello[0] != 5 or self.hello[1] != self.hello[2]) return error.InvalidMethod;
                if (self.auth_len != 0) self.start(.auth, self.auth_len) else try self.request();
            },
            .auth => self.start(.status, 2),
            .status => {
                if (self.buf[0] != 1 or self.buf[1] != 0) return error.AuthenticationFailed;
                try self.request();
            },
            .request => self.start(.reply, 4),
            .reply => {
                const reply = self.buf[0..self.pos];
                if (reply[0] != 5 or reply[2] != 0) return error.InvalidReply;
                switch (reply[1]) {
                    0 => {},
                    1 => return error.SocksServerFailure,
                    2 => return error.SocksRuleDenied,
                    3 => return error.SocksNetworkUnreachable,
                    4 => return error.SocksHostUnreachable,
                    5 => return error.SocksConnectionRefused,
                    6 => return error.SocksTtlExpired,
                    7 => return error.SocksCommandUnsupported,
                    8 => return error.SocksAddressTypeUnsupported,
                    else => return error.InvalidReply,
                }
                self.end = try headerLen(reply);
                if (self.pos == self.end) return decode(reply);
            },
        }
        return null;
    }

    /// A returned domain borrows this handshake's buffer.
    pub fn advance(self: *Handshake, fd: i32) !?Target {
        while (true) {
            while (self.pos != self.end) {
                const rest = self.remaining();
                const n = if (self.events() == linux.POLL.OUT)
                    linux.sendto(fd, rest.ptr, rest.len, linux.MSG.NOSIGNAL, null, 0)
                else
                    linux.read(fd, rest.ptr, rest.len);
                switch (linux.errno(n)) {
                    .SUCCESS => {},
                    .INTR => continue,
                    .AGAIN => return null,
                    else => |code| return errors.fromErrno(code),
                }
                if (n == 0) return error.EndOfStream;
                self.pos += n;
            }
            if (try self.finish()) |bound| return bound;
        }
    }
};

const testing = std.testing;
const plain: Config = .{ .server = "127.0.0.1", .port = 1080 };
const secure: Config = .{ .server = "127.0.0.1", .port = 1080, .username = "user", .password = "pw" };
const dest: Target = .{ .ip = .{ .ip4 = .loopback(443) }, .domain = "test" };
const v4 = "\x01\x7f\x00\x00\x01\x01\xbb";
const v6 = "\x04" ++ @as([15]u8, @splat(0)) ++ "\x01\x01\xbb";
const name = "\x03\x04test\x01\xbb";
const success = "\x05\x00\x00";

test "SOCKS5 IPv6 server compression must replace at least one group" {
    var out = plain;
    for ([_][]const u8{ "1:2:3:4:5:6:7::8", "::1:2:3:4:5:6:7:8", "1:2:3:4:5:6::192.0.2.1" }) |server| {
        out.server = server;
        try testing.expectError(error.InvalidAddress, out.validate());
    }
    for ([_][]const u8{ "1:2:3:4:5:6:7:8", "1:2:3:4:5:6::7", "1:2:3:4:5::192.0.2.1" }) |server| {
        out.server = server;
        try out.validate();
    }
}

test "SOCKS5 UDP wire format, truncation and address bounds" {
    const longest: [255]u8 = @splat('a');
    var buf: [max_udp_header]u8 = undefined;
    const targets = [_]Target{
        .{ .ip = .{ .ip4 = .loopback(443) } },
        .{ .ip = .{ .ip6 = .loopback(443) } },
        .{ .ip = .{ .ip4 = .unspecified(443) }, .domain = "test" },
        .{ .ip = .{ .ip4 = .unspecified(443) }, .domain = &longest },
    };
    inline for (.{ v4, v6, name, "\x03\xff" ++ longest ++ "\x01\xbb" }, targets) |addr, target| {
        const packet = "\x00\x00\x00" ++ addr ++ "data";
        const len = try udpHeader(&buf, target);
        try testing.expectEqualStrings(packet[0 .. packet.len - 4], buf[0..len]);
        try testing.expectError(error.NoSpaceLeft, udpHeader(buf[0 .. len - 1], target));
        const parsed = try parseUdp(packet);
        try testing.expectEqualDeep(target, parsed.target);
        try testing.expectEqualStrings("data", parsed.data);
        try testing.expectEqual(0, (try parseUdp(packet[0..len])).data.len);
        for (0..len) |i| {
            if (parseUdp(packet[0..i])) |_| return error.AcceptedTruncation else |_| {}
        }
    }
    for ([_][]const u8{ "", &@as([256]u8, @splat('x')) }) |domain| {
        try testing.expectError(error.InvalidDomain, udpHeader(&buf, .{ .ip = dest.ip, .domain = domain }));
    }
    try testing.expectError(error.InvalidUdpPacket, parseUdp("\x00\x01\x00" ++ v4));
    try testing.expectError(error.FragmentedUdp, parseUdp("\x00\x00\x80" ++ v4));
    try testing.expectError(error.InvalidAddressType, parseUdp("\x00\x00\x00\x02\x00"));
    try testing.expectError(error.InvalidDomain, parseUdp("\x00\x00\x00\x03\x00\x00\x00"));
}

fn pair() ![2]i32 {
    var fds: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK, 0, &fds));
    return fds;
}

fn send(fd: i32, bytes: []const u8) !void {
    try testing.expectEqual(bytes.len, linux.sendto(fd, bytes.ptr, bytes.len, linux.MSG.NOSIGNAL, null, 0));
}

fn expectBytes(fd: i32, expected: []const u8) !void {
    var buf: [513]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    try errors.check(n);
    try testing.expectEqualStrings(expected, buf[0..n]);
}

fn expectWriteBlocked(hs: *Handshake, fds: [2]i32) !void {
    var buf: [4096]u8 = @splat(0);
    while (true) {
        const n = linux.write(fds[0], &buf, buf.len);
        if (linux.errno(n) == .AGAIN) break;
        try errors.check(n);
    }
    try testing.expect(try hs.advance(fds[0]) == null);
    try testing.expectEqual(linux.POLL.OUT, hs.events());
    while (true) {
        const n = linux.read(fds[1], &buf, buf.len);
        if (linux.errno(n) == .AGAIN) break;
        try errors.check(n);
    }
}

test "SOCKS5 resumes greeting and partially written auth and request after EAGAIN" {
    const fds = try pair();
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var hs = try Handshake.init(&secure, .connect, dest);
    try expectWriteBlocked(&hs, fds);
    try testing.expect(try hs.advance(fds[0]) == null);
    try expectBytes(fds[1], "\x05\x01\x02");

    for ([_]struct { []const u8, []const u8 }{
        .{ "\x05\x02", "\x01\x04user\x02pw" },
        .{ "\x01\x00", "\x05\x01\x00" ++ name },
    }) |step| {
        const response, const frame = step;
        try send(fds[1], response);
        try expectWriteBlocked(&hs, fds);
        // Short frames normally fit in a single UNIX socket write. Seed a two-byte short write.
        try send(fds[0], hs.remaining()[0..2]);
        hs.pos += 2;
        try expectBytes(fds[1], frame[0..2]);
        try expectWriteBlocked(&hs, fds);
        try testing.expect(try hs.advance(fds[0]) == null);
        try expectBytes(fds[1], frame[2..]);
        try testing.expectEqual(linux.POLL.IN, hs.events());
    }
    try send(fds[1], success ++ v4);
    const bound = (try hs.advance(fds[0])).?;
    try testing.expectEqualDeep(net.Ip4Address.loopback(443), bound.ip.ip4);
}

test "SOCKS5 credentials require two nonempty one-byte lengths" {
    var out = secure;
    for ([_]?[]const u8{ null, "", &@as([256]u8, @splat('a')) }) |bad| {
        out.password = bad;
        try testing.expectError(error.InvalidCredentials, Handshake.init(&out, .connect, dest));
    }
    const longest: [255]u8 = @splat('a');
    out.username = &longest;
    out.password = &longest;
    const hs = try Handshake.init(&out, .connect, dest);
    try testing.expectEqualStrings("\x01\xff" ++ longest ++ "\xff" ++ longest, hs.buf[0..hs.auth_len]);
}

test "SOCKS5 authenticated CONNECT resumes across partial reads and preserves tunnel data" {
    const fds = try pair();
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var hs = try Handshake.init(&secure, .connect, dest);
    try testing.expectEqual(linux.POLL.OUT, hs.events());
    try testing.expect(try hs.advance(fds[0]) == null);
    try expectBytes(fds[1], "\x05\x01\x02");
    try send(fds[1], "\x05");
    try testing.expect(try hs.advance(fds[0]) == null);
    try testing.expectEqual(linux.POLL.IN, hs.events());
    try send(fds[1], "\x02");
    try testing.expect(try hs.advance(fds[0]) == null);
    try expectBytes(fds[1], "\x01\x04user\x02pw");
    try send(fds[1], "\x01\x00");
    try testing.expect(try hs.advance(fds[0]) == null);
    try expectBytes(fds[1], "\x05\x01\x00" ++ name);
    const reply = success ++ name;
    for (reply[0 .. reply.len - 1]) |byte| {
        try send(fds[1], &.{byte});
        try testing.expect(try hs.advance(fds[0]) == null);
    }
    try send(fds[1], "\xbbpayload");
    const bound = (try hs.advance(fds[0])).?;
    try testing.expectEqualStrings("test", bound.domain.?);
    try testing.expectEqualDeep(net.Ip4Address.unspecified(443), bound.ip.ip4);
    try expectBytes(fds[0], "payload");
}

test "SOCKS5 ASSOCIATE drains available replies and reports EOF" {
    const fds = try pair();
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var hs = try Handshake.init(&plain, .associate, .{ .ip = .{ .ip6 = .unspecified(0) } });
    try send(fds[1], "\x05\x00" ++ success ++ v6);
    const bound = (try hs.advance(fds[0])).?;
    try testing.expectEqualDeep(net.Ip6Address.loopback(443), bound.ip.ip6);
    try expectBytes(fds[1], "\x05\x01\x00\x05\x03\x00\x04" ++ @as([18]u8, @splat(0)));
    hs = try Handshake.init(&plain, .connect, dest);
    try testing.expect(try hs.advance(fds[0]) == null);
    try expectBytes(fds[1], "\x05\x01\x00");
    try errors.check(linux.shutdown(fds[1], linux.SHUT.WR));
    try testing.expectError(error.EndOfStream, hs.advance(fds[0]));
}

// Feed only the server side of the exchange, without syscalls in the fuzzer.
fn transcript(out: *const Config, bytes: []const u8) !void {
    var hs = try Handshake.init(out, .connect, dest);
    var input = bytes;
    while (true) {
        const rest = hs.remaining();
        if (hs.events() == linux.POLL.IN) {
            if (input.len < rest.len) return error.EndOfStream;
            @memcpy(rest, input[0..rest.len]);
            input = input[rest.len..];
        }
        hs.pos = hs.end;
        if (try hs.finish()) |bound| {
            var buf: [max_udp_header]u8 = undefined;
            const n = try udpHeader(&buf, bound);
            try testing.expectEqualStrings(hs.buf[3..hs.end], buf[3..n]);
            return;
        }
    }
}

test "SOCKS5 rejects method mismatch, invalid authentication and malformed replies" {
    try testing.expectError(error.InvalidMethod, transcript(&plain, "\x04\x00"));
    try testing.expectError(error.InvalidMethod, transcript(&plain, "\x05\xff"));
    try testing.expectError(error.InvalidMethod, transcript(&secure, "\x05\x00"));
    try testing.expectError(error.AuthenticationFailed, transcript(&secure, "\x05\x02\x05\x00"));
    try testing.expectError(error.AuthenticationFailed, transcript(&secure, "\x05\x02\x01\x01"));
    try testing.expectError(error.InvalidReply, transcript(&plain, "\x05\x00\x04\x00\x00" ++ v4));
    try testing.expectError(error.InvalidReply, transcript(&plain, "\x05\x00\x05\x00\x01" ++ v4));
    try testing.expectError(error.InvalidAddressType, transcript(&plain, "\x05\x00" ++ success ++ "\xff"));
    try testing.expectError(error.InvalidDomain, transcript(&plain, "\x05\x00" ++ success ++ "\x03\x00"));
    try transcript(&plain, "\x05\x00" ++ success ++ v4);
}

test "SOCKS5 reports REP errors after four reply bytes without waiting for BND.ADDR or BND.PORT" {
    const failures = [_]anyerror{ error.SocksServerFailure, error.SocksRuleDenied, error.SocksNetworkUnreachable, error.SocksHostUnreachable, error.SocksConnectionRefused, error.SocksTtlExpired, error.SocksCommandUnsupported, error.SocksAddressTypeUnsupported, error.InvalidReply };
    for (failures, 1..) |failure, code| {
        const fds = try pair();
        defer _ = linux.close(fds[0]);
        defer _ = linux.close(fds[1]);
        var hs = try Handshake.init(&plain, .connect, dest);
        try send(fds[1], "\x05\x00");
        try send(fds[1], &.{ 5, @intCast(code), 0, 1 });
        try testing.expectError(failure, hs.advance(fds[0]));
    }
}

fn fuzzPacket(_: void, smith: *testing.Smith) !void {
    var input: [max_udp_header + 4]u8 = undefined;
    const packet = input[0..smith.slice(&input)];
    for ([_]*const Config{ &plain, &secure }) |out| {
        transcript(out, packet) catch |err| switch (err) {
            error.EndOfStream,
            error.InvalidMethod,
            error.AuthenticationFailed,
            error.InvalidReply,
            error.InvalidAddressType,
            error.InvalidDomain,
            error.SocksServerFailure,
            error.SocksRuleDenied,
            error.SocksNetworkUnreachable,
            error.SocksHostUnreachable,
            error.SocksConnectionRefused,
            error.SocksTtlExpired,
            error.SocksCommandUnsupported,
            error.SocksAddressTypeUnsupported,
            => {},
            else => return err,
        };
    }
    const parsed = parseUdp(packet) catch return;
    var buf: [max_udp_header]u8 = undefined;
    const len = try udpHeader(&buf, parsed.target);
    try testing.expectEqualStrings(packet[0 .. packet.len - parsed.data.len], buf[0..len]);
}

test "fuzz SOCKS5 handshake and UDP address codec" {
    const length = "\xff\xff\x00\x00";
    try testing.fuzz({}, fuzzPacket, .{ .corpus = &.{
        length ++ "\x00\x00\x00" ++ v4,
        length ++ "\x00\x00\x00" ++ v6,
        length ++ "\x00\x00\x00" ++ name ++ "data",
        length ++ "\x05\x00" ++ success ++ v4,
        length ++ "\x05\x02\x01\x00" ++ success ++ name,
    } });
}
