const std = @import("std");
const linux = std.os.linux;
const network = @import("network.zig");
const check = @import("errors.zig").check;
const expect = std.testing.expect;
const be = std.mem.nativeToBig;

pub fn ip(io: std.Io, args: []const []const u8) !void {
    var child = try std.process.spawn(io, .{ .argv = args });
    defer child.kill(io);
    const term = try child.wait(io);
    if (!term.success()) {
        for (args) |arg| std.debug.print("{s} ", .{arg});
        std.debug.print("({f})\n", .{term});
        return error.TestTopology;
    }
}

pub fn topology(io: std.Io, comptime name: network.Interface, comptime subnet: []const u8) !network.Namespace {
    const client = try network.Namespace.init();
    errdefer client.deinit();
    const Client = struct {
        fn configure(ctx: std.Io) !void {
            try ip(ctx, &.{ "ip", "link", "set", "client", "address", "02:00:00:00:0" ++ subnet ++ ":02" });
            try ip(ctx, &.{ "ip", "link", "set", "client", "up" });
            try ip(ctx, &.{ "ip", "addr", "add", "192.168." ++ subnet ++ ".2/24", "dev", "client" });
            try ip(ctx, &.{ "ip", "addr", "add", "2001:db8:" ++ subnet ++ "::2/64", "dev", "client", "nodad" });
            try ip(ctx, &.{ "ip", "route", "add", "default", "via", "192.168." ++ subnet ++ ".1" });
            try ip(ctx, &.{ "ip", "-6", "route", "add", "default", "via", "2001:db8:" ++ subnet ++ "::1" });
        }
    };
    var buf: [64]u8 = undefined;
    const target = try std.mem.print(&buf, "/proc/{d}/fd/{d}", .{ linux.getpid(), client.fd });
    try ip(io, &.{ "ip", "link", "set", "lo", "up" });
    try ip(io, &.{ "ip", "link", "add", name, "type", "veth", "peer", "name", "client", "netns", target });
    try ip(io, &.{ "ip", "link", "set", name, "address", "02:00:00:00:0" ++ subnet ++ ":01", "up" });
    try ip(io, &.{ "ip", "addr", "add", "192.168." ++ subnet ++ ".1/24", "dev", name });
    try ip(io, &.{ "ip", "addr", "add", "2001:db8:" ++ subnet ++ "::1/64", "dev", name, "nodad" });
    try client.withNetns(io, Client.configure);
    return client;
}

pub fn socket(family: u32, kind: u32) !i32 {
    const fd = linux.socket(family, kind | linux.SOCK.CLOEXEC, 0);
    try check(fd);
    const sock: i32 = @intCast(fd);
    errdefer _ = linux.close(sock);
    const timeout: linux.timeval = .{ .sec = 3, .usec = 0 };
    try std.posix.setsockopt(sock, linux.SOL.SOCKET, linux.SO.SNDTIMEO, std.mem.asBytes(&timeout));
    return sock;
}

pub fn readable(fd: i32) !void {
    var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN }};
    if (try std.posix.poll(&fds, 3000) == 0) return error.ReceiveTimeout;
}

pub fn bulkTcp(tx: i32, rx: i32) !void {
    const data: [128 * 1024]u8 = @splat(0x5a);
    var buf: [16384]u8 = undefined;
    var sent: usize = 0;
    while (sent < data.len) {
        const n = linux.write(tx, data[sent..].ptr, data.len - sent);
        try check(n);
        try expect(n != 0);
        sent += n;
        var remaining = n;
        while (remaining != 0) {
            try readable(rx);
            const count = linux.read(rx, &buf, @min(buf.len, remaining));
            try check(count);
            try expect(count != 0 and std.mem.allEqual(u8, buf[0..count], 0x5a));
            remaining -= count;
        }
    }
}

pub fn source(fd: i32, comptime T: type) !T {
    var addr: T = undefined;
    var len: linux.socklen_t = @sizeOf(T);
    try check(linux.getsockname(fd, @ptrCast(&addr), &len));
    return addr;
}

pub fn bound(addr: anytype, kind: u32) !i32 {
    const fd = try socket(addr.family, kind);
    errdefer _ = linux.close(fd);
    try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&@as(i32, 1)));
    try check(linux.bind(fd, @ptrCast(&addr), @sizeOf(@TypeOf(addr))));
    if (kind == linux.SOCK.STREAM) try check(linux.listen(fd, 4));
    return fd;
}

pub fn dial(dst: anytype, kind: u32) !i32 {
    const fd = try socket(dst.family, kind);
    errdefer _ = linux.close(fd);
    try check(linux.connect(fd, &dst, @sizeOf(@TypeOf(dst))));
    return fd;
}

pub fn accept(listener: i32) !i32 {
    try readable(listener);
    const fd = linux.accept(listener, null, null);
    try check(fd);
    return @intCast(fd);
}

pub fn writeBytes(fd: i32, bytes: []const u8) !void {
    const n = linux.write(fd, bytes.ptr, bytes.len);
    try check(n);
    try std.testing.expectEqual(bytes.len, n);
}

fn readExact(fd: i32, buf: []u8) !void {
    var pos: usize = 0;
    while (pos < buf.len) {
        try readable(fd);
        const n = linux.read(fd, buf[pos..].ptr, buf.len - pos);
        try check(n);
        if (n == 0) return error.UnexpectedEof;
        pos += n;
    }
}

pub fn expectBytes(fd: i32, bytes: []const u8) !void {
    var buf: [512]u8 = undefined;
    try readExact(fd, buf[0..bytes.len]);
    try std.testing.expectEqualSlices(u8, bytes, buf[0..bytes.len]);
}

pub fn eof(fd: i32) !void {
    try readable(fd);
    var b: [1]u8 = undefined;
    const n = linux.read(fd, &b, 1);
    try check(n);
    try expect(n == 0);
}

pub fn halfClose(client: i32, server: i32) !void {
    try bulkTcp(client, server);
    try check(linux.shutdown(client, linux.SHUT.WR));
    try eof(server);
    try bulkTcp(server, client);
    try check(linux.shutdown(server, linux.SHUT.WR));
    try eof(client);
}

pub fn dnsRead(fd: i32, tcp: bool, expected: []const u8, peer: ?*linux.sockaddr.in) !void {
    var buf: [512]u8 = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    var pos: usize = 0;
    while (pos < expected.len) {
        try readable(fd);
        const n = linux.recvfrom(fd, buf[pos..].ptr, buf.len - pos, 0, @ptrCast(peer), if (peer != null) &len else null);
        try check(n);
        try expect(n != 0);
        pos += n;
        if (!tcp) break;
    }
    try std.testing.expectEqualSlices(u8, expected, buf[0..pos]);
}

pub fn dnsUpstream(tcp: bool) !i32 {
    const kind: u32 = if (tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const upstream = try socket(linux.AF.INET, kind);
    errdefer _ = linux.close(upstream);
    const addr: linux.sockaddr.in = .{ .addr = be(u32, 0x7f000001), .port = be(u16, 5354) };
    try std.posix.setsockopt(upstream, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&@as(i32, 1)));
    try check(linux.bind(upstream, @ptrCast(&addr), @sizeOf(@TypeOf(addr))));
    if (tcp) try check(linux.listen(upstream, 1));
    return upstream;
}

pub fn dnsClient(tcp: bool) !i32 {
    const client = try socket(if (tcp) linux.AF.INET6 else linux.AF.INET, if (tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM);
    errdefer _ = linux.close(client);
    if (tcp) {
        const v6: linux.sockaddr.in6 = .{ .port = be(u16, 5353), .addr = @as([15]u8, @splat(0)) ++ .{1}, .scope_id = 0, .flowinfo = 0 };
        try check(linux.connect(client, &v6, @sizeOf(@TypeOf(v6))));
    } else {
        const v4: linux.sockaddr.in = .{ .addr = be(u32, 0x7f000001), .port = be(u16, 5353) };
        try check(linux.connect(client, &v4, @sizeOf(@TypeOf(v4))));
    }

    return client;
}

pub const dns_request = "\x00\x18\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";

pub fn dnsAnswer(tcp: bool, name: u8, addr: [4]u8, ttl: u8) !void {
    const upstream = try dnsUpstream(tcp);
    defer _ = linux.close(upstream);
    const client = try dnsClient(tcp);
    defer _ = linux.close(client);
    var query = dns_request.*;
    query[23] = 65;
    query[15] = name;
    const start: usize = if (tcp) 0 else 2;
    const request = query[start..];
    try std.testing.expectEqual(request.len, linux.write(client, request.ptr, request.len));
    var empty = query;
    empty[4..6].* = .{ 0x81, 0x80 };
    try dnsRead(client, tcp, empty[start..], null);
    query[23] = 1;
    try std.testing.expectEqual(request.len, linux.write(client, request.ptr, request.len));
    try readable(upstream);
    const connection = if (tcp) linux.accept(upstream, null, null) else @as(usize, @intCast(upstream));
    try check(connection);
    const server: i32 = @intCast(connection);
    defer if (tcp) {
        _ = linux.close(server);
    };
    var peer: linux.sockaddr.in = undefined;
    try dnsRead(server, tcp, request, if (tcp) null else &peer);
    var reply: [42]u8 = undefined;
    reply[0..26].* = query;
    reply[1] = 40;
    reply[4..6].* = .{ 0x81, 0x80 };
    reply[9] = 1;
    reply[26..].* = .{ 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, ttl, 0, 4 } ++ addr;
    const response = reply[start..];
    const sent = linux.sendto(server, response.ptr, response.len, 0, if (tcp) null else @ptrCast(&peer), if (tcp) 0 else @sizeOf(@TypeOf(peer)));
    try std.testing.expectEqual(response.len, sent);
    try dnsRead(client, tcp, response, null);
}

pub const Socks = struct {
    listener: i32,
    relay: i32,
    ipv6: bool,
    auth: bool,

    pub fn init(addr: anytype, auth: bool) !Socks {
        const listener = try bound(addr, linux.SOCK.STREAM);
        errdefer _ = linux.close(listener);
        var relay = addr;
        relay.port = 0;
        return .{
            .listener = listener,
            .relay = try bound(relay, linux.SOCK.DGRAM),
            .ipv6 = relay.family == linux.AF.INET6,
            .auth = auth,
        };
    }

    pub fn deinit(self: Socks) void {
        _ = linux.close(self.listener);
        _ = linux.close(self.relay);
    }

    pub fn request(self: Socks, target: ?[]const u8) !i32 {
        const fd = try accept(self.listener);
        errdefer _ = linux.close(fd);
        var greeting: [2]u8 = undefined;
        try readExact(fd, &greeting);
        try expect(greeting[0] == 5);
        var methods: [255]u8 = undefined;
        const offered = methods[0..greeting[1]];
        try readExact(fd, offered);
        const method: u8 = if (self.auth) 2 else 0;
        try expect(std.mem.findScalar(u8, offered, method) != null);
        try writeBytes(fd, &.{ 5, method });
        if (self.auth) {
            try expectBytes(fd, "\x01\x03bob\x04pass");
            try writeBytes(fd, "\x01\x00");
        }
        if (target) |dst| {
            try expectBytes(fd, "\x05\x01\x00");
            try expectBytes(fd, dst);
        } else {
            try expectBytes(fd, "\x05\x03\x00");
            var addr: [19]u8 = undefined;
            try readExact(fd, addr[0..1]);
            const end: usize = switch (addr[0]) {
                1 => 7,
                4 => 19,
                else => return error.InvalidAssociateAddress,
            };
            try readExact(fd, addr[1..end]);
        }
        return fd;
    }

    pub fn handshake(self: Socks, target: ?[]const u8) !i32 {
        const fd = try self.request(target);
        errdefer _ = linux.close(fd);
        // The relay uses a different port and a wildcard BND.ADDR.
        var reply = [_]u8{ 5, 0, 0, 1 } ++ @as([18]u8, @splat(0));
        if (self.ipv6) {
            reply[3] = 4;
            reply[20..22].* = @bitCast((try source(self.relay, linux.sockaddr.in6)).port);
            try writeBytes(fd, &reply);
        } else {
            reply[8..10].* = @bitCast((try source(self.relay, linux.sockaddr.in)).port);
            try writeBytes(fd, reply[0..10]);
        }
        return fd;
    }

    pub fn tcp(self: Socks, dst: anytype, target: []const u8, payload: []const u8) !void {
        const client = try dial(dst, linux.SOCK.STREAM);
        defer _ = linux.close(client);
        try writeBytes(client, payload);
        const server = try self.handshake(target);
        defer _ = linux.close(server);
        try expectBytes(server, payload);
        try halfClose(client, server);
    }

    pub fn datagram(self: Socks, client: i32, target: []const u8, origin: []const u8, payload: []const u8) !void {
        var peer: linux.sockaddr.storage = undefined;
        var len: linux.socklen_t = @sizeOf(@TypeOf(peer));
        var buf: [1500]u8 = undefined;
        try readable(self.relay);
        const n = linux.recvfrom(self.relay, &buf, buf.len, 0, @ptrCast(&peer), &len);
        try check(n);
        const start = 3 + target.len;
        try std.testing.expectEqual(start + payload.len, n);
        try std.testing.expectEqualSlices(u8, "\x00\x00\x00", buf[0..3]);
        try std.testing.expectEqualSlices(u8, target, buf[3..start]);
        try std.testing.expectEqualSlices(u8, payload, buf[start..n]);
        if (target[0] != 3) {
            var wrong = ("\x00\x00\x00\x03\x06a.test\x00\x00unexpected").*;
            @memcpy(wrong[11..13], target[target.len - 2 ..]);
            try check(linux.sendto(self.relay, &wrong, wrong.len, 0, @ptrCast(&peer), len));
        }
        const end = 3 + origin.len;
        @memcpy(buf[3..end], origin);
        @memcpy(buf[end..][0..payload.len], payload);
        buf[2] = 1;
        try check(linux.sendto(self.relay, &buf, end, 0, @ptrCast(&peer), len));
        buf[2] = 0;
        const sent = linux.sendto(self.relay, &buf, end + payload.len, 0, @ptrCast(&peer), len);
        try check(sent);
        try expect(sent == end + payload.len);
        try readable(client);
        const got = linux.read(client, &buf, buf.len);
        try check(got);
        try std.testing.expectEqualSlices(u8, payload, buf[0..got]);
    }

    pub fn namedRelay(self: Socks, dst: linux.sockaddr.in, servers: []const i32) !void {
        const client = try dial(dst, linux.SOCK.DGRAM);
        defer _ = linux.close(client);
        for (0..8) |i| try writeBytes(client, &.{@intCast(i)});
        const control = try self.request(null);
        defer _ = linux.close(control);
        const port = (try source(self.relay, linux.sockaddr.in)).port;
        var reply = ("\x05\x00\x00\x03\x0arelay.test\x00\x00").*;
        @memcpy(reply[reply.len - 2 ..], std.mem.asBytes(&port));
        try writeBytes(control, &reply);
        for (servers, 0..) |server, index| {
            for (0..2) |_| {
                var peer: linux.sockaddr.in = undefined;
                var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
                var buf: [512]u8 = undefined;
                try readable(server);
                const n = linux.recvfrom(server, &buf, buf.len, 0, @ptrCast(&peer), &len);
                try check(n);
                const q = try @import("dns_wire.zig").query(buf[0..n]);
                try std.testing.expectEqualStrings("relay.test", q.name());
                buf[2] = 0x81;
                buf[3] = if (index + 1 < servers.len) 0x82 else 0x80;
                var end = n;
                if (index + 1 == servers.len and q.qtype == 1) {
                    buf[7] = 1;
                    buf[n..][0..16].* = .{ 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1 };
                    end += 16;
                }
                try check(linux.sendto(server, &buf, end, 0, @ptrCast(&peer), len));
            }
        }
        const target = "\x01".* ++ @as([4]u8, @bitCast(dst.addr)) ++ @as([2]u8, @bitCast(dst.port));
        for (0..8) |i| try self.datagram(client, &target, &target, &.{@intCast(i)});
    }

    pub fn udp(self: Socks, dst: anytype, target: []const u8) !void {
        const client = try dial(dst, linux.SOCK.DGRAM);
        defer _ = linux.close(client);
        // Reuse the same five-tuple after the server closes the control stream.
        for ([_][]const u8{ "first", "again" }) |payload| {
            try writeBytes(client, payload);
            const control = try self.handshake(null);
            defer _ = linux.close(control);
            try self.datagram(client, target, target, payload);
            try check(linux.shutdown(control, linux.SHUT.WR));
            try eof(control);
        }
    }
};
