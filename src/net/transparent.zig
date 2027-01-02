const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const abi = @import("abi.zig");
const errors = @import("../errors.zig");
const network = @import("network.zig");
const Namespace = network.Namespace;

pub fn endpoint(ip: abi.Ip, version: u8, port: u16) Io.net.IpAddress {
    const native = std.mem.bigToNative(u16, port);
    return switch (version) {
        4 => .{ .ip4 = .{ .bytes = ip.bytes[0..4].*, .port = native } },
        6 => .{ .ip6 = .{ .bytes = ip.bytes, .port = native } },
        else => unreachable,
    };
}

const Address = struct {
    ip: abi.Ip,
    version: u8,
    port: u16,

    fn v4(bytes: [4]u8, port: u16) Address {
        return .{ .ip = .{ .bytes = bytes ++ @as([12]u8, @splat(0)) }, .version = 4, .port = port };
    }

    fn fromStorage(addr: *const linux.sockaddr.storage, len: linux.socklen_t) !Address {
        const bytes = std.mem.asBytes(addr);
        if (len > bytes.len) return error.InvalidAddress;
        return parse(bytes[0..len]);
    }

    fn parse(bytes: []const u8) !Address {
        if (bytes.len == @sizeOf(linux.sockaddr.in)) {
            const addr = std.mem.bytesToValue(linux.sockaddr.in, bytes);
            if (addr.family != linux.AF.INET) return error.InvalidAddress;
            return v4(@bitCast(addr.addr), addr.port);
        }
        if (bytes.len != @sizeOf(linux.sockaddr.in6)) return error.InvalidAddress;
        const addr = std.mem.bytesToValue(linux.sockaddr.in6, bytes);
        if (addr.family != linux.AF.INET6) return error.InvalidAddress;
        if (Io.net.Ip4Address.fromIp6(.{ .bytes = addr.addr, .port = addr.port })) |mapped|
            return v4(mapped.bytes, addr.port);
        return .{ .ip = .{ .bytes = addr.addr }, .version = 6, .port = addr.port };
    }
};

fn makeFlow(src: Address, dst: Address, protocol: u8) !abi.Flow {
    if (src.version != dst.version) return error.AddressFamilyMismatch;
    return .{ .src = src.ip, .dst = dst.ip, .sport = src.port, .dport = dst.port, .version = src.version, .protocol = protocol };
}

fn socketAddress(fd: i32, comptime get: anytype) !Address {
    var addr: linux.sockaddr.storage = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(addr));
    try errors.check(get(fd, @ptrCast(&addr), &len));
    return Address.fromStorage(&addr, len);
}

pub fn tcpFlow(fd: i32) !abi.Flow {
    return makeFlow(try socketAddress(fd, linux.getpeername), try socketAddress(fd, linux.getsockname), linux.IPPROTO.TCP);
}

const max_addr = std.mem.alignForward(usize, @sizeOf(linux.sockaddr.in6), linux.cmsg_align);
pub const Control = [2 * (@sizeOf(linux.cmsghdr) + max_addr)]u8;

pub fn destinationIp(control: []const u8, flags: u32) ?Io.net.IpAddress {
    if (flags & linux.MSG.CTRUNC != 0) return null;
    const dst = originalDestination(control) catch return null;
    return endpoint(dst.ip, dst.version, dst.port);
}

fn originalDestination(control: []const u8) !Address {
    const header = @sizeOf(linux.cmsghdr);
    var rest = control;
    while (rest.len >= header) {
        const cmsg = std.mem.bytesToValue(linux.cmsghdr, rest[0..header]);
        if (cmsg.len < header or cmsg.len > rest.len) return error.InvalidControlMessage;
        if ((cmsg.level == linux.SOL.IP and cmsg.type == linux.IP.ORIGDSTADDR) or
            (cmsg.level == linux.SOL.IPV6 and cmsg.type == linux.IPV6.ORIGDSTADDR))
            return Address.parse(rest[header..cmsg.len]);
        const next = std.mem.alignForward(usize, cmsg.len, linux.cmsg_align);
        if (next >= rest.len) break;
        rest = rest[next..];
    }
    return error.MissingOriginalDestination;
}

pub fn receive(fd: i32, buffer: []u8) !struct { flow: abi.Flow, data: []u8 } {
    var src: linux.sockaddr.storage = undefined;
    var control: Control align(linux.cmsg_align) = undefined;
    var iov: [1]std.posix.iovec = .{.{ .base = buffer.ptr, .len = buffer.len }};
    var msg: linux.msghdr = .{
        .name = @ptrCast(&src),
        .namelen = @sizeOf(@TypeOf(src)),
        .iov = &iov,
        .iovlen = iov.len,
        .control = &control,
        .controllen = control.len,
        .flags = 0,
    };
    const n = linux.recvmsg(fd, &msg, linux.MSG.DONTWAIT);
    try errors.check(n);
    if (msg.flags & (linux.MSG.TRUNC | linux.MSG.CTRUNC) != 0) return error.TruncatedDatagram;
    const peer = try Address.fromStorage(&src, msg.namelen);
    const dst = try originalDestination(control[0..msg.controllen]);
    return .{ .flow = try makeFlow(peer, dst, linux.IPPROTO.UDP), .data = buffer[0..n] };
}

fn enable(fd: i32, level: i32, option: u32) !void {
    const yes = std.mem.asBytes(&@as(i32, 1));
    try errors.check(linux.setsockopt(fd, level, option, yes, yes.len));
}

fn replySocket(dst: Address) !i32 {
    var addr: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&endpoint(dst.ip, dst.version, dst.port), &addr);
    const fd = try network.descriptor(linux.socket(addr.any.family, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0));
    errdefer _ = linux.close(fd);
    try enable(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR);
    if (dst.version == 6) {
        try enable(fd, linux.SOL.IPV6, linux.IPV6.V6ONLY);
        try enable(fd, linux.SOL.IPV6, linux.IPV6.TRANSPARENT);
        try enable(fd, linux.SOL.IPV6, linux.IPV6.FREEBIND);
    } else {
        try enable(fd, linux.SOL.IP, linux.IP.TRANSPARENT);
        try enable(fd, linux.SOL.IP, linux.IP.FREEBIND);
    }
    try errors.check(linux.bind(fd, &addr.any, len));
    return fd;
}

pub const udp_stream_idle_ms = 120 * std.time.ms_per_s;
pub const udp_idle_ms = 30 * std.time.ms_per_s; // Same lifetime as engwiz_udp.

pub const Pool = struct {
    io: Io = undefined,
    gpa: std.mem.Allocator = undefined,
    capacity: usize = 0,
    sockets: std.array_hash_map.Auto(Address, *Entry) = .empty,
    lru: std.DoublyLinkedList = .{},

    thread: ?std.Thread = null,
    request: Io.Event = .unset,
    ready: Io.Event = .unset,
    startup: anyerror!void = undefined,
    destination: ?Address = null,
    result: anyerror!i32 = undefined,

    const Entry = struct {
        node: std.DoublyLinkedList.Node = .{},
        dst: Address,
        fd: i32,
        last_ms: i64,
    };

    pub fn start(self: *Pool, io: Io, gpa: std.mem.Allocator, ns: Namespace, capacity: usize) !void {
        if (self.thread != null) return error.AlreadyStarted;
        if (capacity == 0) return error.InvalidCapacity;
        self.* = .{ .io = io, .gpa = gpa, .capacity = capacity };
        self.thread = try std.Thread.spawn(.{}, worker, .{ self, ns });
        self.ready.waitUncancelable(io);
        self.ready.reset();
        errdefer self.stop();
        try self.startup;
    }

    fn worker(self: *Pool, ns: Namespace) void {
        self.startup = errors.check(linux.setns(ns.fd, linux.CLONE.NEWNET));
        self.ready.set(self.io);
        self.startup catch return;
        while (true) {
            self.request.waitUncancelable(self.io);
            self.request.reset();
            const dst = self.destination orelse return;
            self.result = replySocket(dst);
            self.ready.set(self.io);
        }
    }

    fn socketFor(self: *Pool, dst: Address, now_ms: i64) !i32 {
        if (self.sockets.get(dst)) |entry| {
            entry.last_ms = now_ms;
            if (self.lru.last != &entry.node) {
                self.lru.remove(&entry.node);
                self.lru.append(&entry.node);
            }
            return entry.fd;
        }

        if (self.sockets.count() == self.capacity) self.evict();
        self.destination = dst;
        self.request.set(self.io);
        self.ready.waitUncancelable(self.io);
        self.ready.reset();
        const fd = try self.result;
        errdefer _ = linux.close(fd);
        const entry = try self.gpa.create(Entry);
        errdefer self.gpa.destroy(entry);
        try self.sockets.putNoClobber(self.gpa, dst, entry);
        entry.* = .{ .dst = dst, .fd = fd, .last_ms = now_ms };
        self.lru.append(&entry.node);
        return fd;
    }

    pub fn send(self: *Pool, flow: abi.Flow, payload: []const u8, now_ms: i64) !void {
        if (self.thread == null) return error.NotStarted;
        const dst: Address = .{ .ip = flow.dst, .version = flow.version, .port = flow.dport };
        const fd = try self.socketFor(dst, now_ms);
        var peer: Io.Threaded.PosixAddress = undefined;
        const len = Io.Threaded.addressToPosix(&endpoint(flow.src, flow.version, flow.sport), &peer);
        const vec = [_]std.posix.iovec_const{.{ .base = if (payload.len == 0) "" else payload.ptr, .len = payload.len }};
        return network.sendDatagram(fd, &.{
            .name = &peer.any,
            .namelen = len,
            .iov = &vec,
            .iovlen = vec.len,
            .control = null,
            .controllen = 0,
            .flags = 0,
        }, payload.len);
    }

    fn evict(self: *Pool) void {
        const entry: *Entry = @fieldParentPtr("node", self.lru.popFirst().?);
        _ = self.sockets.swapRemove(entry.dst);
        _ = linux.close(entry.fd);
        self.gpa.destroy(entry);
    }

    pub fn expire(self: *Pool, now_ms: i64) ?i64 {
        while (self.lru.first) |node| {
            const entry: *Entry = @fieldParentPtr("node", node);
            const deadline = entry.last_ms + udp_idle_ms;
            if (deadline > now_ms) return deadline;
            self.evict();
        }
        return null;
    }

    pub fn stop(self: *Pool) void {
        const thread = self.thread orelse return;
        self.destination = null;
        self.request.set(self.io);
        thread.join();
        while (self.lru.first != null) self.evict();
        self.sockets.deinit(self.gpa);
        self.* = .{};
    }
};

test "UDP destination skips unrelated aligned cmsgs and ignores invalid or truncated control data" {
    const t = std.testing;
    const header = @sizeOf(linux.cmsghdr);
    const next = comptime std.mem.alignForward(usize, header + 1, linux.cmsg_align);
    const addr: linux.sockaddr.in = .{ .addr = std.mem.nativeToBig(u32, 0x7f000001), .port = std.mem.nativeToBig(u16, 5353) };
    var data: [next + header + @sizeOf(@TypeOf(addr))]u8 = @splat(0);
    var msg: linux.cmsghdr = .{ .len = header + 1, .level = linux.SOL.SOCKET, .type = linux.IP.ORIGDSTADDR };
    @memcpy(data[0..header], std.mem.asBytes(&msg));
    msg.len = data.len - next;
    msg.level = linux.SOL.IP;
    @memcpy(data[next..][0..header], std.mem.asBytes(&msg));
    @memcpy(data[next + header ..], std.mem.asBytes(&addr));
    try t.expectEqualDeep(Io.net.Ip4Address.loopback(5353), destinationIp(&data, 0).?.ip4);
    try t.expect(destinationIp(&data, linux.MSG.CTRUNC) == null);
    try t.expect(destinationIp(data[0 .. data.len - 1], 0) == null);
    msg.level = linux.SOL.SOCKET;
    @memcpy(data[next..][0..header], std.mem.asBytes(&msg));
    try t.expect(destinationIp(&data, 0) == null);
}

test "reject a socket address longer than its storage" {
    const addr: linux.sockaddr.storage = undefined;
    try std.testing.expectError(error.InvalidAddress, Address.fromStorage(&addr, @sizeOf(@TypeOf(addr)) + 1));
}

test "mapped peer and IPv4 original destination preserve ABI bytes and ports" {
    const port = std.mem.nativeToBig(u16, 5353);
    const mapped: linux.sockaddr.in6 = .{ .addr = Io.net.Ip6Address.fromIp4(.loopback(0)).bytes, .port = port, .flowinfo = 0, .scope_id = 0 };
    const src = try Address.parse(std.mem.asBytes(&mapped));
    const dst = Address.v4(.{ 192, 0, 2, 1 }, std.mem.nativeToBig(u16, 53));
    const flow = try makeFlow(src, dst, linux.IPPROTO.UDP);
    try std.testing.expectEqual(4, flow.version);
    try std.testing.expectEqual(port, flow.sport);
    try std.testing.expectEqualDeep(@as([4]u8, .{ 127, 0, 0, 1 }) ++ @as([12]u8, @splat(0)), flow.src.bytes);
    try std.testing.expectEqualDeep(Io.net.Ip4Address.loopback(5353), endpoint(flow.src, flow.version, flow.sport).ip4);
    try std.testing.expectEqual(53, endpoint(flow.dst, flow.version, flow.dport).ip4.port);
}

test "IPv6 endpoint round trip" {
    const ip: abi.Ip = .{ .bytes = .{ 0x20, 1, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ .{1} };
    const port = std.mem.nativeToBig(u16, 443);
    const ep = endpoint(ip, 6, port);
    try std.testing.expectEqual(443, ep.ip6.port);
    var addr: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&ep, &addr);
    try std.testing.expectEqualDeep(Address{ .ip = ip, .version = 6, .port = port }, try Address.parse(std.mem.asBytes(&addr)[0..len]));
}

test "UDP original destination, empty packet, truncation and nonblocking receive" {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try errors.check(rc);
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    try enable(fd, linux.SOL.IP, linux.IP.RECVORIGDSTADDR);
    var addr: linux.sockaddr.in = .{ .addr = @bitCast(Io.net.Ip4Address.loopback(0).bytes), .port = 0 };
    try errors.check(linux.bind(fd, @ptrCast(&addr), @sizeOf(@TypeOf(addr))));
    const local = try socketAddress(fd, linux.getsockname);
    addr.port = local.port;
    var buf: [1]u8 = undefined;
    try std.testing.expectError(error.EAGAIN, receive(fd, &buf));
    try errors.check(linux.sendto(fd, "", 0, 0, @ptrCast(&addr), @sizeOf(@TypeOf(addr))));
    const packet = try receive(fd, &buf);
    try std.testing.expectEqual(0, packet.data.len);
    try std.testing.expectEqualDeep(try makeFlow(local, local, linux.IPPROTO.UDP), packet.flow);
    try errors.check(linux.sendto(fd, "ab", 2, 0, @ptrCast(&addr), @sizeOf(@TypeOf(addr))));
    try std.testing.expectError(error.TruncatedDatagram, receive(fd, &buf));
}

test "failed setns joins worker and leaves the pool stopped" {
    var pool: Pool = .{};
    defer pool.stop();
    if (pool.start(std.testing.io, std.testing.allocator, .{ .fd = -1 }, 1)) {
        return error.UnexpectedSuccess;
    } else |err| {
        try std.testing.expect(err == error.EBADF or err == error.EPERM);
    }
    try std.testing.expect(pool.thread == null);
}

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(Pool);
}
