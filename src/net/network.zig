const std = @import("std");
const log = @import("../log.zig").scoped(.net);
const linux = std.os.linux;
const c = @import("c");
const abi = @import("abi.zig");
const errors = @import("../errors.zig");
const rtnl = @import("rtnetlink.zig");
const host = rtnl.host;
const peer = rtnl.peer;

const Io = std.Io;
const IpAddress = Io.net.IpAddress;

pub const proxy_mark = 0x4557;
pub const bypass_mark: u32 = 0x4558;

pub fn markBypass(fd: i32) !void {
    try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.MARK, std.mem.asBytes(&bypass_mark));
}

pub fn descriptor(rc: usize) !i32 {
    try errors.check(rc);
    return @intCast(rc);
}

pub fn retry(rc: usize) bool {
    return switch (linux.errno(rc)) {
        .AGAIN, .INTR => true,
        else => false,
    };
}

// Keep the eventfd readable until every epoll and socket waiter has exited.
pub fn signal(fd: i32) void {
    const one = std.mem.asBytes(&@as(u64, 1));
    while (linux.errno(linux.write(fd, one, one.len)) == .INTR) {}
}

pub fn sendDatagram(fd: i32, msg: *const linux.msghdr_const, expected: usize) !void {
    while (true) {
        const n = linux.sendmsg(fd, msg, 0);
        if (linux.errno(n) == .INTR) continue;
        try errors.check(n);
        if (n != expected) return error.ShortWrite;
        return;
    }
}

test "datagram backpressure preserves errno and the same socket can resume" {
    var fds: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK, 0, &fds));
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    const vec = [_]std.posix.iovec_const{.{ .base = "x", .len = 1 }};
    const msg: linux.msghdr_const = .{ .name = null, .namelen = 0, .iov = &vec, .iovlen = 1, .control = null, .controllen = 0, .flags = 0 };
    while (sendDatagram(fds[0], &msg, 1)) {} else |err| try std.testing.expectEqual(error.EAGAIN, err);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(1, linux.read(fds[1], &byte, 1));
    try sendDatagram(fds[0], &msg, 1);
}

pub fn checkConnect(fd: i32) !void {
    var code: i32 = undefined;
    var len: linux.socklen_t = @sizeOf(i32);
    try errors.check(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, std.mem.asBytes(&code), &len));
    if (code != 0) return errors.fromErrno(@fromBackingInt(@intCast(code)));
}

// Use the keepalive policy of each socket's network namespace.
pub fn keepAlive(fd: i32) !void {
    try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.KEEPALIVE, std.mem.asBytes(&@as(i32, 1)));
}

pub fn noDelay(fd: i32) !void {
    try std.posix.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&@as(i32, 1)));
}

pub fn bindUdp(version: u8) !i32 {
    const address: IpAddress = if (version == 4) .{ .ip4 = .unspecified(0) } else .{ .ip6 = .unspecified(0) };
    var addr: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&address, &addr);
    const fd = try descriptor(linux.socket(addr.any.family, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0));
    errdefer _ = linux.close(fd);
    try markBypass(fd);
    if (version == 6) try std.posix.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.V6ONLY, std.mem.asBytes(&@as(i32, 1)));
    try errors.check(linux.bind(fd, &addr.any, len));
    return fd;
}

pub fn connect(address: IpAddress, kind: u32) !i32 {
    var addr: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&address, &addr);
    const fd = try descriptor(linux.socket(addr.any.family, kind | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0));
    errdefer _ = linux.close(fd);
    try markBypass(fd);
    if (kind == linux.SOCK.STREAM) {
        try keepAlive(fd);
        try noDelay(fd);
    }
    const rc = linux.connect(fd, &addr.any, len);
    if (kind != linux.SOCK.STREAM or linux.errno(rc) != .INPROGRESS) try errors.check(rc);
    return fd;
}

pub const Namespace = struct {
    fd: i32,

    fn unshare() !Namespace {
        try errors.check(linux.unshare(linux.CLONE.NEWNET));
        return .{ .fd = try std.posix.openatZ(linux.AT.FDCWD, "/proc/thread-self/ns/net", .{ .CLOEXEC = true }, 0) };
    }

    fn create(result: *anyerror!Namespace) void {
        result.* = unshare();
    }

    pub fn init() !Namespace {
        var result: anyerror!Namespace = undefined;
        const thread = try std.Thread.spawn(.{}, create, .{&result});
        thread.join();
        return result;
    }

    pub fn deinit(ns: Namespace) void {
        _ = linux.close(ns.fd);
    }

    // Never return a thread with a changed namespace to an I/O pool.
    pub fn withNetns(ns: Namespace, context: anytype, comptime callback: fn (@TypeOf(context)) anyerror!void) !void {
        const Worker = struct {
            fn run(fd: i32, ctx: @TypeOf(context), result: *anyerror!void) void {
                errors.check(linux.setns(fd, linux.CLONE.NEWNET)) catch |err| {
                    result.* = err;
                    return;
                };
                result.* = callback(ctx);
            }
        };
        var result: anyerror!void = undefined;
        const thread = try std.Thread.spawn(.{}, Worker.run, .{ ns.fd, context, &result });
        thread.join();
        return result;
    }
};

fn ip(io: std.Io, argv: []const []const u8) !void {
    var child = std.process.spawn(io, .{ .argv = argv }) catch |err| {
        log.err("ip {s}: {t}", .{ argv[1], err });
        return err;
    };
    defer child.kill(io);
    const term = try child.wait(io);
    if (!term.success()) {
        log.err("ip {s}: {f}", .{ argv[1], term });
        return error.IpCommandFailed;
    }
}

fn index(name: [:0]const u8) !u32 {
    const value = c.if_nametoindex(name.ptr);
    if (value == 0) return errors.last();
    return value;
}

fn listener(slot: enum { tcp, udp }) !i32 {
    const kind: u32 = if (slot == .tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const sock = try descriptor(linux.socket(linux.AF.INET6, kind | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0));
    errdefer _ = linux.close(sock);
    const yes = std.mem.asBytes(&@as(i32, 1));
    try std.posix.setsockopt(sock, linux.SOL.IPV6, linux.IPV6.V6ONLY, std.mem.asBytes(&@as(i32, 0)));
    try std.posix.setsockopt(sock, linux.SOL.IPV6, linux.IPV6.TRANSPARENT, yes);
    try std.posix.setsockopt(sock, linux.SOL.IP, linux.IP.TRANSPARENT, yes);
    if (slot == .udp) {
        try std.posix.setsockopt(sock, linux.SOL.SOCKET, linux.SO.REUSEADDR, yes);
        try std.posix.setsockopt(sock, linux.SOL.IP, linux.IP.RECVORIGDSTADDR, yes);
        try std.posix.setsockopt(sock, linux.SOL.IPV6, linux.IPV6.RECVORIGDSTADDR, yes);
    }
    const addr: linux.sockaddr.in6 = .{ .port = 0, .addr = @splat(0), .scope_id = 0, .flowinfo = 0 };
    try errors.check(linux.bind(sock, @ptrCast(&addr), @sizeOf(@TypeOf(addr))));
    if (slot == .tcp) {
        try noDelay(sock);
        try errors.check(linux.listen(sock, std.math.maxInt(i32)));
    }
    return sock;
}

test "TCP_NODELAY on outgoing connections and accepted transparent sockets" {
    // IP_TRANSPARENT and SO_MARK require CAP_NET_RAW or CAP_NET_ADMIN.
    const server = listener(.tcp) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    defer _ = linux.close(server);
    var addr: linux.sockaddr.in6 = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(addr));
    try errors.check(linux.getsockname(server, @ptrCast(&addr), &len));
    const client = try connect(.{ .ip4 = .loopback(std.mem.bigToNative(u16, addr.port)) }, linux.SOCK.STREAM);
    defer _ = linux.close(client);
    var fds = [_]linux.pollfd{.{ .fd = server, .events = linux.POLL.IN }};
    try std.testing.expectEqual(1, try std.posix.poll(&fds, 3000));
    const accepted = try descriptor(linux.accept4(server, null, null, linux.SOCK.CLOEXEC));
    defer _ = linux.close(accepted);
    for ([_]i32{ client, accepted }) |fd| {
        var value: i32 = undefined;
        len = @sizeOf(i32);
        try errors.check(linux.getsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&value), &len));
        try std.testing.expectEqual(1, value);
    }
}

pub const LinkMode = enum { auto, veth };

pub const Interface = [:0]const u8;

pub fn validateInterface(name: Interface) !void {
    if (name.len == 0 or name.len >= c.IF_NAMESIZE or std.mem.findAny(u8, name, "/:\x00 \t\r\n\x0b\x0c") != null)
        return error.InvalidInterface;
    for ([_][]const u8{ ".", "..", host, peer }) |reserved|
        if (std.mem.eql(u8, name, reserved)) return error.InvalidInterface;
}

pub const Interfaces = struct {
    roles: std.array_hash_map.Auto(u32, u8),
    multi_lan: bool,
    wan: bool,

    pub fn init(gpa: std.mem.Allocator, lan: []const Interface, wan: []const Interface) !Interfaces {
        if (lan.len == 0 and wan.len == 0) return error.MissingInterface;
        var ifaces: std.array_hash_map.Auto(u32, u8) = .empty;
        errdefer ifaces.deinit(gpa);
        for ([_][]const Interface{ lan, wan }, [_]u8{ abi.Iface.lan, abi.Iface.wan }) |names, role| {
            for (names) |name| {
                try validateInterface(name);
                const entry = try ifaces.getOrPutValue(gpa, try index(name), 0);
                if (entry.value_ptr.* & role != 0) return error.DuplicateInterface;
                entry.value_ptr.* |= role;
            }
        }
        return .{ .roles = ifaces, .multi_lan = lan.len > 1, .wan = wan.len != 0 };
    }

    pub fn deinit(self: *Interfaces, gpa: std.mem.Allocator) void {
        self.roles.deinit(gpa);
    }
};

pub const Network = struct {
    ns: Namespace,
    gpa: std.mem.Allocator,
    ifaces: Interfaces,
    io: Io,
    host_index: u32,
    peer_index: u32,
    peer_nsid: u32,
    netkit: bool,
    tcp: i32,
    udp: i32,
    dns_tcp: i32,
    dns_udp: i32,

    // ip must fork synchronously on the calling OS thread inside withNetns (std.Io.Threaded).
    pub fn init(io: Io, gpa: std.mem.Allocator, lan: []const Interface, wan: []const Interface, mode: LinkMode) !Network {
        var ifaces = try Interfaces.init(gpa, lan, wan);
        errdefer ifaces.deinit(gpa);
        const ns = try Namespace.init();
        errdefer ns.deinit();

        var netkit = mode == .auto;
        if (netkit) {
            rtnl.createLink(io, ns.fd, true) catch |err| {
                if (err != error.EOPNOTSUPP) return err;
                log.warn("netkit: {t}; falling back to veth", .{err});
                netkit = false;
            };
        }
        if (!netkit) try rtnl.createLink(io, ns.fd, false);
        const host_index = try index(host);
        errdefer removeLink(io, host_index);
        try ip(io, &.{ "ip", "link", "set", host, "addrgenmode", "none" });
        try ip(io, &.{ "ip", "link", "set", host, "up" });

        var net: Network = .{
            .ns = ns,
            .gpa = gpa,
            .ifaces = ifaces,
            .io = io,
            .host_index = host_index,
            .peer_index = undefined,
            .peer_nsid = try rtnl.peerNsid(host_index),
            .netkit = netkit,
            .tcp = undefined,
            .udp = undefined,
            .dns_tcp = undefined,
            .dns_udp = undefined,
        };
        try ns.withNetns(Setup{ .net = &net, .io = io }, Setup.run);
        return net;
    }

    const Setup = struct {
        net: *Network,
        io: std.Io,

        fn run(ctx: Setup) !void {
            const io = ctx.io;
            const net = ctx.net;
            net.peer_index = try index(peer);
            try ip(io, &.{ "ip", "link", "set", "lo", "up" });
            try ip(io, &.{ "ip", "link", "set", peer, "up" });
            try ip(io, &.{ "ip", "addr", "add", "169.254.79.2/30", "dev", peer });
            try ip(io, &.{ "ip", "-6", "addr", "add", "fd45:775a::2/64", "dev", peer, "nodad" });
            const mark = std.fmt.comptimePrint("{d}", .{proxy_mark});
            for ([_][]const u8{ "-4", "-6" }, [_][]const u8{ "169.254.79.1", "fd45:775a::1" }) |family, gateway| {
                try ip(io, &.{ "ip", family, "neigh", "add", gateway, "lladdr", rtnl.host_mac, "nud", "permanent", "dev", peer });
                try ip(io, &.{ "ip", family, "route", "add", "default", "via", gateway, "dev", peer });
                try ip(io, &.{ "ip", family, "route", "add", "local", "default", "dev", "lo", "table", "100" });
                try ip(io, &.{ "ip", family, "rule", "add", "pref", "100", "fwmark", mark, "lookup", "100" });
            }
            net.tcp = try listener(.tcp);
            errdefer _ = linux.close(net.tcp);
            net.udp = try listener(.udp);
            errdefer _ = linux.close(net.udp);
            net.dns_tcp = try listener(.tcp);
            errdefer _ = linux.close(net.dns_tcp);
            net.dns_udp = try listener(.udp);
        }
    };

    fn removeLink(io: std.Io, host_index: u32) void {
        if (c.if_nametoindex(host) != host_index) return;
        ip(io, &.{ "ip", "link", "del", host }) catch |err| {
            log.warn("delete " ++ host ++ ": {t}", .{err});
        };
    }

    pub fn deinit(net: *Network, io: Io) void {
        net.ifaces.deinit(net.gpa);
        _ = linux.close(net.dns_udp);
        _ = linux.close(net.dns_tcp);
        _ = linux.close(net.udp);
        _ = linux.close(net.tcp);
        // Namespace destruction is asynchronous; allow an immediate restart.
        removeLink(io, net.host_index);
        net.ns.deinit();
    }
};
