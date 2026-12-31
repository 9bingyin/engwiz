const std = @import("std");
const linux = std.os.linux;
const c = @import("c");
const abi = @import("abi.zig");
const network = @import("network.zig");
const Policy = @import("routing.zig").Policy;
const Controller = @import("controller.zig");
const check = @import("errors.zig").check;
const expect = std.testing.expect;
const be = std.mem.nativeToBig;

fn ip(io: std.Io, args: []const []const u8) !void {
    var child = try std.process.spawn(io, .{ .argv = args });
    defer child.kill(io);
    if (!(try child.wait(io)).success()) return error.TestTopology;
}

fn configureClient(io: std.Io) !void {
    try ip(io, &.{ "ip", "link", "set", "client", "up" });
    try ip(io, &.{ "ip", "addr", "add", "192.168.7.2/24", "dev", "client" });
    try ip(io, &.{ "ip", "addr", "add", "2001:db8:7::2/64", "dev", "client", "nodad" });
    try ip(io, &.{ "ip", "route", "add", "default", "via", "192.168.7.1" });
    try ip(io, &.{ "ip", "-6", "route", "add", "default", "via", "2001:db8:7::1" });
}

fn topology(io: std.Io, client: network.Namespace) !void {
    var buf: [64]u8 = undefined;
    const target = try std.mem.print(&buf, "/proc/{d}/fd/{d}", .{ linux.getpid(), client.fd });
    try ip(io, &.{ "ip", "link", "set", "lo", "up" });
    try ip(io, &.{ "ip", "link", "add", "lan", "type", "veth", "peer", "name", "client", "netns", target });
    try ip(io, &.{ "ip", "link", "set", "lan", "up" });
    try ip(io, &.{ "ip", "addr", "add", "192.168.7.1/24", "dev", "lan" });
    try ip(io, &.{ "ip", "addr", "add", "2001:db8:7::1/64", "dev", "lan", "nodad" });
    try client.withNetns(io, configureClient);
}

fn setupWan(io: std.Io, ethernet: bool) !void {
    if (ethernet) {
        try ip(io, &.{ "ip", "link", "add", "wan", "type", "dummy" });
    } else {
        try ip(io, &.{ "ip", "link", "add", "wan", "type", "gre", "local", "192.168.7.1", "remote", "192.168.7.2" });
    }
    try ip(io, &.{ "ip", "link", "set", "wan", "up" });
    try ip(io, &.{ "ip", "addr", "add", "192.0.2.10/24", "dev", "wan" });
    try ip(io, &.{ "ip", "addr", "add", "2001:db8::10/64", "dev", "wan", "nodad" });
    for ([_][]const u8{ "-4", "-6" }, [_][]const u8{ "192.0.2.1", "2001:db8::1" }) |family, gw| {
        if (ethernet) {
            try ip(io, &.{ "ip", family, "neigh", "add", gw, "lladdr", "02:01:02:03:04:05", "nud", "permanent", "dev", "wan" });
            try ip(io, &.{ "ip", family, "route", "add", "default", "via", gw, "dev", "wan" });
        } else {
            try ip(io, &.{ "ip", family, "route", "add", "default", "dev", "wan" });
        }
    }
}

fn socket(family: u32, kind: u32) !i32 {
    const fd = linux.socket(family, kind | linux.SOCK.CLOEXEC, 0);
    try check(fd);
    const sock: i32 = @intCast(fd);
    errdefer _ = linux.close(sock);
    const timeout: linux.timeval = .{ .sec = 3, .usec = 0 };
    try std.posix.setsockopt(sock, linux.SOL.SOCKET, linux.SO.SNDTIMEO, std.mem.asBytes(&timeout));
    return sock;
}

fn readable(fd: i32) !void {
    var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN }};
    if (try std.posix.poll(&fds, 3000) == 0) return error.ReceiveTimeout;
}

fn send(fd: i32) !void {
    const n = linux.write(fd, "x", 1);
    try check(n);
    try expect(n == 1);
}

fn receive(fd: i32) !void {
    try readable(fd);
    var byte: [1]u8 = undefined;
    const n = linux.read(fd, &byte, 1);
    try check(n);
    try expect(n == 1 and byte[0] == 'x');
}

fn bulkTcp(tx: i32, rx: i32) !void {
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

fn segmentedUdp(tx: i32, rx: i32) !void {
    const segment: i32 = 1024;
    try std.posix.setsockopt(tx, linux.IPPROTO.UDP, linux.UDP.SEGMENT, std.mem.asBytes(&segment));
    const payload: [segment * 8]u8 = @splat(0x6b);
    const n = linux.write(tx, &payload, payload.len);
    try check(n);
    try expect(n == payload.len);
    for (0..8) |_| {
        try readable(rx);
        var buf: [segment + 1]u8 = undefined;
        const count = linux.read(rx, &buf, buf.len);
        try check(count);
        try std.testing.expectEqualSlices(u8, payload[0..segment], buf[0..count]);
    }
}

fn evict(controller: *Controller, name: [:0]const u8, key: abi.Flow) !void {
    const map = c.bpf_object__find_map_by_name(controller.object, name.ptr) orelse return error.MissingMap;
    try check(c.bpf_map__delete_elem(map, &key, @sizeOf(abi.Flow), 0));
}

fn address(addr: anytype) abi.Ip {
    var result: abi.Ip = .{ .bytes = @splat(0) };
    result.bytes[0..@sizeOf(@TypeOf(addr.addr))].* = @bitCast(addr.addr);
    return result;
}

fn source(fd: i32, comptime T: type) !T {
    var addr: T = undefined;
    var len: linux.socklen_t = @sizeOf(T);
    try check(linux.getsockname(fd, @ptrCast(&addr), &len));
    return addr;
}

fn flow(src: anytype, dst: @TypeOf(src), protocol: u8) abi.Flow {
    return .{ .src = address(src), .dst = address(dst), .sport = src.port, .dport = dst.port, .version = if (src.family == linux.AF.INET) 4 else 6, .protocol = protocol };
}

fn setAction(controller: *Controller, bits: abi.Bitmap, route: abi.Route) !void {
    const index: u32 = @intCast(bits.first() orelse return error.MissingAction);
    const actions = c.bpf_object__find_map_by_name(controller.object, "engwiz_actions") orelse return error.MissingMap;
    try check(c.bpf_map__update_elem(actions, &index, @sizeOf(u32), &route, @sizeOf(abi.Route), 0));
}

const Gateway = struct {
    net: *const network.Network,
    controller: *Controller,
    rules: *const Policy,

    fn exchange(self: Gateway, dst: anytype) !void {
        const T = @TypeOf(dst);
        const tcp = try socket(dst.family, linux.SOCK.STREAM);
        defer _ = linux.close(tcp);
        try check(linux.connect(tcp, &dst, @sizeOf(T)));
        try readable(self.net.tcp);
        const accepted = linux.accept(self.net.tcp, null, null);
        try check(accepted);
        const server: i32 = @intCast(accepted);
        defer _ = linux.close(server);
        const key = flow(try source(tcp, T), dst, linux.IPPROTO.TCP);
        const proxy = (try self.controller.lookup(key)).?;
        try expect(proxy.action == .proxy and proxy.outbound == 1);
        const service = self.rules.services.get(.{ .protocol = key.protocol, .port = std.mem.bigToNative(u16, key.dport) }) orelse return error.MissingService;
        // Evict the result alone after a rule change, then both LRUs.
        for ([_]abi.Action{ .direct, .direct, .block }, 0..) |action, i| {
            try setAction(self.controller, service.bits, .{ .action = action });
            try evict(self.controller, "engwiz_routes", key);
            if (i != 0) try evict(self.controller, "engwiz_paths", key);
            try send(tcp);
            try receive(server);
            try send(server);
            try receive(tcp);
            try expect((try self.controller.lookup(key)).?.action == .proxy);
        }

        try setAction(self.controller, service.bits, proxy);
        try bulkTcp(tcp, server);
        try bulkTcp(server, tcp);

        const udp = try socket(dst.family, linux.SOCK.DGRAM);
        defer _ = linux.close(udp);
        if (dst.family == linux.AF.INET6)
            try std.posix.setsockopt(udp, linux.SOL.IPV6, linux.IPV6.DSTOPTS, &.{ 0, 0, 0, 0, 0, 0, 0, 0 });
        try check(linux.connect(udp, &dst, @sizeOf(T)));
        const Reply = struct {
            from: T,
            to: T,
            fn reply(ctx: @This()) !void {
                const fd = try socket(ctx.from.family, linux.SOCK.DGRAM);
                defer _ = linux.close(fd);
                try std.posix.setsockopt(fd, linux.SOL.IP, linux.IP.TRANSPARENT, std.mem.asBytes(&@as(i32, 1)));
                try check(linux.bind(fd, @ptrCast(&ctx.from), @sizeOf(T)));
                try check(linux.connect(fd, &ctx.to, @sizeOf(T)));
                try send(fd);
            }
        };
        const reply: Reply = .{ .from = dst, .to = try source(udp, T) };
        const udp_key = flow(reply.to, dst, linux.IPPROTO.UDP);
        for (0..2) |i| {
            try send(udp);
            try receive(self.net.udp);
            if (i == 0) {
                try evict(self.controller, "engwiz_udp", udp_key);
                try evict(self.controller, "engwiz_routes", udp_key);
            }
            try self.net.ns.withNetns(reply, Reply.reply);
            try receive(udp);
        }
        try segmentedUdp(udp, self.net.udp);
    }

    fn exercise(self: Gateway) !void {
        try self.exchange(linux.sockaddr.in{ .addr = be(u32, 0xcb007101), .port = be(u16, 443) });
        try self.exchange(linux.sockaddr.in6{ .addr = .{ 0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = be(u16, 443), .scope_id = 0, .flowinfo = 0 });
    }
};

const Packet = struct {
    ifindex: u32 = 0,
    gso_size: u32 = 0,
    mark: u32 = 0,
    expected_mark: ?u32 = null,
};

fn verdict(controller: *Controller, frame: []const u8, expected: i32, options: Packet) !void {
    var skb: [c.ENGWIZ_SKB_WORDS]u32 = @splat(0);
    skb[c.ENGWIZ_SKB_IFINDEX] = options.ifindex;
    skb[c.ENGWIZ_SKB_GSO_SIZE] = options.gso_size;
    skb[c.ENGWIZ_SKB_MARK] = options.mark;
    const prog = c.bpf_object__find_program_by_name(controller.object, "lan_ingress") orelse return error.MissingProgram;
    var run: c.struct_bpf_test_run_opts = .{
        .sz = @sizeOf(c.struct_bpf_test_run_opts),
        .ctx_in = &skb,
        .ctx_size_in = @sizeOf(@TypeOf(skb)),
        .ctx_out = &skb,
        .ctx_size_out = @sizeOf(@TypeOf(skb)),
        .data_in = frame.ptr,
        .data_size_in = @intCast(frame.len),
    };
    try check(c.bpf_prog_test_run_opts(c.bpf_program__fd(prog), &run));
    try std.testing.expectEqual(expected, @as(i32, @bitCast(run.retval)));
    if (options.expected_mark) |mark| try std.testing.expectEqual(mark, skb[c.ENGWIZ_SKB_MARK]);
}

fn policy(controller: *Controller, rules: *const Policy, io: std.Io, wan: ?u32) !void {
    var frame = [_]u8{
        2,    0, 0,   0,  0,   1, 2,    0, 0,  0,  0, 2, 8,   0,
        0x45, 0, 0,   28, 0,   0, 0,    0, 64, 17, 0, 0, 192, 168,
        7,    2, 203, 0,  113, 1, 0x80, 1, 0,  53, 0, 8, 0,   0,
    };
    try verdict(controller, &frame, c.TCX_NEXT, .{ .mark = 7, .expected_mark = 7 });
    try verdict(controller, frame[0..40], c.TCX_DROP, .{});
    var aggregate = frame;
    aggregate[17] = 0; // IP and UDP lengths omitted on a GSO skb.
    aggregate[39] = 0;
    try verdict(controller, &aggregate, c.TCX_DROP, .{});
    try verdict(controller, &aggregate, c.TCX_NEXT, .{ .gso_size = 1400 });
    frame[20] = 0x20; // IPv4 MF
    try verdict(controller, &frame, c.TCX_DROP, .{});
    frame[20] = 0;
    frame[23] = linux.IPPROTO.ICMP;
    try verdict(controller, &frame, c.TCX_NEXT, .{});
    frame[23] = linux.IPPROTO.UDP;

    var v6: [14 + 40 + 8 + 20]u8 = @splat(0);
    v6[12..15].* = .{ 0x86, 0xdd, 0x60 };
    v6[19] = 28;
    v6[20] = linux.IPPROTO.FRAGMENT;
    v6[38] = 0x20;
    v6[57] = 1; // First fragment, more to come.
    for ([_]u8{ linux.IPPROTO.ICMPV6, linux.IPPROTO.ESP, linux.IPPROTO.UDP }) |next| {
        v6[54] = next;
        try verdict(controller, &v6, if (next == linux.IPPROTO.UDP) c.TCX_DROP else c.TCX_NEXT, .{});
    }
    v6[19] = 0;
    v6[54] = linux.IPPROTO.TCP;
    v6[57] = 0;
    v6[74] = 0x50;
    v6[75] = 2;
    try verdict(controller, &v6, c.TCX_DROP, .{});
    try verdict(controller, &v6, c.TCX_DROP, .{ .gso_size = 1400 }); // MATCH,block
    v6[65] = 80;
    try verdict(controller, &v6, c.TCX_NEXT, .{ .gso_size = 1400 });

    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 53) };
    const udp = try socket(linux.AF.INET, linux.SOCK.DGRAM);
    defer _ = linux.close(udp);
    try check(linux.connect(udp, &dst, @sizeOf(@TypeOf(dst))));
    const key = flow(try source(udp, linux.sockaddr.in), dst, linux.IPPROTO.UDP);
    try network.markBypass(udp);
    try send(udp);
    try expect(try controller.lookup(key) == null);
    try std.posix.setsockopt(udp, linux.SOL.SOCKET, linux.SO.MARK, std.mem.asBytes(&@as(u32, 0)));
    try send(udp);
    try expect((try controller.lookup(key)).?.action == .direct);
    if (wan) |index| {
        // The late reverse packet must not make the next outbound packet skip a new block rule.
        try evict(controller, "engwiz_udp", key);
        var reply = frame;
        reply[26..30].* = key.dst.bytes[0..4].*;
        reply[30..34].* = key.src.bytes[0..4].*;
        reply[34..36].* = @bitCast(key.dport);
        reply[36..38].* = @bitCast(key.sport);
        try verdict(controller, &reply, c.TCX_NEXT, .{ .ifindex = index });
    }
    const local: abi.Address = .{ .ip = address(dst), .version = 4 };
    const prefix = rules.matchIp(local).bits;
    try setAction(controller, prefix, .{ .mark = 123 });
    try verdict(controller, &frame, c.TCX_NEXT, .{ .expected_mark = 123 });
    try setAction(controller, prefix, .{ .action = .block });
    try send(udp);
    try expect((try controller.lookup(key)).?.action == .block);

    for ([_][]const u8{ "add", "del" }, [_]bool{ true, false }) |op, present| {
        try ip(io, &.{ "ip", "addr", op, "203.0.113.1/32", "dev", "lo" });
        try readable(controller.address_fd);
        if (!present) {
            const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_local") orelse return error.MissingMap;
            try check(c.bpf_map__delete_elem(map, &local, @sizeOf(abi.Address), 0));
        }
        try controller.refreshAddresses();
        try expect(controller.addresses.contains(local) == present);
        try verdict(controller, &frame, if (present) c.TCX_NEXT else c.TCX_DROP, .{});
    }
}

fn ordered(controller: *Controller, rules: *const Policy) !void {
    const services = c.bpf_object__find_map_by_name(controller.object, "engwiz_services") orelse return error.MissingMap;
    try std.testing.expectEqual(rules.services.count(), c.bpf_map__max_entries(services));
    var frame = [_]u8{
        2,    0, 0,   0,  0,   1, 2,    0, 0,  0,   0, 2, 8,   0,
        0x45, 0, 0,   28, 0,   0, 0,    0, 64, 17,  0, 0, 192, 168,
        7,    2, 198, 51, 100, 1, 0x80, 1, 1,  187, 0, 8, 0,   0,
    };
    const src: linux.sockaddr.in = .{ .addr = be(u32, 0xc0a80702), .port = be(u16, 32769) };
    for ([_]struct { u32, ?[]const u8, u16, abi.Action }{
        .{ 0xc6336401, "Host123.test.", 443, .proxy },
        .{ 0xc6336401, "later.test", 443, .direct },
        .{ 0xc6336401, null, 443, .direct },
        .{ 0xc6336501, "later.test", 443, .proxy },
        .{ 0xc6336501, null, 443, .block },
        .{ 0x0a000001, null, 443, .proxy },
        .{ 0xc0000211, null, 8010, .block },
        .{ 0xc0000211, "last.test", 8888, .proxy },
        .{ 0xc0000211, null, 8888, .direct },
    }) |case| {
        const dst: linux.sockaddr.in = .{ .addr = be(u32, case[0]), .port = be(u16, case[2]) };
        const addr: abi.Address = .{ .version = 4, .ip = address(dst) };
        try controller.putDomain(addr, .{ .bits = if (case[1]) |host| try rules.matchDomain(host) else .{} });
        frame[30..34].* = @bitCast(dst.addr);
        frame[36..38].* = @bitCast(dst.port);
        const expected = try rules.matchRoute(case[1], addr, linux.IPPROTO.UDP, case[2], null);
        try std.testing.expectEqual(case[3], expected.action);
        try verdict(controller, &frame, switch (expected.action) {
            .direct => c.TCX_NEXT,
            .block => c.TCX_DROP,
            .proxy => c.TCX_REDIRECT,
        }, .{});
        try std.testing.expectEqual(expected, (try controller.lookup(flow(src, dst, linux.IPPROTO.UDP))).?);
    }

    const dst6: abi.Address = .{ .version = 6, .ip = .{ .bytes = (try std.Io.net.Ip6Address.parse("2001:db8:1::2", 0)).bytes } };
    var v6: [14 + 40 + 8]u8 = @splat(0);
    v6[12..15].* = .{ 0x86, 0xdd, 0x60 };
    v6[19] = 8;
    v6[20] = linux.IPPROTO.UDP;
    v6[38..54].* = dst6.ip.bytes;
    v6[54..62].* = .{ 128, 1, 0, 53, 0, 8, 0, 0 };
    try std.testing.expectEqual(.block, (try rules.matchRoute(null, dst6, linux.IPPROTO.UDP, 53, null)).action);
    try verdict(controller, &v6, c.TCX_DROP, .{});
    try controller.putDomain(dst6, .{ .bits = try rules.matchDomain("later.test") });
    try verdict(controller, &v6, c.TCX_REDIRECT, .{});
    try controller.deleteDomain(dst6);
    try controller.deleteDomain(dst6);
    const domains = c.bpf_object__find_map_by_name(controller.object, "engwiz_domains") orelse return error.MissingMap;
    var bits: abi.Projection = undefined;
    try std.testing.expectError(error.ENOENT, check(c.bpf_map__lookup_elem(domains, &dst6, @sizeOf(abi.Address), &bits, @sizeOf(abi.Projection), 0)));
}

fn dnsRead(fd: i32, tcp: bool, expected: []const u8, peer: ?*linux.sockaddr.in) !void {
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

fn dnsUpstream(tcp: bool) !i32 {
    const kind: u32 = if (tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const upstream = try socket(linux.AF.INET, kind);
    errdefer _ = linux.close(upstream);
    const addr: linux.sockaddr.in = .{ .addr = be(u32, 0x7f000001), .port = be(u16, 5354) };
    try std.posix.setsockopt(upstream, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&@as(i32, 1)));
    try check(linux.bind(upstream, @ptrCast(&addr), @sizeOf(@TypeOf(addr))));
    if (tcp) try check(linux.listen(upstream, 1));
    return upstream;
}

fn dnsClient(tcp: bool) !i32 {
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

const dns_request = "\x00\x18\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";

fn dnsQuery(tcp: bool, name: u8, last: u8, ttl: u8) !void {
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
    reply[26..].* = .{ 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, ttl, 0, 4, 192, 0, 2, last };
    const response = reply[start..];
    const sent = linux.sendto(server, response.ptr, response.len, 0, if (tcp) null else @ptrCast(&peer), if (tcp) 0 else @sizeOf(@TypeOf(peer)));
    try std.testing.expectEqual(response.len, sent);
    try dnsRead(client, tcp, response, null);
}

fn dnsVerdict(controller: *Controller, last: u8, port: u16, expected: abi.Route) !void {
    var frame = [_]u8{
        2,    0, 0,   0,  0, 1,    2,    0, 0,  0,  0, 2, 8,   0,
        0x45, 0, 0,   28, 0, 0,    0,    0, 64, 17, 0, 0, 192, 168,
        7,    2, 192, 0,  2, last, 0x80, 1, 0,  0,  0, 8, 0,   0,
    };
    const src: linux.sockaddr.in = .{ .addr = be(u32, 0xc0a80702), .port = be(u16, 32769) };
    const dst: linux.sockaddr.in = .{ .addr = @bitCast(frame[30..34].*), .port = be(u16, port) };
    frame[36..38].* = @bitCast(dst.port);
    try verdict(controller, &frame, switch (expected.action) {
        .direct => c.TCX_NEXT,
        .block => c.TCX_DROP,
        .proxy => c.TCX_REDIRECT,
    }, .{});
    try std.testing.expectEqual(expected, (try controller.lookup(flow(src, dst, linux.IPPROTO.UDP))).?);
}

fn unknownDomain(init: std.process.Init) !void {
    var cfg = try @import("config.zig").parse(init.arena, init.io, "unknown",
        \\{"gateway":{"lan":"lan"},"sniffing":{"enable":true,"protocols":["quic,443,444","stun,3478"],
        \\ "skip":["IP-CIDR,192.0.2.99/32"]},
        \\ "route":{"rules":["DST-PORT,444,block","DOMAIN,a.test,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const net = try network.Network.init(init.io, "lan", null, .auto);
    defer net.deinit(init.io);
    var controller = try Controller.init(init.gpa, &net, &cfg.policy);
    defer controller.deinit();
    try dnsVerdict(&controller, 101, 443, .{ .action = .proxy });
    try dnsVerdict(&controller, 101, 444, .{ .action = .block });
    try dnsVerdict(&controller, 101, 445, .{});
    try dnsVerdict(&controller, 99, 443, .{});
}

fn dnsTransports(init: std.process.Init, cfg: *@import("config.zig").Config, controller: *Controller) !void {
    const original = cfg.settings.dns.?.upstream;
    defer cfg.settings.dns.?.upstream = original;
    for ([_]bool{ true, false }) |tcp| {
        cfg.settings.dns.?.upstream = if (tcp) "127.0.0.1:5354" else "tcp://127.0.0.1:5354";
        var dns = try @import("dns.zig").Service.init(init.io, init.gpa, cfg);
        try dns.start(controller);
        defer dns.stop();
        // Leave more partial prefixes and bodies than workers, then resume both.
        var idle: [20]i32 = undefined;
        var opened: usize = 0;
        defer for (idle[0..opened]) |fd| {
            _ = linux.close(fd);
        };
        if (tcp) for (&idle, 0..) |*fd, i| {
            fd.* = try dnsClient(true);
            opened += 1;
            const n: usize = if (i % 2 == 0) 1 else 12;
            try std.testing.expectEqual(n, linux.write(fd.*, dns_request, n));
        };
        const client = try dnsClient(tcp);
        defer _ = linux.close(client);
        var truncated = dns_request.*;
        truncated[4..6].* = .{ 0x83, 0x80 };
        const udp_request = dns_request[2..];
        if (!tcp) {
            try std.testing.expectEqual(udp_request.len, linux.write(client, udp_request.ptr, udp_request.len));
            var failed = dns_request.*;
            failed[4..6].* = .{ 0x81, 0x82 };
            try dnsRead(client, false, failed[2..], null);
        }
        const listener = try dnsUpstream(true);
        defer _ = linux.close(listener);
        if (tcp) {
            const udp = try dnsUpstream(false);
            defer _ = linux.close(udp);
            try std.testing.expectEqual(dns_request.len, linux.write(client, dns_request, dns_request.len));
            var peer: linux.sockaddr.in = undefined;
            try dnsRead(udp, false, udp_request, &peer);
            try std.testing.expectEqual(udp_request.len, linux.sendto(udp, truncated[2..].ptr, udp_request.len, 0, @ptrCast(&peer), @sizeOf(@TypeOf(peer))));
        } else {
            try std.testing.expectEqual(udp_request.len, linux.write(client, udp_request.ptr, udp_request.len));
        }
        try readable(listener);
        const connection = linux.accept(listener, null, null);
        try check(connection);
        const server: i32 = @intCast(connection);
        defer _ = linux.close(server);
        try dnsRead(server, true, dns_request, null);
        var response: [dns_request.len + 32 * 16]u8 = undefined;
        response[0..dns_request.len].* = dns_request.*;
        response[4..6].* = .{ 0x81, 0x80 };
        const count: u8 = if (tcp) 1 else 32;
        response[9] = count;
        const len = dns_request.len + 16 * @as(usize, count);
        std.mem.writeInt(u16, response[0..2], @intCast(len - 2), .big);
        for (0..count) |i| {
            response[dns_request.len + 16 * i ..][0..16].* = .{ 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, @intCast(120 + i) };
        }
        try std.testing.expectEqual(len, linux.write(server, &response, len));
        try dnsRead(client, tcp, if (tcp) response[0..len] else truncated[2..], null);
        if (tcp) {
            var rejected = dns_request.*;
            rejected[23] = 65;
            for ([_]usize{ 1, 12 }, idle[0..2]) |n, fd| {
                const rest = rejected[n..];
                try std.testing.expectEqual(rest.len, linux.write(fd, rest.ptr, rest.len));
                var empty = rejected;
                empty[4..6].* = .{ 0x81, 0x80 };
                try dnsRead(fd, true, &empty, null);
            }

            const udp = try dnsUpstream(false);
            defer _ = linux.close(udp);
            const refused = "\x00\x0c\x12\x34\x81\x85" ++ @as([8]u8, @splat(0));
            const cycle = "\x00\x26\x12\x34\x81\x80\x00\x01\x00\x01" ++ dns_request[10..] ++
                "\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x01\x00\x02\xc0\x0c";
            for ([_][]const u8{ refused, cycle }) |answer| {
                try std.testing.expectEqual(dns_request.len, linux.write(client, dns_request, dns_request.len));
                var peer: linux.sockaddr.in = undefined;
                try dnsRead(udp, false, udp_request, &peer);
                const body = answer[2..];
                try std.testing.expectEqual(body.len, linux.sendto(udp, body.ptr, body.len, 0, @ptrCast(&peer), @sizeOf(@TypeOf(peer))));
                try dnsRead(client, true, answer, null);
            }
        }
    }
    std.log.info("DNS TCP partial frames, retry, UDP truncation, SERVFAIL and reply passthrough passed", .{});
}

fn dnsProjection(init: std.process.Init) !void {
    var cfg = try @import("config.zig").parse(init.arena, init.io, "dns",
        \\{"gateway":{"lan":"lan"},"outbounds":{"edge":{"address":"127.0.0.1:1080"}},
        \\ "dns":{"listen":["127.0.0.1:5353","[::1]:5353"],"upstream":"tcp+udp://127.0.0.1:5354","reject_qtypes":["HTTPS"]},
        \\ "sniffing":{"enable":true,"protocols":["quic,443","stun,3478"],"skip":["DOMAIN,s.test"]},
        \\ "route":{"rules":["IP-CIDR,192.0.2.99/32,direct","DST-PORT,444,block","PROTOCOL,stun,direct",
        \\ "DOMAIN,a.test,direct","DOMAIN,b.test,block","DOMAIN,c.test,edge","DST-PORT,443,direct","MATCH,block"]}}
    );
    defer cfg.deinit();
    const net = try network.Network.init(init.io, "lan", null, .auto);
    defer net.deinit(init.io);
    var controller = try Controller.init(init.gpa, &net, &cfg.policy);
    defer controller.deinit();
    try dnsTransports(init, &cfg, &controller);
    var dns = try @import("dns.zig").Service.init(init.io, init.gpa, &cfg);
    try dns.start(&controller);
    defer dns.stop();

    const table = &dns.handler.table;
    table.mutex.lockUncancelable(init.io);
    table.capacity = 2;
    table.mutex.unlock(init.io);
    try dnsQuery(false, 'b', 107, 60);
    try dnsQuery(false, 'b', 107, 60);
    try dnsQuery(false, 'a', 107, 60);
    try dnsVerdict(&controller, 107, 445, .{});
    try dnsQuery(false, 's', 106, 60);
    try dnsVerdict(&controller, 107, 445, .{ .action = .block });
    table.mutex.lockUncancelable(init.io);
    table.capacity = abi.domain_capacity;
    table.mutex.unlock(init.io);
    try dnsVerdict(&controller, 106, 443, .{});
    try dnsVerdict(&controller, 106, 3478, .{ .action = .block });
    try dnsQuery(false, 'a', 101, 60);
    try dnsVerdict(&controller, 101, 443, .{});
    try dnsQuery(true, 'c', 102, 60);
    try dnsVerdict(&controller, 102, 443, .{ .action = .proxy, .outbound = 1 });
    try dnsQuery(false, 'b', 103, 60);
    try dnsVerdict(&controller, 103, 443, .{ .action = .block });
    try dnsQuery(true, 'd', 103, 60);
    try dnsVerdict(&controller, 103, 443, .{ .action = .proxy });
    try dnsQuery(true, 'b', 101, 60);
    try dnsVerdict(&controller, 101, 443, .{ .action = .proxy });
    try dnsVerdict(&controller, 101, 444, .{ .action = .block });
    try dnsVerdict(&controller, 101, 445, .{});
    try dnsVerdict(&controller, 103, 3478, .{ .action = .proxy });
    const addr: abi.Address = .{ .version = 4, .ip = .{ .bytes = .{ 192, 0, 2, 101 } ++ @as([12]u8, @splat(0)) } };
    const snapshot = try dns.handler.table.lookup(init.arena.allocator(), addr);
    try expect(snapshot.names.len == 2 and snapshot.projection.?.pending());
    try dnsQuery(false, 'b', 99, 60);
    try dnsQuery(true, 'c', 99, 60);
    try dnsVerdict(&controller, 99, 443, .{});
    try dnsVerdict(&controller, 105, 443, .{ .action = .proxy });
    try dnsQuery(false, 'd', 105, 1);
    try dnsVerdict(&controller, 105, 443, .{});
    try dnsQuery(false, 'a', 104, 1);
    try dnsVerdict(&controller, 104, 445, .{});
    try dnsQuery(true, 'b', 101, 1);
    try std.Io.sleep(init.io, .fromMilliseconds(2200), .boot);
    try dnsVerdict(&controller, 105, 443, .{ .action = .proxy });
    try dnsVerdict(&controller, 104, 445, .{ .action = .block });
    try dnsVerdict(&controller, 101, 443, .{});
    std.log.info("DNS UDP/TCP NODATA, forwarding, projection, conflicts and TTL passed", .{});
}

fn partialRefresh(controller: *Controller, io: std.Io) !void {
    const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_local") orelse return error.MissingMap;
    const before = controller.addresses.count();
    // Leave exactly one slot for two new addresses; the first update must survive the second failing.
    var filler = std.mem.zeroes(abi.Address);
    for (0..c.bpf_map__max_entries(map) - before - 1) |i| {
        filler.ip.bytes[0..4].* = @bitCast(@as(u32, @intCast(i)));
        try check(c.bpf_map__update_elem(map, &filler, @sizeOf(abi.Address), &@as(u8, 1), 1, c.BPF_NOEXIST));
    }
    try ip(io, &.{ "ip", "addr", "add", "192.0.2.21/32", "dev", "lo" });
    try ip(io, &.{ "ip", "addr", "add", "192.0.2.22/32", "dev", "lo" });
    try std.testing.expectError(error.E2BIG, controller.refreshAddresses());
    try expect(controller.addresses.count() == before + 1);
    try check(c.bpf_map__delete_elem(map, &filler, @sizeOf(abi.Address), 0));
    try controller.refreshAddresses();
    try expect(controller.addresses.count() == before + 2);
    try ip(io, &.{ "ip", "addr", "del", "192.0.2.21/32", "dev", "lo" });
    try ip(io, &.{ "ip", "addr", "del", "192.0.2.22/32", "dev", "lo" });
}

pub fn main(init: std.process.Init) !void {
    try check(linux.unshare(linux.CLONE.NEWNET));
    const io = init.io;
    const client = try network.Namespace.init();
    defer client.deinit();
    try topology(io, client);
    try unknownDomain(init);
    try dnsProjection(init);
    var cfg = try @import("config.zig").parse(init.arena, io, "integration",
        \\{"gateway":{"lan":"lan","wan":"wan"},"outbounds":{"a":{"address":"127.0.0.1:1080"},"b":{"address":"127.0.0.1:1081"}},
        \\ "route":{"rules":["DOMAIN-REGEX,^(?:first|host\\d{2,4})\\.test$,a","IP-CIDR,198.51.100.0/24,direct",
        \\ "DOMAIN,later.test,b","IP-CIDR,198.51.0.0/16,block","IP-CIDR,198.51.100.0/25,block",
        \\ "DST-PORT,443,a","IP-CIDR,203.0.113.0/24,direct","DST-PORT,8000-8010,block","IP-CIDR6,2001:db8::/32,block","IP-CIDR,2001:db8:1::/48,direct","DST-PORT,80,direct","MATCH,block"]}}
    );
    defer cfg.deinit();
    const arena = init.arena.allocator();
    const rules = &cfg.policy;
    // The last two bits compete with the earlier port and prefix rules.
    while (rules.actions.items.len < abi.Bitmap.capacity - 2) {
        _ = try rules.slot(arena, .{ .mark = @intCast(rules.actions.items.len) });
    }
    try rules.addDomain(arena, .exact, "last.test", try rules.slot(arena, .{ .action = .proxy, .outbound = 2 }));
    try rules.addService(arena, linux.IPPROTO.UDP, 0, (try rules.slot(arena, .{ .mark = 42 })).bits);

    {
        const net = try network.Network.init(io, "lan", null, .auto);
        defer net.deinit(io);
        var controller = try Controller.init(init.gpa, &net, rules);
        defer controller.deinit();
        try expect(controller.count == 4);
        try ordered(&controller, rules);
        try client.withNetns(Gateway{ .net = &net, .controller = &controller, .rules = rules }, Gateway.exercise);
        std.log.info("LAN only: ordered IP/domain/service decisions and proxy exchange passed", .{});
    }
    for ([_]bool{ true, false }) |ethernet| {
        try setupWan(io, ethernet);
        if (ethernet) {
            const net = try network.Network.init(io, null, "wan", .auto);
            defer net.deinit(io);
            var controller = try Controller.init(init.gpa, &net, rules);
            defer controller.deinit();
            try expect(controller.count == 4);
            const gateway: Gateway = .{ .net = &net, .controller = &controller, .rules = rules };
            try gateway.exercise();
            std.log.info("WAN only: proxy exchange passed", .{});
        }
        for ([_]network.LinkMode{ .auto, .veth }) |mode| {
            {
                const net = try network.Network.init(io, "lan", "wan", mode);
                defer net.deinit(io);
                var controller = try Controller.init(init.gpa, &net, rules);
                defer controller.deinit();
                try policy(&controller, rules, io, if (ethernet) net.wan_index else null);
                const gateway: Gateway = .{ .net = &net, .controller = &controller, .rules = rules };
                try gateway.exercise();
                try client.withNetns(gateway, Gateway.exercise);
                if (ethernet and mode == .auto) try partialRefresh(&controller, io);
                std.log.info("{s}: L2 LAN + {s} WAN, TCP/UDP IPv4/IPv6 passed", .{ if (net.netkit) "netkit" else "veth", if (ethernet) "L2" else "L3" });
            }
            try expect(c.if_nametoindex("engwiz-host") == 0);
        }
        try ip(io, &.{ "ip", "link", "del", "wan" });
    }
}
