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
pub const engwiz_integration = true;

const it = @import("integration_support.zig");
const dns_request = it.dns_request;

fn setupWan(io: std.Io, ethernet: bool) !void {
    if (ethernet) {
        try it.ip(io, &.{ "ip", "link", "add", "wan", "type", "dummy" });
    } else {
        try it.ip(io, &.{ "ip", "link", "add", "wan", "type", "gre", "local", "192.168.7.1", "remote", "192.168.7.2" });
    }
    try it.ip(io, &.{ "ip", "link", "set", "wan", "up" });
    try it.ip(io, &.{ "ip", "addr", "add", "192.0.2.10/24", "dev", "wan" });
    try it.ip(io, &.{ "ip", "addr", "add", "2001:db8::10/64", "dev", "wan", "nodad" });
    for ([_][]const u8{ "-4", "-6" }, [_][]const u8{ "192.0.2.1", "2001:db8::1" }) |family, gw| {
        if (ethernet) {
            try it.ip(io, &.{ "ip", family, "neigh", "add", gw, "lladdr", "02:01:02:03:04:05", "nud", "permanent", "dev", "wan" });
            try it.ip(io, &.{ "ip", family, "route", "add", "default", "via", gw, "dev", "wan" });
        } else {
            try it.ip(io, &.{ "ip", family, "route", "add", "default", "dev", "wan" });
        }
    }
}

fn send(fd: i32) !void {
    const n = linux.write(fd, "x", 1);
    try check(n);
    try expect(n == 1);
}

fn receive(fd: i32) !void {
    try it.readable(fd);
    var byte: [1]u8 = undefined;
    const n = linux.read(fd, &byte, 1);
    try check(n);
    try expect(n == 1 and byte[0] == 'x');
}

fn segmentedUdp(tx: i32, rx: i32) !void {
    const segment: i32 = 1024;
    try std.posix.setsockopt(tx, linux.IPPROTO.UDP, linux.UDP.SEGMENT, std.mem.asBytes(&segment));
    const payload: [segment * 8]u8 = @splat(0x6b);
    const n = linux.write(tx, &payload, payload.len);
    try check(n);
    try expect(n == payload.len);
    for (0..8) |_| {
        try it.readable(rx);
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
    index: u32 = 0,

    fn checkPath(self: Gateway, key: abi.Flow) !void {
        if (self.index == 0) return;
        const map = c.bpf_object__find_map_by_name(self.controller.object, "engwiz_paths") orelse return error.MissingMap;
        var path: abi.Path = undefined;
        try check(c.bpf_map__lookup_elem(map, &key, @sizeOf(abi.Flow), &path, @sizeOf(abi.Path), 0));
        const local = key.src.bytes[3] == 1;
        try std.testing.expectEqual(self.index, path.ifindex);
        try expect(path.local == @intFromBool(local) and path.ethernet == 1);
        try std.testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0, key.src.bytes[2], key.src.bytes[3] }, &path.src);
        try std.testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0, key.src.bytes[2], if (local) 2 else 1 }, &path.dst);
    }

    fn exchange(self: Gateway, dst: anytype) !void {
        const T = @TypeOf(dst);
        const tcp = try it.dial(dst, linux.SOCK.STREAM);
        defer _ = linux.close(tcp);
        const server = try it.accept(self.net.tcp);
        defer _ = linux.close(server);
        const key = flow(try it.source(tcp, T), dst, linux.IPPROTO.TCP);
        try self.checkPath(key);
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
        try it.bulkTcp(tcp, server);
        try it.bulkTcp(server, tcp);

        const udp = try it.socket(dst.family, linux.SOCK.DGRAM);
        defer _ = linux.close(udp);
        if (dst.family == linux.AF.INET6)
            try std.posix.setsockopt(udp, linux.SOL.IPV6, linux.IPV6.DSTOPTS, &.{ 0, 0, 0, 0, 0, 0, 0, 0 });
        try check(linux.connect(udp, &dst, @sizeOf(T)));
        const Reply = struct {
            from: T,
            to: T,
            fn reply(ctx: @This()) !void {
                const fd = try it.socket(ctx.from.family, linux.SOCK.DGRAM);
                defer _ = linux.close(fd);
                try std.posix.setsockopt(fd, linux.SOL.IP, linux.IP.TRANSPARENT, std.mem.asBytes(&@as(i32, 1)));
                try check(linux.bind(fd, @ptrCast(&ctx.from), @sizeOf(T)));
                try check(linux.connect(fd, &ctx.to, @sizeOf(T)));
                try send(fd);
            }
        };
        const reply: Reply = .{ .from = dst, .to = try it.source(udp, T) };
        const udp_key = flow(reply.to, dst, linux.IPPROTO.UDP);
        for (0..2) |i| {
            try send(udp);
            try receive(self.net.udp);
            try self.checkPath(udp_key);
            if (i == 0) {
                try evict(self.controller, "engwiz_udp", udp_key);
                try evict(self.controller, "engwiz_routes", udp_key);
            }
            try self.net.ns.withNetns(reply, Reply.reply);
            try receive(udp);
        }
        try segmentedUdp(udp, self.net.udp);
    }

    fn remote(self: Gateway) !void {
        try self.exchange(linux.sockaddr.in{ .addr = be(u32, 0xcb007101), .port = be(u16, 443) });
    }

    fn exercise(self: Gateway) !void {
        try self.remote();
        try self.exchange(linux.sockaddr.in6{ .addr = .{ 0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = be(u16, 443), .scope_id = 0, .flowinfo = 0 });
    }
};

const Packet = struct {
    egress: bool = false,
    ifindex: u32 = 0,
    gso_size: u32 = 0,
    mark: u32 = 0,
    expected_mark: ?u32 = null,
};

fn verdict(controller: *Controller, frame: []const u8, expected: i32, options: Packet) !void {
    var skb: [c.ENGWIZ_SKB_WORDS]u32 = @splat(0);
    skb[c.ENGWIZ_SKB_IFINDEX] = if (options.ifindex != 0) options.ifindex else c.if_nametoindex("lan");
    skb[c.ENGWIZ_SKB_GSO_SIZE] = options.gso_size;
    skb[c.ENGWIZ_SKB_MARK] = options.mark;
    const prog = c.bpf_object__find_program_by_name(controller.object, if (options.egress) "iface_egress" else "iface_ingress") orelse return error.MissingProgram;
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
    // honk #710: malformed short IP tot_len (< IHL*4), short UDP len (< 8), and truncated TCP SYN must drop.
    var malformed = frame;
    malformed[17] = 12; // IP tot_len < 20-byte IPv4 header
    try verdict(controller, &malformed, c.TCX_DROP, .{});
    malformed[17] = 28;
    malformed[39] = 4; // UDP len < 8-byte UDP header
    try verdict(controller, &malformed, c.TCX_DROP, .{});
    malformed[23] = linux.IPPROTO.TCP; // 28-byte IPv4 packet cannot hold a 20-byte TCP header
    try verdict(controller, &malformed, c.TCX_DROP, .{});
    // honk #710: unicast .255 destination (e.g. inside a /23) must not be treated as broadcast.
    var unicast255 = frame;
    unicast255[33] = 255; // 203.0.113.255
    unicast255[36..38].* = .{ 0x01, 0xbb }; // port 443 -> DST-PORT,443,a
    try verdict(controller, &unicast255, c.TCX_REDIRECT, .{});
    var aggregate = frame;
    aggregate[17] = 0; // IP and UDP lengths omitted on a GSO skb.
    aggregate[39] = 0;
    try verdict(controller, &aggregate, c.TCX_DROP, .{});
    try verdict(controller, &aggregate, c.TCX_NEXT, .{ .gso_size = 1400 });
    frame[20] = 0x20; // IPv4 MF
    try verdict(controller, &frame, c.TCX_DROP, .{});
    frame[20] = 0x00;
    frame[21] = 0x01; // RFC 791 non-first fragment (offset > 0)
    try verdict(controller, &frame, c.TCX_DROP, .{});
    frame[21] = 0x00;
    frame[39] = 32;
    try verdict(controller, &frame, c.TCX_DROP, .{});
    frame[39] = 8;
    frame[20] = 0;
    frame[23] = linux.IPPROTO.ICMP;
    try verdict(controller, &frame, c.TCX_NEXT, .{});
    frame[23] = linux.IPPROTO.UDP;

    // RFC 791 IPv4 header with options (IHL=6, 4 NOP option bytes) before UDP.
    var v4_opts: [14 + 24 + 8]u8 = @splat(0);
    @memcpy(v4_opts[0..34], frame[0..34]);
    v4_opts[14] = 0x46; // version 4, IHL 6 (24 bytes)
    v4_opts[17] = 32; // tot_len = 24 + 8
    v4_opts[34..38].* = .{ 1, 1, 1, 1 }; // NOP options
    @memcpy(v4_opts[38..46], frame[34..42]);
    try verdict(controller, &v4_opts, c.TCX_NEXT, .{}); // port 53 -> IP-CIDR direct
    v4_opts[40] = 0x01;
    v4_opts[41] = 0xbb; // port 443 -> DST-PORT,443,a (proves options were skipped)
    try verdict(controller, &v4_opts, c.TCX_REDIRECT, .{});

    // RFC 4861 / dae #853 / dae #858: link-local, loopback, broadcast and multicast bypass block rules.
    var special4 = frame;
    special4[36] = 0x1f;
    special4[37] = 0x45; // port 8005 hits DST-PORT,8000-8010,block for unicast global destinations
    for ([_][4]u8{
        .{ 0, 0, 0, 1 },
        .{ 127, 0, 0, 1 },
        .{ 169, 254, 1, 1 },
        .{ 224, 0, 0, 251 },
        .{ 255, 255, 255, 255 },
    }) |dst_ip| {
        special4[30..34].* = dst_ip;
        try verdict(controller, &special4, c.TCX_NEXT, .{});
    }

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
    v6[54] = linux.IPPROTO.UDP;
    v6[56] = 0x00;
    v6[62..70].* = .{ 0x80, 1, 0, 80, 0, 8, 0, 0 };
    v6[57] = 0x08; // Only the offset distinguishes this from the direct atomic fragment below.
    try verdict(controller, &v6, c.TCX_DROP, .{});
    // RFC 8200 §4.5 atomic fragment (offset=0, M=0) traverses the fragment header normally.
    v6[57] = 0;
    try verdict(controller, &v6, c.TCX_NEXT, .{});
    v6[64..66].* = .{ 0x1f, 0x45 };
    try verdict(controller, &v6, c.TCX_DROP, .{});

    // RFC 8200 chained IPv6 extension headers (HOPOPTS -> ROUTING -> DSTOPTS -> UDP) and >8 header limit.
    var v6_chain: [14 + 40 + 3 * 8 + 8]u8 = @splat(0);
    v6_chain[12..15].* = .{ 0x86, 0xdd, 0x60 };
    v6_chain[19] = 3 * 8 + 8;
    v6_chain[20] = linux.IPPROTO.HOPOPTS;
    v6_chain[38] = 0x20;
    v6_chain[54] = linux.IPPROTO.ROUTING;
    v6_chain[62] = linux.IPPROTO.DSTOPTS;
    v6_chain[70] = linux.IPPROTO.UDP;
    v6_chain[78..86].* = .{ 0x80, 1, 0, 80, 0, 8, 0, 0 };
    try verdict(controller, &v6_chain, c.TCX_NEXT, .{}); // dport=80 -> direct
    v6_chain[80..82].* = .{ 0x1f, 0x45 };
    try verdict(controller, &v6_chain, c.TCX_DROP, .{}); // dport=8005 -> DST-PORT,8000-8010,block

    var v6_deep: [14 + 40 + 9 * 8 + 8]u8 = @splat(0);
    v6_deep[12..15].* = .{ 0x86, 0xdd, 0x60 };
    v6_deep[19] = 9 * 8 + 8;
    v6_deep[20] = linux.IPPROTO.DSTOPTS;
    v6_deep[38] = 0x20;
    for (0..8) |i| v6_deep[54 + i * 8] = linux.IPPROTO.DSTOPTS;
    v6_deep[54 + 8 * 8] = linux.IPPROTO.UDP;
    v6_deep[54 + 9 * 8 ..][0..8].* = .{ 0x80, 1, 0, 80, 0, 8, 0, 0 };
    try verdict(controller, &v6_deep, c.TCX_DROP, .{}); // exceeds 8-header parse bound

    // IPv6 loopback, link-local (SLAAC/NDP) and multicast (RA) bypass block rules.
    var special6: [14 + 40 + 8]u8 = @splat(0);
    special6[12..15].* = .{ 0x86, 0xdd, 0x60 };
    special6[19] = 8;
    special6[20] = linux.IPPROTO.UDP;
    special6[54..62].* = .{ 0x80, 1, 0x1f, 0x45, 0, 8, 0, 0 };
    for ([_][16]u8{
        @as([15]u8, @splat(0)) ++ .{1}, // ::1
        .{ 0xfe, 0x80 } ++ @as([13]u8, @splat(0)) ++ .{1}, // fe80::1
        .{ 0xff, 0x02 } ++ @as([13]u8, @splat(0)) ++ .{1}, // ff02::1
    }) |dst_ip6| {
        special6[38..54].* = dst_ip6;
        try verdict(controller, &special6, c.TCX_NEXT, .{});
    }

    v6[19] = 0;
    v6[54] = linux.IPPROTO.TCP;
    v6[57] = 0;
    v6[62..70].* = @splat(0);
    v6[74] = 0x50;
    v6[75] = 2;
    try verdict(controller, &v6, c.TCX_DROP, .{});
    try verdict(controller, &v6, c.TCX_DROP, .{ .gso_size = 1400 }); // MATCH,block
    v6[65] = 80;
    try verdict(controller, &v6, c.TCX_NEXT, .{ .gso_size = 1400 });

    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 53) };
    const udp = try it.socket(linux.AF.INET, linux.SOCK.DGRAM);
    defer _ = linux.close(udp);
    try check(linux.connect(udp, &dst, @sizeOf(@TypeOf(dst))));
    const key = flow(try it.source(udp, linux.sockaddr.in), dst, linux.IPPROTO.UDP);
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
    // dae #938: direct(mark: N) on LAN ingress must mark both TCP SYN and subsequent established packets.
    var tcp_frame: [14 + 20 + 20]u8 = @splat(0);
    @memcpy(tcp_frame[0..34], frame[0..34]);
    tcp_frame[17] = 40; // tot_len = 20 + 20
    tcp_frame[23] = linux.IPPROTO.TCP;
    tcp_frame[34..38].* = .{ 0x80, 2, 0, 53 };
    tcp_frame[46] = 0x50; // doff = 5 (20 bytes)
    tcp_frame[47] = 0x02; // SYN
    try verdict(controller, &tcp_frame, c.TCX_NEXT, .{ .expected_mark = 123 });
    tcp_frame[47] = 0x18; // PSH+ACK (non-SYN established packet)
    try verdict(controller, &tcp_frame, c.TCX_NEXT, .{ .expected_mark = 123 });
    try setAction(controller, prefix, .{ .action = .block });
    try send(udp);
    try expect((try controller.lookup(key)).?.action == .block);

    for ([_][]const u8{ "add", "del" }, [_]bool{ true, false }) |op, present| {
        try it.ip(io, &.{ "ip", "addr", op, "203.0.113.1/32", "dev", "lo" });
        try it.readable(controller.address_fd);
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
        const expected = try rules.matchFlow(case[1], null, addr, linux.IPPROTO.UDP, case[2], null, null);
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
    try std.testing.expectEqual(.block, (try rules.matchFlow(null, null, dst6, linux.IPPROTO.UDP, 53, null, null)).action);
    try verdict(controller, &v6, c.TCX_DROP, .{});
    try controller.putDomain(dst6, .{ .bits = try rules.matchDomain("later.test") });
    try verdict(controller, &v6, c.TCX_REDIRECT, .{});
    try controller.deleteDomain(dst6);
    try controller.deleteDomain(dst6);
    const domains = c.bpf_object__find_map_by_name(controller.object, "engwiz_domains") orelse return error.MissingMap;
    var bits: abi.Projection = undefined;
    try std.testing.expectError(error.ENOENT, check(c.bpf_map__lookup_elem(domains, &dst6, @sizeOf(abi.Address), &bits, @sizeOf(abi.Projection), 0)));
}

fn dnsQuery(tcp: bool, name: u8, last: u8, ttl: u8) !void {
    try it.dnsAnswer(tcp, name, .{ 192, 0, 2, last }, ttl);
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
        \\{"gateway":{"lan":["lan"]},"sniffing":{"enable":true,"protocols":["quic,443,444","stun,3478"],
        \\ "skip":["IP-CIDR,192.0.2.99/32"]},
        \\ "route":{"rules":["DST-PORT,444,block","DOMAIN,a.test,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    var net = try network.Network.init(init.io, init.gpa, &.{"lan"}, &.{}, .auto);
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
            fd.* = try it.dnsClient(true);
            opened += 1;
            const n: usize = if (i % 2 == 0) 1 else 12;
            try std.testing.expectEqual(n, linux.write(fd.*, dns_request, n));
        };
        const client = try it.dnsClient(tcp);
        defer _ = linux.close(client);
        var truncated = dns_request.*;
        truncated[4..6].* = .{ 0x83, 0x80 };
        const udp_request = dns_request[2..];
        if (!tcp) {
            try std.testing.expectEqual(udp_request.len, linux.write(client, udp_request.ptr, udp_request.len));
            var failed = dns_request.*;
            failed[4..6].* = .{ 0x81, 0x82 };
            try it.dnsRead(client, false, failed[2..], null);
        }
        const listener = try it.dnsUpstream(true);
        defer _ = linux.close(listener);
        if (tcp) {
            const udp = try it.dnsUpstream(false);
            defer _ = linux.close(udp);
            try std.testing.expectEqual(dns_request.len, linux.write(client, dns_request, dns_request.len));
            var peer: linux.sockaddr.in = undefined;
            try it.dnsRead(udp, false, udp_request, &peer);
            try std.testing.expectEqual(udp_request.len, linux.sendto(udp, truncated[2..].ptr, udp_request.len, 0, @ptrCast(&peer), @sizeOf(@TypeOf(peer))));
        } else {
            try std.testing.expectEqual(udp_request.len, linux.write(client, udp_request.ptr, udp_request.len));
        }
        const server = try it.accept(listener);
        defer _ = linux.close(server);
        try it.dnsRead(server, true, dns_request, null);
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
        try it.dnsRead(client, tcp, if (tcp) response[0..len] else truncated[2..], null);
        if (tcp) {
            var rejected = dns_request.*;
            rejected[23] = 65;
            for ([_]usize{ 1, 12 }, idle[0..2]) |n, fd| {
                const rest = rejected[n..];
                try std.testing.expectEqual(rest.len, linux.write(fd, rest.ptr, rest.len));
                var empty = rejected;
                empty[4..6].* = .{ 0x81, 0x80 };
                try it.dnsRead(fd, true, &empty, null);
            }

            const udp = try it.dnsUpstream(false);
            defer _ = linux.close(udp);
            const refused = "\x00\x0c\x12\x34\x81\x85" ++ @as([8]u8, @splat(0));
            const cycle = "\x00\x26\x12\x34\x81\x80\x00\x01\x00\x01" ++ dns_request[10..] ++
                "\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x01\x00\x02\xc0\x0c";
            for ([_][]const u8{ refused, cycle }) |answer| {
                try std.testing.expectEqual(dns_request.len, linux.write(client, dns_request, dns_request.len));
                var peer: linux.sockaddr.in = undefined;
                try it.dnsRead(udp, false, udp_request, &peer);
                const body = answer[2..];
                try std.testing.expectEqual(body.len, linux.sendto(udp, body.ptr, body.len, 0, @ptrCast(&peer), @sizeOf(@TypeOf(peer))));
                try it.dnsRead(client, true, answer, null);
            }
        }
    }
    std.log.info("DNS TCP partial frames, retry, UDP truncation, SERVFAIL and reply passthrough passed", .{});
}

fn dnsProjection(init: std.process.Init) !void {
    var cfg = try @import("config.zig").parse(init.arena, init.io, "dns",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"edge":{"address":"127.0.0.1:1080"}},
        \\ "dns":{"listen":["127.0.0.1:5353","[::1]:5353"],"upstream":"tcp+udp://127.0.0.1:5354","reject_qtypes":["HTTPS"]},
        \\ "sniffing":{"enable":true,"protocols":["quic,443","stun,3478"],"skip":["DOMAIN,s.test"]},
        \\ "route":{"rules":["IP-CIDR,192.0.2.99/32,direct","DST-PORT,444,block","PROTOCOL,stun,direct",
        \\ "DOMAIN,a.test,direct","DOMAIN,b.test,block","DOMAIN,c.test,edge","DST-PORT,443,direct","MATCH,block"]}}
    );
    defer cfg.deinit();
    var net = try network.Network.init(init.io, init.gpa, &.{"lan"}, &.{}, .auto);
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
    var name_buf: [std.Io.net.HostName.max_len]u8 = undefined;
    const snapshot = dns.handler.table.lookup(&name_buf, addr);
    try expect(snapshot.count == 2 and snapshot.host == null and snapshot.projection.?.pending());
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
    // RFC 2181 / dae #1201: TTL=0 must neither cache a new address nor retain a stale binding.
    try dnsQuery(false, 'a', 108, 0);
    try dnsVerdict(&controller, 108, 445, .{ .action = .block });
    try dnsQuery(false, 'a', 108, 60);
    try dnsVerdict(&controller, 108, 445, .{});
    try dnsQuery(false, 'a', 108, 0);
    try dnsVerdict(&controller, 108, 445, .{ .action = .block });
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
    try it.ip(io, &.{ "ip", "addr", "add", "192.0.2.21/32", "dev", "lo" });
    try it.ip(io, &.{ "ip", "addr", "add", "192.0.2.22/32", "dev", "lo" });
    try std.testing.expectError(error.E2BIG, controller.refreshAddresses());
    try expect(controller.addresses.count() == before + 1);
    try check(c.bpf_map__delete_elem(map, &filler, @sizeOf(abi.Address), 0));
    try controller.refreshAddresses();
    try expect(controller.addresses.count() == before + 2);
    try it.ip(io, &.{ "ip", "addr", "del", "192.0.2.21/32", "dev", "lo" });
    try it.ip(io, &.{ "ip", "addr", "del", "192.0.2.22/32", "dev", "lo" });
}

const http_a = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

fn hello(comptime quic: bool) []const u8 {
    const extensions = "\x00\x00\x00\x0b\x00\x09\x00\x00\x06b.test" ++
        "\x00\x2b\x00\x03\x02\x03\x04" ++
        "\x00\x0a\x00\x04\x00\x02\x00\x1d" ++
        "\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20" ++ ("\x09" ++ @as([31]u8, @splat(0))) ++
        "\x00\x0d\x00\x04\x00\x02\x08\x04" ++
        (if (quic) "\x00\x10\x00\x05\x00\x03\x02h3\x00\x39\x00\x02\x0f\x00" else "");
    const body = "\x03\x03" ++ @as([32]u8, @splat(0x55)) ++ "\x00\x00\x02\x13\x01\x01\x00" ++
        .{ 0, extensions.len } ++ extensions;
    const handshake = "\x01\x00\x00" ++ .{body.len} ++ body;
    return if (quic) handshake else "\x16\x03\x01\x00" ++ .{handshake.len} ++ handshake;
}

const ProxyCases = struct {
    v4: it.Socks,
    v6: it.Socks,
    controller: *const Controller,

    fn exchange(self: ProxyCases) !void {
        const dst4: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 8443) };
        const dst6: linux.sockaddr.in6 = .{
            .addr = .{ 0x20, 1, 0x0d, 0xb8, 0, 1 } ++ @as([9]u8, @splat(0)) ++ .{1},
            .port = be(u16, 8443),
            .scope_id = 0,
            .flowinfo = 0,
        };
        const ip4 = "\x01\xcb\x00\x71\x01\x20\xfb";
        const ip6 = "\x04\x20\x01\x0d\xb8\x00\x01" ++ @as([9]u8, @splat(0)) ++ "\x01\x20\xfb";
        try self.v4.tcp(dst4, ip4, "IPv4");
        try self.v6.tcp(dst6, ip6, "IPv6");
        const mapped = try it.dial(dst4, linux.SOCK.DGRAM);
        defer _ = linux.close(mapped);
        try it.writeBytes(mapped, "mapped");
        const control = try self.v4.handshake(null);
        defer _ = linux.close(control);
        try self.v4.datagram(mapped, ip4, "\x04" ++ @as([10]u8, @splat(0)) ++ "\xff\xff" ++ ip4[1..], "mapped");
        try self.v4.udp(dst4, ip4);
        try self.v6.udp(dst6, ip6);
    }

    fn destinations(self: ProxyCases) !void {
        const unique: linux.sockaddr.in = .{ .addr = be(u32, 0xc0000266), .port = be(u16, 443) };
        const tls = comptime hello(false); // b.test would select auth, not plain.
        const client = try it.dial(unique, linux.SOCK.STREAM);
        defer _ = linux.close(client);
        try expectProxy(self.controller, client, unique, linux.IPPROTO.TCP, 0);
        try it.writeBytes(client, tls);
        const upstream = try self.v4.handshake("\x03\x06d.test\x01\xbb");
        defer _ = linux.close(upstream);
        try it.expectBytes(upstream, tls);
        try it.halfClose(client, upstream);

        const cidr: linux.sockaddr.in = .{ .addr = be(u32, 0xc0000267), .port = be(u16, 443) };
        const b = "\x03\x06b.test\x01\xbb";
        try self.v4.tcp(cidr, b, tls);
        try self.v4.tcp(cidr, "\x03\x06a.test\x01\xbb", http_a);
        try self.v4.tcp(cidr, "\x01\xc0\x00\x02\x67\x01\xbb", "opaque");
        try self.quicTarget(cidr, b, 1);

        // Both DNS names select plain. SNI may change the target, not the outbound.
        const shared: linux.sockaddr.in = .{ .addr = be(u32, 0xc0000268), .port = be(u16, 443) };
        try self.v4.tcp(shared, b, tls);
    }

    fn originalIp(self: ProxyCases) !void {
        const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xc0000267), .port = be(u16, 443) };
        const target = "\x01\xc0\x00\x02\x67\x01\xbb";
        try self.v4.tcp(dst, target, comptime hello(false));
        try self.quicTarget(dst, target, 0);
    }

    fn quicTarget(self: ProxyCases, dst: linux.sockaddr.in, target: []const u8, outbound: u32) !void {
        const udp = try it.dial(dst, linux.SOCK.DGRAM);
        defer _ = linux.close(udp);
        var initial: [1200]u8 = undefined;
        const packet = @import("quic.zig").testing.packet(&initial, 1, 0, 0, comptime hello(true));
        try it.writeBytes(udp, packet);
        try expectProxy(self.controller, udp, dst, linux.IPPROTO.UDP, outbound);
        const control = try self.v4.handshake(null);
        defer _ = linux.close(control);
        try self.v4.datagram(udp, target, target, packet);
    }

    fn sniffing(self: ProxyCases) !void {
        const shared: linux.sockaddr.in = .{ .addr = be(u32, 0xc0000265), .port = be(u16, 443) };
        const b = "\x03\x06b.test\x01\xbb";
        try self.v4.tcp(shared, "\x03\x06a.test\x01\xbb", http_a);
        try self.v6.tcp(shared, b, comptime hello(false));

        const packet = @import("quic.zig").testing.packet;
        const crypto = comptime hello(true);
        var first: [1200]u8 = undefined;
        var second: [1200]u8 = undefined;
        const tail = packet(&first, 1, 1, 60, crypto[60..]);
        const head = packet(&second, 1, 0, 0, crypto[0..60]);
        const udp = try it.dial(shared, linux.SOCK.DGRAM);
        defer _ = linux.close(udp);
        try it.writeBytes(udp, tail);
        try it.writeBytes(udp, head);
        const control = try self.v6.handshake(null);
        defer _ = linux.close(control);
        try expectProxy(self.controller, udp, shared, linux.IPPROTO.UDP, 0);
        const origin = "\x01\xc0\x00\x02\x65\x01\xbb";
        try self.v6.datagram(udp, b, origin, tail);
        try self.v6.datagram(udp, b, origin, head);

        const skipped: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007102), .port = be(u16, 443) };
        const blocked = "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n";
        // The listener times out before the sniff deadline. A skipped flow
        // must reach the SOCKS server without waiting for any client data.
        const silent = try it.dial(skipped, linux.SOCK.STREAM);
        defer _ = linux.close(silent);
        const upstream = try self.v4.handshake("\x01\xcb\x00\x71\x02\x01\xbb");
        defer _ = linux.close(upstream);
        try it.writeBytes(upstream, "ready");
        try it.expectBytes(silent, "ready");

        var dst = skipped;
        dst.addr = be(u32, 0xcb007103);
        const tcp = try it.dial(dst, linux.SOCK.STREAM);
        defer _ = linux.close(tcp);
        try expectProxy(self.controller, tcp, dst, linux.IPPROTO.TCP, 0);
        try it.writeBytes(tcp, blocked);
        it.eof(tcp) catch |err| if (err != error.ECONNRESET) return err;
    }
};

fn expectProxy(controller: *const Controller, fd: i32, dst: linux.sockaddr.in, protocol: u8, outbound: u32) !void {
    const key = flow(try it.source(fd, linux.sockaddr.in), dst, protocol);
    const route = (try controller.lookup(key)) orelse return error.MissingRoute;
    try std.testing.expectEqual(abi.Route{ .action = .proxy, .outbound = outbound }, route);
}

const Echo = struct {
    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xc0a80702), .port = be(u16, 8080) };
    const udp_dst: linux.sockaddr.in = .{ .addr = dst.addr, .port = be(u16, 8081) };
    listener: i32,
    udp: i32,
    denied: i32,

    fn open(self: *Echo) !void {
        self.listener = try it.bound(dst, linux.SOCK.STREAM);
        errdefer _ = linux.close(self.listener);
        self.udp = try it.bound(udp_dst, linux.SOCK.DGRAM);
        errdefer _ = linux.close(self.udp);
        self.denied = try it.bound(linux.sockaddr.in{ .addr = dst.addr, .port = be(u16, 8444) }, linux.SOCK.DGRAM);
    }

    fn tcpEcho(self: Echo, controller: *const Controller, action: abi.Action) !void {
        const tcp = try it.dial(dst, linux.SOCK.STREAM);
        defer _ = linux.close(tcp);
        try it.writeBytes(tcp, http_a);
        const server = try it.accept(self.listener);
        defer _ = linux.close(server);
        const key = flow(try it.source(tcp, linux.sockaddr.in), dst, linux.IPPROTO.TCP);
        try std.testing.expectEqual(abi.Route{ .action = action }, (try controller.lookup(key)).?);
        try it.expectBytes(server, http_a);
        try it.halfClose(tcp, server);
    }

    fn reclassify(self: Echo, controller: *const Controller, plain: it.Socks) !void {
        const addr: [4]u8 = @bitCast(dst.addr);
        const client = try it.dial(udp_dst, linux.SOCK.DGRAM);
        defer _ = linux.close(client);
        try it.writeBytes(client, "direct");
        try it.dnsRead(self.udp, false, "direct", null);
        try expectProxy(controller, client, udp_dst, linux.IPPROTO.UDP, 0);

        try it.dnsAnswer(true, 'c', addr, 60);
        try it.writeBytes(client, "denied");
        try expectProxy(controller, client, udp_dst, linux.IPPROTO.UDP, 2);
        var fds = [_]linux.pollfd{
            .{ .fd = self.udp, .events = linux.POLL.IN },
            .{ .fd = plain.listener, .events = linux.POLL.IN },
        };
        try expect(try std.posix.poll(&fds, 500) == 0);

        const other = try it.Socks.init(linux.sockaddr.in{ .addr = be(u32, 0x7f000001), .port = be(u16, 1082) }, false);
        defer other.deinit();
        try it.dnsAnswer(false, 'c', addr, 0);
        try it.dnsAnswer(true, 'e', addr, 60);
        try it.writeBytes(client, "plain");
        const first = try plain.handshake(null);
        defer _ = linux.close(first);
        const e = "\x03\x06e.test\x1f\x91";
        try plain.datagram(client, e, e, "plain");
        try it.dnsAnswer(false, 'e', addr, 0);
        try it.dnsAnswer(true, 'f', addr, 60);
        try it.writeBytes(client, "other");
        try it.eof(first);
        const second = try other.handshake(null);
        defer _ = linux.close(second);
        const f = "\x03\x06f.test\x1f\x91";
        try other.datagram(client, f, f, "other");
        try it.dnsAnswer(false, 'f', addr, 0);

        // Both names select plain, but an earlier STUN rule still requires sniffing.
        try it.dnsAnswer(true, 'b', addr, 60);
        try it.dnsAnswer(false, 'g', addr, 60);
        try it.writeBytes(client, "not STUN");
        try it.eof(second);
        const third = try plain.handshake(null);
        defer _ = linux.close(third);
        const ip_target = "\x01\xc0\xa8\x07\x02\x1f\x91";
        try plain.datagram(client, ip_target, ip_target, "not STUN");
        try it.dnsAnswer(false, 'g', addr, 0);
        try it.dnsAnswer(true, 'b', addr, 0);
    }

    fn direct(self: Echo, controller: *const Controller) !void {
        defer _ = linux.close(self.listener);
        defer _ = linux.close(self.udp);
        defer _ = linux.close(self.denied);
        const socks = try it.Socks.init(linux.sockaddr.in{ .addr = be(u32, 0x7f000001), .port = be(u16, 1080) }, false);
        defer socks.deinit();
        // An incomplete HTTP prefix times out once and is replayed to the IP target.
        const fixed: linux.sockaddr.in = .{ .addr = dst.addr, .port = be(u16, 8082) };
        try socks.tcp(fixed, "\x01\xc0\xa8\x07\x02\x1f\x92", "G");
        try self.reclassify(controller, socks);
        var off = dst;
        off.port = be(u16, 8444);
        const denied = try it.dial(off, linux.SOCK.DGRAM);
        defer _ = linux.close(denied);
        try it.writeBytes(denied, "udp:false");
        var fds = [_]linux.pollfd{
            .{ .fd = socks.listener, .events = linux.POLL.IN },
            .{ .fd = self.denied, .events = linux.POLL.IN },
        };
        try expect(try std.posix.poll(&fds, 500) == 0);
        try expectProxy(controller, denied, off, linux.IPPROTO.UDP, 2);

        const addr: [4]u8 = @bitCast(dst.addr);
        const target = "\x03\x06b.test\x1f\x90";
        try it.dnsAnswer(true, 'b', addr, 60);
        try socks.tcp(dst, target, "unique DNS");
        try socks.udp(dst, target);
        try it.dnsAnswer(false, 'b', addr, 0);
        try it.dnsAnswer(false, 'd', addr, 60);
        try self.tcpEcho(controller, .direct);
        try it.dnsAnswer(true, 'a', addr, 60);
        try self.tcpEcho(controller, .direct);
        try it.dnsAnswer(true, 'b', addr, 60);
        try self.tcpEcho(controller, .proxy);
        try socks.tcp(dst, target, comptime hello(false));

        // A partial HTTP method must be replayed even if the client waits
        // for a server greeting instead of finishing the request.
        const waiting = try it.dial(dst, linux.SOCK.STREAM);
        defer _ = linux.close(waiting);
        try it.writeBytes(waiting, "G");
        const upstream = try it.accept(self.listener);
        defer _ = linux.close(upstream);
        try it.expectBytes(upstream, "G");
        try it.writeBytes(upstream, "ready");
        try it.expectBytes(waiting, "ready");

        const pending = try it.dial(udp_dst, linux.SOCK.DGRAM);
        defer _ = linux.close(pending);
        var initial: [1200]u8 = undefined;
        const tail = @import("quic.zig").testing.packet(&initial, 1, 1, 60, (comptime hello(true))[60..]);
        try it.writeBytes(pending, tail);
        try it.readable(self.udp);
        var received: [1500]u8 = undefined;
        const n = linux.read(self.udp, &received, received.len);
        try check(n);
        try std.testing.expectEqualSlices(u8, tail, received[0..n]);

        const stun = "\x00\x01\x00\x00\x21\x12\xa4\x42" ++ @as([12]u8, @splat(0));
        const udp = try it.dial(udp_dst, linux.SOCK.DGRAM);
        defer _ = linux.close(udp);
        try it.writeBytes(udp, stun);
        var peer: linux.sockaddr.in = undefined;
        try it.dnsRead(self.udp, false, stun, &peer);
        try expect(peer.port != (try it.source(udp, linux.sockaddr.in)).port);
        try std.testing.expectEqual(stun.len, linux.sendto(self.udp, stun, stun.len, 0, @ptrCast(&peer), @sizeOf(@TypeOf(peer))));
        try it.dnsRead(udp, false, stun, null);
        try expectProxy(controller, udp, udp_dst, linux.IPPROTO.UDP, 0);
    }
};

const proxy_rules =
    \\ "outbounds":{"plain":{"address":"127.0.0.1:1080"},"auth":{"address":"[::1]:1081","username":"bob","password":"pass"}},
    \\ "sniffing":{"enable":true,"timeout_ms":5000,"protocols":["http,443","tls,443","quic,443"],"skip":["IP-CIDR,203.0.113.2/32"]},
    \\ "route":{"rules":["IP-CIDR,192.0.2.103/32,plain","DOMAIN,e.test,plain","DOMAIN,f.test,plain",
    \\ "DOMAIN,c.test,block","DOMAIN,a.test,plain","DOMAIN,b.test,auth","PROTOCOL,http,block",
    \\ "IP-CIDR6,2001:db8:1::/48,auth","MATCH,plain"]}}
;

const ProxyMode = enum { lan, wan, both, original_ip };

fn replyPool(init: std.process.Init, ns: network.Namespace) !void {
    const transparent = @import("transparent.zig");
    var pool: transparent.Pool = .{};
    try pool.start(init.io, init.gpa, ns, 2);
    defer pool.stop();
    const src: linux.sockaddr.in = .{ .addr = be(u32, 0xc0a80702), .port = be(u16, 10000) };
    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 443) };
    var key = flow(src, dst, linux.IPPROTO.UDP);
    const empty = try init.gpa.dupe(u8, "");
    defer init.gpa.free(empty);
    try pool.send(key, empty, 0);
    try pool.send(key, "a", 0);
    const first = pool.sockets.values()[0];
    key.dport = be(u16, 444);
    try pool.send(key, "b", 1);
    key.dport = dst.port;
    try pool.send(key, "c", 2);
    try expect(pool.sockets.count() == 2 and pool.lru.last == &first.node);
    key.dport = be(u16, 445);
    try pool.send(key, "d", 3);
    try expect(pool.sockets.count() == 2 and pool.lru.first == &first.node);
    try expect(pool.expire(transparent.udp_idle_ms + 2) == transparent.udp_idle_ms + 3);
    try expect(pool.sockets.count() == 1);
    try expect(pool.expire(transparent.udp_idle_ms + 3) == null);
    try expect(pool.sockets.count() == 0);
}

fn queuedReload(init: std.process.Init) !void {
    const Proxy = @import("proxy.zig");
    const prefix =
        \\{"gateway":{"wan":["wan"]},"sniffing":{"enable":true,"protocols":["stun"]},
        \\ "outbounds":{"p":{"address":"127.0.0.1:1080"}},"route":{"rules":[
    ;
    const rules = prefix ++
        \\"PROTOCOL,stun,block","PROCESS-NAME,engwiz-integration,p","MATCH,block"]}}
    ;
    var net = try network.Network.init(init.io, init.gpa, &.{}, &.{"wan"}, .auto);
    defer net.deinit(init.io);
    const socks = try it.Socks.init(linux.sockaddr.in{ .addr = be(u32, 0x7f000001), .port = be(u16, 1080) }, false);
    defer socks.deinit();
    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 8443) };
    const target = "\x01\xcb\x00\x71\x01\x20\xfb";
    const old = try Proxy.Generation.load(init.io, init.gpa, 1, "old", rules);
    defer old.release();
    try old.resolve(init.io, old.resolver, -1);
    var first = try Controller.init(init.gpa, &net, &old.cfg.policy);
    defer first.deinit();
    old.controller = &first;

    const next = try Proxy.Generation.load(init.io, init.gpa, 2, "next", rules);
    defer next.release();
    try next.resolve(init.io, next.resolver, -1);
    var second = try Controller.prepare(init.gpa, &net, &net.ifaces, &next.cfg.policy, &first);
    defer second.deinit();
    next.controller = &second;
    const disabled = try Proxy.Generation.load(init.io, init.gpa, 3, "disabled", prefix ++ "\"MATCH,block\"]}}");
    defer disabled.release();
    var proxy = Proxy.init(init.io, init.gpa, &net, old);
    try proxy.start();
    defer proxy.stop();

    const src = blk: {
        const sender = try it.dial(dst, linux.SOCK.DGRAM);
        defer _ = linux.close(sender);
        try proxy.stage(next);
        errdefer proxy.publish(null);
        try it.writeBytes(sender, "queued");
        try it.readable(net.udp);
        break :blk try it.source(sender, linux.sockaddr.in);
    };
    {
        // No live socket remains to recover the queued sender's tag.
        errdefer proxy.publish(null);
        try second.commit(&net, &first);
        proxy.publish(next);
    }
    const control = try socks.handshake(null);
    defer _ = linux.close(control);
    const udp = try it.bound(src, linux.SOCK.DGRAM);
    defer _ = linux.close(udp);
    try check(linux.connect(udp, &dst, @sizeOf(linux.sockaddr.in)));
    try socks.datagram(udp, target, target, "queued");

    // A new sender has the same tuple and pending protocol slot, but not the same process rule.
    const tags = c.bpf_object__find_map_by_name(second.object, "engwiz_sk_process") orelse return error.MissingMap;
    const other: abi.ProcessName = .{ .bytes = "other".* ++ @as([59]u8, @splat(0)) };
    try check(c.bpf_map__update_elem(tags, &udp, @sizeOf(i32), &other, @sizeOf(abi.ProcessName), c.BPF_EXIST));
    try it.writeBytes(udp, "denied");
    try it.eof(control);
    const key = flow(src, dst, linux.IPPROTO.UDP);
    try std.testing.expectEqual(other, (try second.process(key)).?);
    // First enablement and LRU eviction both leave only the socket's tag.
    try evict(&second, "engwiz_flow_process", key);
    try std.testing.expectEqual(other, try second.process(key));
    var relay = [_]linux.pollfd{.{ .fd = socks.relay, .events = linux.POLL.IN }};
    try expect(try std.posix.poll(&relay, 0) == 0);

    proxy.stop();
    var last = try Controller.prepare(init.gpa, &net, &net.ifaces, &disabled.cfg.policy, &second);
    defer last.deinit();
    disabled.controller = &last;
    try proxy.start();
    defer proxy.stop();
    const tcp = blk: {
        try proxy.stage(disabled);
        errdefer proxy.publish(null);
        const fd = try it.dial(dst, linux.SOCK.STREAM);
        errdefer _ = linux.close(fd);
        try it.readable(net.tcp);
        try it.writeBytes(udp, "shutdown");
        try it.readable(net.udp);
        try last.commit(&net, &second);
        proxy.publish(disabled);
        break :blk fd;
    };
    defer _ = linux.close(tcp);
    try it.eof(tcp);
    try it.readable(proxy.failureFd());
    try expect(proxy.reap());
    var listeners = [_]linux.pollfd{ .{ .fd = net.tcp, .events = linux.POLL.IN }, .{ .fd = net.udp, .events = linux.POLL.IN } };
    try expect(try std.posix.poll(&listeners, 0) == 0);
}

// Pause the real loop to reproduce listener-first ordering without racing a TCP reset.
fn reconnect(proxy: *@import("proxy.zig"), index: u32, other: u32) !void {
    const sessions = @import("proxy.zig").testing;
    const controller = proxy.current.controller;
    try proxy.stage(proxy.current);
    defer proxy.publish(null);
    const key = flow(linux.sockaddr.in{ .addr = 0, .port = 0 }, .{ .addr = be(u32, 0xcb007101), .port = be(u16, 443) }, linux.IPPROTO.TCP);
    try controller.claim(key, other);
    try std.testing.expectError(error.EEXIST, sessions.open(proxy, key, index));
    try std.testing.expectEqual(0, proxy.owners.count());
    try controller.release(key);
    {
        const old = try sessions.open(proxy, key, index);
        const fresh = try sessions.open(proxy, key, index);
        defer sessions.close(proxy, fresh);
        sessions.close(proxy, old);
        try std.testing.expectError(error.EEXIST, sessions.open(proxy, key, other));
        try std.testing.expectError(error.EEXIST, controller.claim(key, other));
    }
    try controller.claim(key, other);
    try controller.release(key);
}

fn proxyIntegration(init: std.process.Init, client: network.Namespace, mode: ProxyMode) !void {
    errdefer std.log.err("proxy mode: {t}", .{mode});
    const data: []const u8 = switch (mode) {
        .lan =>
        \\{"gateway":{"lan":["lan"]},
        \\ "dns":{"listen":["127.0.0.1:5353","[::1]:5353"],"upstream":"tcp+udp://127.0.0.1:5354","reject_qtypes":["HTTPS"]},
        ++ proxy_rules,
        .both => "{\"gateway\":{\"lan\":[\"lan\",\"wan\"],\"wan\":[\"wan\"]}," ++ proxy_rules,
        .original_ip =>
        \\{"gateway":{"lan":["lan"]},"sniffing":{"enable":true,"override_destination":false,"protocols":["tls","quic"]},
        \\ "outbounds":{"plain":{"address":"127.0.0.1:1080"}},"route":{"rules":["DOMAIN,b.test,plain","MATCH,block"]}}
        ,
        // Use the existing client veth as a real upstream on the WAN.
        .wan =>
        \\{"gateway":{"wan":["lan"]},"sniffing":{"enable":true,"timeout_ms":1000,"protocols":["http,8080,8082","tls,8080","stun,8081","quic,8081"]},
        \\ "dns":{"listen":["127.0.0.1:5353","[::1]:5353"],"upstream":"tcp+udp://127.0.0.1:5354","reject_qtypes":["HTTPS"]},
        \\ "outbounds":{"plain":{"address":"127.0.0.1:1080"},"tcp-only":{"address":"127.0.0.1:1080","udp":false},"other":{"address":"127.0.0.1:1082"}},
        \\ "route":{"rules":["DST-PORT,8082,plain","DOMAIN,c.test,tcp-only","DOMAIN,e.test,plain","DOMAIN,f.test,other","PROTOCOL,stun,direct","DST-PORT,8444,tcp-only","DOMAIN,a.test,direct","DOMAIN,b.test,plain","DOMAIN,g.test,plain","MATCH,direct"]}}
        ,
    };
    const Proxy = @import("proxy.zig");
    const gen = try Proxy.Generation.load(init.io, init.gpa, 1, "proxy", data);
    defer gen.release();
    gen.resolver = std.Io.net.HostName.ResolvConf.init(init.io);
    try gen.resolve(init.io, gen.resolver, -1);
    const cfg = &gen.cfg;
    const gateway = cfg.settings.gateway;
    var net = try network.Network.init(init.io, init.gpa, gateway.lan, gateway.wan, gateway.link_mode);
    defer net.deinit(init.io);
    if (mode == .lan) try replyPool(init, net.ns);
    var proxy = Proxy.init(init.io, init.gpa, &net, gen);
    var dns = try @import("dns.zig").Service.init(init.io, init.gpa, cfg);
    var controller = try Controller.init(init.gpa, &net, &cfg.policy);
    defer controller.deinit();
    try dns.start(&controller);
    defer dns.stop();
    gen.controller = &controller;
    gen.table = if (cfg.settings.dns != null) &dns.handler.table else null;
    if (mode == .both) {
        try reconnect(&proxy, c.if_nametoindex("lan"), c.if_nametoindex("wan"));
        var invalid = net;
        invalid.udp = -1;
        proxy.net = &invalid;
        try std.testing.expectError(error.EBADF, proxy.start());
        proxy.net = &net;
        try expect(proxy.failureFd() == -1 and proxy.epoll == -1);
    }
    try proxy.start();
    defer proxy.stop();

    if (mode == .wan) {
        var echo: Echo = undefined;
        try client.withNetns(&echo, Echo.open);
        try echo.direct(&controller);
        std.log.info("WAN only: DNS fast path, conflict direct/proxy, STUN direct and udp:false passed", .{});
        return;
    }
    const v4 = try it.Socks.init(linux.sockaddr.in{ .addr = be(u32, 0x7f000001), .port = be(u16, 1080) }, false);
    defer v4.deinit();
    const v6 = try it.Socks.init(linux.sockaddr.in6{ .addr = @as([15]u8, @splat(0)) ++ .{1}, .port = be(u16, 1081), .scope_id = 0, .flowinfo = 0 }, true);
    defer v6.deinit();
    const cases: ProxyCases = .{ .v4 = v4, .v6 = v6, .controller = &controller };
    if (mode == .original_ip) {
        try client.withNetns(cases, ProxyCases.originalIp);
        std.log.info("TLS/QUIC domain routing with original SOCKS IP passed", .{});
        return;
    }
    try client.withNetns(cases, ProxyCases.exchange);
    if (mode == .both) {
        try cases.exchange();

        // Leave the accepted stream queued while only the return path retains the route.
        proxy.stop();
        try expect(proxy.failureFd() == -1 and proxy.epoll == -1);
        const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 8443) };
        const loopback: linux.sockaddr.in = .{ .addr = be(u32, 0x7f000001), .port = 0 };
        const primary = try it.bound(loopback, linux.SOCK.DGRAM);
        defer _ = linux.close(primary);
        const backup = try it.bound(loopback, linux.SOCK.DGRAM);
        defer _ = linux.close(backup);
        const servers = [2]i32{ primary, backup };
        var resolver = try gen.resolver;
        resolver.nameservers_len = servers.len;
        for (servers, 0..) |fd, i| {
            const port = (try it.source(fd, linux.sockaddr.in)).port;
            resolver.nameservers_buffer[i] = .{ .ip4 = .loopback(std.mem.bigToNative(u16, port)) };
        }
        gen.resolver = resolver;
        const queued = try it.dial(dst, linux.SOCK.STREAM);
        defer _ = linux.close(queued);
        try it.readable(net.tcp);
        const key = flow(try it.source(queued, linux.sockaddr.in), dst, linux.IPPROTO.TCP);
        try evict(&controller, "engwiz_routes", key);
        try expect(try controller.lookup(key) == null);
        gen.table = null;
        try proxy.start();
        const recovered = try v4.handshake("\x01\xcb\x00\x71\x01\x20\xfb");
        defer _ = linux.close(recovered);
        try it.writeBytes(recovered, "recovered");
        try it.expectBytes(queued, "recovered");
        try v4.namedRelay(dst, &servers);

        const pending = try it.dial(linux.sockaddr.in{ .addr = be(u32, 0xcb007101), .port = be(u16, 8443) }, linux.SOCK.STREAM);
        defer _ = linux.close(pending);
        const server = try it.accept(v4.listener);
        defer _ = linux.close(server);
        try it.expectBytes(server, "\x05\x01\x00");
        proxy.stop();
        try it.eof(server);
        try it.eof(pending);
    } else {
        try dnsQuery(false, 'c', 101, 60);
        try dnsQuery(true, 'a', 101, 60);
        try dnsQuery(false, 'b', 101, 60);
        var name_buf: [std.Io.net.HostName.max_len]u8 = undefined;
        const snapshot = dns.handler.table.lookup(&name_buf, .{
            .version = 4,
            .ip = .{ .bytes = .{ 192, 0, 2, 101 } ++ @as([12]u8, @splat(0)) },
        });
        try expect(snapshot.count == 3 and snapshot.host == null and snapshot.projection.?.pending());
        try dnsVerdict(&controller, 101, 443, .{ .action = .proxy });
        try client.withNetns(cases, ProxyCases.sniffing);
        try dnsQuery(false, 'd', 102, 60);
        try dnsQuery(false, 'e', 104, 60);
        try dnsQuery(true, 'f', 104, 60);
        const shared = dns.handler.table.lookup(&name_buf, .{
            .version = 4,
            .ip = .{ .bytes = .{ 192, 0, 2, 104 } ++ @as([12]u8, @splat(0)) },
        });
        try expect(shared.count == 2 and shared.host == null and !shared.projection.?.pending());
        try client.withNetns(cases, ProxyCases.destinations);
        std.log.info("DNS over SNI, fixed proxy TLS/HTTP/QUIC targets and shared DNS passed", .{});
        std.log.info("DNS conflict HTTP/TLS/QUIC, server-first skip and protocol block passed", .{});
    }
    std.log.info("{t}: SOCKS5 IPv4/IPv6 CONNECT, half-close, UDP ASSOCIATE and control close passed", .{mode});
}

const Direct = struct {
    controller: *Controller,
    dst: linux.sockaddr.in,
    listener: i32 = -1,
    udp: i32 = -1,

    fn open(self: *Direct) !void {
        self.listener = try it.bound(self.dst, linux.SOCK.STREAM);
        errdefer _ = linux.close(self.listener);
        self.udp = try it.bound(self.dst, linux.SOCK.DGRAM);
    }

    fn exchange(self: Direct) !void {
        const tcp = try it.dial(self.dst, linux.SOCK.STREAM);
        defer _ = linux.close(tcp);
        const server = try it.accept(self.listener);
        defer _ = linux.close(server);
        try send(tcp);
        try receive(server);
        try send(server);
        try receive(tcp);
        const src = try it.source(tcp, linux.sockaddr.in);
        try expect((try self.controller.lookup(flow(src, self.dst, linux.IPPROTO.TCP))).?.action == .direct);

        const udp = try it.dial(self.dst, linux.SOCK.DGRAM);
        defer _ = linux.close(udp);
        const from = try it.source(udp, linux.sockaddr.in);
        const key = flow(from, self.dst, linux.IPPROTO.UDP);
        try check(linux.connect(self.udp, &from, @sizeOf(@TypeOf(from))));
        try send(udp);
        try receive(self.udp);
        try expect((try self.controller.lookup(key)).?.action == .direct);
        // A late reply must not seed a reverse initiator after LRU eviction.
        try evict(self.controller, "engwiz_udp", key);
        try send(self.udp);
        try receive(udp);
        try expect(try self.controller.lookup(flow(self.dst, from, linux.IPPROTO.UDP)) == null);
        try evict(self.controller, "engwiz_routes", key);
        try send(udp);
        try receive(self.udp);
        try expect((try self.controller.lookup(key)).?.action == .direct);
    }
};

fn localService(controller: *Controller, ns: network.Namespace, dst: anytype, client_addr: @TypeOf(dst), size: usize) !void {
    const T = @TypeOf(dst);
    const Exchange = struct {
        controller: *Controller,
        fd: i32,
        dst: T,
        src: T,
        size: usize,

        fn run(ctx: @This()) !void {
            const client = try it.bound(ctx.src, linux.SOCK.DGRAM);
            defer _ = linux.close(client);
            if (T == linux.sockaddr.in)
                try std.posix.setsockopt(client, linux.SOL.IP, linux.IP.MTU_DISCOVER, std.mem.asBytes(&@as(i32, linux.IP.PMTUDISC_DONT)))
            else
                try std.posix.setsockopt(client, linux.SOL.IPV6, linux.IPV6.MTU_DISCOVER, std.mem.asBytes(&@as(i32, linux.IPV6.PMTUDISC_DONT)));
            try check(linux.connect(client, &ctx.dst, @sizeOf(T)));
            const payload: [3000]u8 = @splat('x');
            try it.writeBytes(client, payload[0..ctx.size]);
            try it.readable(ctx.fd);
            var buf: [payload.len]u8 = undefined;
            try std.testing.expectEqual(ctx.size, linux.read(ctx.fd, &buf, buf.len));
            try send(ctx.fd);
            try expect(try ctx.controller.lookup(flow(ctx.dst, ctx.src, linux.IPPROTO.UDP)) == null);
            try receive(client);
        }
    };
    const service = try it.bound(dst, linux.SOCK.DGRAM);
    defer _ = linux.close(service);
    try check(linux.connect(service, &client_addr, @sizeOf(T)));
    try ns.withNetns(Exchange{ .controller = controller, .fd = service, .dst = dst, .src = client_addr, .size = size }, Exchange.run);
}

fn conflictingLan(controller: *Controller, io: std.Io) !void {
    var frame = [_]u8{
        2,    0, 0,   0,  7,   1, 2,    0, 0,  0,   7, 2, 8,   0,
        0x45, 0, 0,   28, 0,   0, 0,    0, 64, 17,  0, 0, 192, 168,
        7,    2, 203, 0,  113, 1, 0x80, 1, 1,  187, 0, 8, 0,   0,
    };
    const src: linux.sockaddr.in = .{ .addr = be(u32, 0xc0a80702), .port = be(u16, 32769) };
    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 443) };
    const key = flow(src, dst, linux.IPPROTO.UDP);
    const reverse = flow(dst, src, linux.IPPROTO.UDP);
    const now: u64 = @intCast(std.Io.Clock.awake.now(io).toNanoseconds());
    var request: abi.CachedRoute = .{ .route = .{}, .ifindex = c.if_nametoindex("lan2"), .seen_ns = now };
    try check(c.bpf_map__update_elem(controller.routes, &reverse, @sizeOf(abi.Flow), &request, @sizeOf(abi.CachedRoute), 0));
    try verdict(controller, &frame, c.TCX_NEXT, .{});
    try evict(controller, "engwiz_udp", reverse);
    // The VM may have been up for less than one idle interval.
    request.seen_ns -%= @import("transparent.zig").udp_idle_ms * std.time.ns_per_ms;
    try check(c.bpf_map__update_elem(controller.routes, &reverse, @sizeOf(abi.Flow), &request, @sizeOf(abi.CachedRoute), 0));
    try verdict(controller, &frame, c.TCX_REDIRECT, .{});
    frame[4] = 8;
    frame[10] = 8;
    try verdict(controller, &frame, c.TCX_DROP, .{ .ifindex = c.if_nametoindex("lan2") });
    const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_paths") orelse return error.MissingMap;
    var path: abi.Path = undefined;
    try check(c.bpf_map__lookup_elem(map, &key, @sizeOf(abi.Flow), &path, @sizeOf(abi.Path), 0));
    try expect(path.ifindex == c.if_nametoindex("lan") and path.src[4] == 7 and path.dst[4] == 7);

    try controller.claim(key, path.ifindex);
    try evict(controller, "engwiz_routes", key);
    try evict(controller, "engwiz_paths", key);
    try verdict(controller, &frame, c.TCX_DROP, .{ .ifindex = c.if_nametoindex("lan2") });
    try expect(try controller.lookup(key) == null);
    try controller.release(key);
    try verdict(controller, &frame, c.TCX_REDIRECT, .{ .ifindex = c.if_nametoindex("lan2") });
}

fn observedFragments(controller: *Controller, egress: bool) !void {
    var frame: [14 + 40 + 8 + 8]u8 = @splat(0);
    frame[12..15].* = .{ 0x86, 0xdd, 0x60 };
    frame[19] = 16;
    frame[20] = linux.IPPROTO.FRAGMENT;
    frame[22..24].* = .{ 0x20, 1 };
    frame[38..40].* = .{ 0x20, 2 };
    frame[54] = linux.IPPROTO.UDP;
    frame[62..68].* = .{ 0x12, 0x34, 0, 53, 0, 32 };
    const key: abi.Flow = .{
        .version = 6,
        .protocol = linux.IPPROTO.UDP,
        .src = .{ .bytes = frame[22..38].* },
        .dst = .{ .bytes = frame[38..54].* },
        .sport = be(u16, 0x1234),
        .dport = be(u16, 53),
    };
    frame[57] = 7; // Offset zero, both reserved bits set, more fragments.
    try verdict(controller, &frame, c.TCX_NEXT, .{ .egress = egress });
    try evict(controller, "engwiz_udp", key);
    frame[57] = 15; // Nonzero offset: the payload is not a UDP header.
    try verdict(controller, &frame, c.TCX_NEXT, .{ .egress = egress });
    try std.testing.expectError(error.ENOENT, evict(controller, "engwiz_udp", key));
}

fn ownerCapacity(controller: *const Controller) !u32 {
    const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_owners") orelse return error.MissingMap;
    return c.bpf_map__max_entries(map);
}

fn failedReplacement(net: *const network.Network, old: *Controller, fail_restore: bool) !void {
    var next = try Controller.prepare(net.gpa, net, &net.ifaces, &.{ .fallback = .{ .action = .block } }, old);
    defer next.deinit();
    // A cgroup program cannot replace a TCX program. Fail the final egress
    // update after all previously retained links have actually switched.
    const wrong = c.bpf_object__find_program_by_name(next.object, "proc_create") orelse return error.MissingProgram;
    const last = next.links.values().len - 1;
    next.links.values()[last].program = wrong;
    if (fail_restore) old.links.values()[0].program = wrong;
    try std.testing.expectError(if (fail_restore) error.LinkRollbackFailed else error.EINVAL, next.commit(net, old));
}

fn expectPeerDetached(index: u32) !void {
    var count: u32 = 0;
    try check(c.bpf_prog_query(@intCast(index), c.BPF_TCX_INGRESS, 0, null, null, &count));
    try std.testing.expectEqual(0, count);
}

fn interfaces(init: std.process.Init, first: network.Namespace, rules: *const Policy) !void {
    const io = init.io;
    const second = try it.topology(io, "lan2", "8");
    defer second.deinit();
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = "/proc/sys/net/ipv4/ip_forward", .data = "1" });
    try std.testing.expectError(error.DuplicateInterface, network.Network.init(io, init.gpa, &.{ "lan", "lan" }, &.{}, .auto));
    const clients = [_]network.Namespace{ first, second };
    const names = [_]network.Interface{ "lan", "lan2" };
    const addresses = [_]u32{ 0xc0a80702, 0xc0a80802 };
    const Case = struct {
        mode: enum { multi_lan, multi_wan, single_arm, mixed },
        lan: []const network.Interface = &.{},
        wan: []const network.Interface = &.{},
        count: usize,
    };
    for ([_]Case{
        .{ .mode = .multi_lan, .lan = &names, .count = 2 },
        .{ .mode = .multi_wan, .wan = &names, .count = 2 },
        .{ .mode = .single_arm, .lan = names[0..1], .wan = names[0..1], .count = 1 },
        .{ .mode = .mixed, .lan = &names, .wan = &.{ "lan", "wan" }, .count = 3 },
    }) |case| {
        errdefer std.log.err("routing interfaces: {t}", .{case.mode});
        var net = try network.Network.init(io, init.gpa, case.lan, case.wan, .auto);
        defer net.deinit(io);
        if (case.mode == .multi_lan) {
            var direct = try Controller.init(init.gpa, &net, &.{ .fallback = .{} });
            defer direct.deinit();
            try std.testing.expectEqual(1, try ownerCapacity(&direct));
        }
        if (case.mode == .mixed) {
            // Fail the host attach after the peer link has been acquired.
            var invalid = net;
            invalid.host_index = std.math.maxInt(i32);
            try std.testing.expectError(error.ENODEV, Controller.init(init.gpa, &invalid, rules));
            try net.ns.withNetns(net.peer_index, expectPeerDetached);
        }
        var controller = try Controller.init(init.gpa, &net, rules);
        defer controller.deinit();
        const count = case.count;
        const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_ifaces") orelse return error.MissingMap;
        try std.testing.expectEqual(count, c.bpf_map__max_entries(map));
        const capacity = try ownerCapacity(&controller);
        try expect(if (net.ifaces.multi_lan) capacity > 1 else capacity == 1);
        if (case.mode == .multi_lan or case.mode == .multi_wan)
            try observedFragments(&controller, case.mode == .multi_lan);
        try std.testing.expectEqual(2 + 2 * count + @as(usize, if (net.ifaces.wan) 5 else 0), controller.links.count());
        if (case.mode == .multi_lan) try conflictingLan(&controller, io);
        if (case.mode == .mixed) try failedReplacement(&net, &controller, false);
        for (clients, 0..) |client, i| {
            const index = c.if_nametoindex(names[i].ptr);
            const gateway: Gateway = .{ .net = &net, .controller = &controller, .rules = rules, .index = index };
            const dst: linux.sockaddr.in = .{ .addr = be(u32, addresses[i]), .port = be(u16, 443) };
            var direct: Direct = .{ .controller = &controller, .dst = .{ .addr = dst.addr, .port = be(u16, 80) } };
            try client.withNetns(&direct, Direct.open);
            defer _ = linux.close(direct.listener);
            defer _ = linux.close(direct.udp);
            if (i < case.lan.len) try client.withNetns(gateway, Gateway.remote);
            if (1 - i < case.lan.len) try clients[1 - i].withNetns(direct, Direct.exchange);
            if (i < case.wan.len and std.mem.eql(u8, case.wan[i], names[i])) {
                try gateway.exchange(dst);
                try direct.exchange();
            }
        }
        if (case.mode == .mixed) {
            const gre: Gateway = .{ .net = &net, .controller = &controller, .rules = rules };
            try gre.exercise();
            try failedReplacement(&net, &controller, true);
        }
        if (case.mode == .single_arm or case.mode == .multi_wan) {
            const src: linux.sockaddr.in = .{ .addr = be(u32, 0xc0a80702), .port = be(u16, 443) };
            try localService(&controller, first, linux.sockaddr.in{ .addr = be(u32, 0xc0a80701), .port = be(u16, 9000) }, src, 1);
            try localService(&controller, first, linux.sockaddr.in{ .addr = be(u32, 0xc0a80701), .port = be(u16, 9001) }, src, 3000);
            const v6: linux.sockaddr.in6 = .{ .addr = (try std.Io.net.Ip6Address.parse("2001:db8:7::1", 0)).bytes, .port = be(u16, 9001), .scope_id = 0, .flowinfo = 0 };
            var src6 = v6;
            src6.addr[15] = 2;
            src6.port = be(u16, 443);
            try localService(&controller, first, v6, src6, 3000);
        }
        if (case.mode == .multi_wan) {
            // Removing lan2 must not release a blocked tuple on the retained WAN.
            var tcp: [14 + 20 + 20]u8 = @splat(0);
            tcp[12..18].* = .{ 8, 0, 0x45, 0, 0, 40 };
            tcp[23] = linux.IPPROTO.TCP;
            tcp[26..38].* = .{ 192, 168, 7, 1, 192, 0, 2, 1, 0x80, 1, 0x1f, 0x40 };
            tcp[46..48].* = .{ 0x50, 2 };
            try verdict(&controller, &tcp, c.TCX_DROP, .{ .egress = true });
            var one = try network.Interfaces.init(init.gpa, &.{}, names[0..1]);
            defer one.deinit(init.gpa);
            var next = try Controller.prepare(init.gpa, &net, &one, &.{ .fallback = .{} }, &controller);
            defer next.deinit();
            try next.commit(&net, &controller);
            tcp[47] = 0x10;
            try verdict(&next, &tcp, c.TCX_DROP, .{ .egress = true });
            tcp[47] = 2;
            try verdict(&next, &tcp, c.TCX_NEXT, .{ .egress = true });
        }
        std.log.info("{t}: {d} interfaces, TCP/UDP proxy and direct passed", .{ case.mode, count });
    }
}

fn bootstrap(init: std.process.Init) !void {
    const Ip = std.Io.net.IpAddress;
    const Conf = std.Io.net.HostName.ResolvConf;
    const Worker = struct {
        fn run(io: std.Io, conf: Conf, result: *anyerror!Ip) void {
            result.* = @import("resolver.zig").resolve(io, std.heap.page_allocator, "boot.test:1080", conf);
        }

        const Query = struct { peer: linux.sockaddr.in, msg: [27]u8 };

        fn queries(fd: i32) ![2]Query {
            var pair: [2]Query = undefined;
            for (&pair, [_]u16{ 1, 28 }) |*q, kind| {
                var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
                try it.readable(fd);
                const n = linux.recvfrom(fd, &q.msg, q.msg.len, 0, @ptrCast(&q.peer), &len);
                try check(n);
                try expect(n == q.msg.len and (try @import("dns_wire.zig").query(&q.msg)).qtype == kind);
            }
            return pair;
        }

        fn truncate(udp: i32, tcp: i32, q: Query, partial: bool) !i32 {
            var reply = q.msg ++ [_]u8{0xc0};
            reply[2] = 0x83;
            reply[7] = @intFromBool(partial);
            try check(linux.sendto(udp, &reply, if (partial) reply.len else q.msg.len, 0, @ptrCast(&q.peer), @sizeOf(linux.sockaddr.in)));
            const client = try it.accept(tcp);
            errdefer _ = linux.close(client);
            try it.expectBytes(client, &("\x00\x1b".* ++ q.msg));
            return client;
        }
    };
    const loopback: linux.sockaddr.in = .{ .addr = be(u32, 0x7f000001), .port = 0 };
    const udp = try it.bound(loopback, linux.SOCK.DGRAM);
    defer _ = linux.close(udp);
    const addr = try it.source(udp, linux.sockaddr.in);
    const tcp = try it.bound(addr, linux.SOCK.STREAM);
    defer _ = linux.close(tcp);
    var conf = try Conf.init(init.io);
    conf.attempts = 1;
    conf.nameservers_buffer[0] = .{ .ip4 = .loopback(std.mem.bigToNative(u16, addr.port)) };

    const backup = try it.bound(loopback, linux.SOCK.DGRAM);
    defer _ = linux.close(backup);
    conf.nameservers_buffer[1] = .{ .ip4 = .loopback(std.mem.bigToNative(u16, (try it.source(backup, linux.sockaddr.in)).port)) };

    const Case = enum { silent, truncated, unrouted, v6_first, v4_first, v6_only, no_route, stalled };
    for (std.enums.values(Case)) |case| {
        errdefer std.log.err("DNS bootstrap case: {t}", .{case});
        const server = if (case == .stalled or case == .silent) backup else udp;
        conf.nameservers_len = if (server == backup) 2 else 1;
        conf.timeout_seconds = if (case == .silent) 5 else 1;
        const start = std.Io.Clock.boot.now(init.io).toMilliseconds();
        var result: anyerror!Ip = undefined;
        {
            const thread = try std.Thread.spawn(.{}, Worker.run, .{ init.io, conf, &result });
            defer thread.join();
            const pair = try Worker.queries(server);
            if (case == .silent) _ = try Worker.queries(udp);
            var stalled: i32 = -1;
            defer if (stalled >= 0) {
                _ = linux.close(stalled);
            };
            if (case == .stalled) {
                // Both servers must have been queried before either has answered.
                const primary = try Worker.queries(udp);
                try std.Io.sleep(init.io, .fromMilliseconds(500), .boot);
                stalled = try Worker.truncate(udp, tcp, primary[0], false);
            }
            for (0..2) |i| {
                const v6 = (i == 0) != (case == .v4_first);
                const q = pair[@intFromBool(v6)];
                const request = q.msg;
                var buf: [512]u8 = undefined;
                const body = buf[2..];
                @memcpy(body[0..request.len], &request);
                body[2] = 0x81;
                const empty = switch (case) {
                    .v6_only, .no_route => !v6,
                    .truncated => v6,
                    else => false,
                };
                var end: usize = request.len;
                if (!empty) {
                    const v6_addr = if (case == .unrouted or case == .no_route) "2001:db8::1" else "::1";
                    const answer = try Ip.parse(if (v6) v6_addr else "127.0.0.1", 0);
                    const bytes: []const u8 = if (v6) &answer.ip6.bytes else &answer.ip4.bytes;
                    if (case == .v4_first and !v6) {
                        body[end..][0..16].* = .{ 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 2 };
                        body[7] = 1;
                        end += 16;
                    }
                    body[7] += 1;
                    body[end..][0..12].* = .{ 0xc0, 12, 0, if (v6) 28 else 1, 0, 1, 0, 0, 0, 60, 0, @intCast(bytes.len) };
                    end += 12;
                    @memcpy(body[end..][0..bytes.len], bytes);
                    end += bytes.len;
                }
                if (case == .truncated and !v6) {
                    const client = try Worker.truncate(udp, tcp, q, true);
                    defer _ = linux.close(client);
                    std.mem.writeInt(u16, buf[0..2], @intCast(end), .big);
                    try it.writeBytes(client, buf[0 .. end + 2]);
                } else try check(linux.sendto(server, body.ptr, end, 0, @ptrCast(&q.peer), @sizeOf(linux.sockaddr.in)));
            }
            if (case == .stalled) {
                // Only half of the original second remains for TCP.
                var fds = [_]linux.pollfd{.{ .fd = stalled, .events = linux.POLL.IN }};
                try expect(try std.posix.poll(&fds, 800) == 1);
                try it.eof(stalled);
            }
        }
        if (case == .silent) {
            const elapsed = std.Io.Clock.boot.now(init.io).toMilliseconds() - start;
            std.log.info("DNS bootstrap: silent primary, fallback in {d} ms", .{elapsed});
            try expect(elapsed >= 100 and elapsed < std.time.ms_per_s);
        }
        switch (case) {
            .no_route => try std.testing.expectError(error.NoAddressReturned, result),
            .v6_only => try std.testing.expectEqualDeep(Ip{ .ip6 = .loopback(1080) }, try result),
            else => try std.testing.expectEqualDeep(Ip{ .ip4 = .loopback(1080) }, try result),
        }
    }
}

fn argvWorker(expected: []const u8, result: *anyerror!void) void {
    result.* = checkArgvTag(expected);
}

fn checkArgvTag(expected: []const u8) !void {
    try check(linux.prctl(@backingInt(linux.PR.SET_NAME), @intFromPtr("argv-worker"), 0, 0, 0));
    const fd = try it.socket(linux.AF.INET, linux.SOCK.DGRAM);
    defer _ = linux.close(fd);
    var name: abi.ProcessName = undefined;
    const rc = c.bpf_map_lookup_elem(linux.STDIN_FILENO, &fd, &name);
    try check(rc);
    try std.testing.expectEqualStrings(expected, std.mem.sliceTo(&name.bytes, 0));
}

fn argvCapture(init: std.process.Init, controller: *const Controller) !void {
    const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_sk_process") orelse return error.MissingMap;
    const map_fd = c.bpf_map__fd(map);
    const exe = try std.process.executablePathAlloc(init.io, init.arena.allocator());
    const full: [64:0]u8 = @splat('x');
    const comm = "engwiz-integrat";
    const path = @as([linux.PATH_MAX - full.len - 2]u8, @splat('d')) ++ "/" ++ full;
    const dir = "/" ++ @as([255]u8, @splat('d'));
    for ([_]struct { [:0]const u8, [:0]const u8 }{
        .{ path, &full },
        .{ "d" ++ path, comm },
        .{ @as([32 * 4096 - path.len - 1]u8, @splat('d')) ++ path, comm },
        .{ dir ++ "/" ++ full, &full },
        .{ dir ++ "x" ++ full, comm },
        .{ @as([65]u8, @splat('x')) ++ "", comm },
        .{ "", comm },
    }) |case| {
        const arg, const expected = case;
        errdefer std.log.err("argv[0] length: {d}, expected tag: {s}", .{ arg.len, expected });
        const pid = linux.fork();
        try check(pid);
        if (pid == 0) {
            if (linux.dup2(map_fd, linux.STDIN_FILENO) != 0) linux.exit(126);
            _ = linux.execve(exe, &.{ arg, "--argv-tag", expected, null }, &.{null});
            linux.exit(127);
        }
        var status: i32 = undefined;
        try check(linux.waitpid(@intCast(pid), &status, 0));
        try expect(status == 0);
    }
    std.log.info("PROCESS-NAME: long argv[0], basename limits and comm fallback passed", .{});
}

fn routingConfig(init: std.process.Init) !@import("config.zig").Config {
    const io = init.io;
    const config = @import("config.zig");
    const arena = init.arena.allocator();
    const settings = try config.parseSettings(init.arena, io, "integration",
        \\{"gateway":{"lan":["lan"],"wan":["wan"]},"outbounds":{"a":{"address":"127.0.0.1:1080"},"b":{"address":"127.0.0.1:1081"}},
        \\ "route":{"rules":["DOMAIN-REGEX,^(?:first|host\\d{2,4})\\.test$,a","IP-CIDR,198.51.100.0/24,direct",
        \\ "DOMAIN,later.test,b","IP-CIDR,198.51.0.0/16,block","IP-CIDR,198.51.100.0/25,block",
        \\ "DST-PORT,443,a","IP-CIDR,203.0.113.0/24,direct","DST-PORT,8000-8010,block","IP-CIDR6,2001:db8::/32,block","IP-CIDR,2001:db8:1::/48,direct","DST-PORT,80,direct","MATCH,block"]}}
    );
    var plan = try config.Plan.init(init.arena, "integration", &settings);
    defer plan.deinit();
    const pending = &plan.policy;
    // The last two bits compete with the earlier port and prefix rules.
    while (pending.actions.items.len < abi.Bitmap.capacity - 2) {
        _ = try pending.slot(arena, .{ .mark = @intCast(pending.actions.items.len) });
    }
    try pending.addDomain(arena, .exact, "last.test", try pending.slot(arena, .{ .action = .proxy, .outbound = 2 }));
    try pending.addService(arena, linux.IPPROTO.UDP, 0, (try pending.slot(arena, .{ .mark = 42 })).bits);
    return plan.finish(io, .{});
}

fn routing(init: std.process.Init, client: network.Namespace) !void {
    const io = init.io;
    var cfg = try routingConfig(init);
    defer cfg.deinit();
    const rules = &cfg.policy;

    {
        var net = try network.Network.init(io, init.gpa, &.{"lan"}, &.{}, .auto);
        defer net.deinit(io);
        var controller = try Controller.init(init.gpa, &net, rules);
        defer controller.deinit();
        try expect(controller.links.count() == 4);
        try ordered(&controller, rules);
        try client.withNetns(Gateway{ .net = &net, .controller = &controller, .rules = rules }, Gateway.exercise);
        std.log.info("LAN only: ordered IP/domain/service decisions and proxy exchange passed", .{});
    }
    for ([_]bool{ true, false }) |ethernet| {
        try setupWan(io, ethernet);
        if (ethernet) {
            var net = try network.Network.init(io, init.gpa, &.{}, &.{"wan"}, .auto);
            defer net.deinit(io);
            var controller = try Controller.init(init.gpa, &net, rules);
            defer controller.deinit();
            try expect(controller.links.count() == 9);
            const gateway: Gateway = .{ .net = &net, .controller = &controller, .rules = rules };
            try gateway.exercise();
            std.log.info("WAN only: proxy exchange passed", .{});
        }
        for ([_]network.LinkMode{ .auto, .veth }) |mode| {
            errdefer std.log.err("routing: {s} WAN, link mode {t}", .{ if (ethernet) "L2" else "L3", mode });
            {
                var net = try network.Network.init(io, init.gpa, &.{"lan"}, &.{"wan"}, mode);
                defer net.deinit(io);
                var controller = try Controller.init(init.gpa, &net, rules);
                defer controller.deinit();
                try policy(&controller, rules, io, if (ethernet) c.if_nametoindex("wan") else null);
                const gateway: Gateway = .{ .net = &net, .controller = &controller, .rules = rules };
                try gateway.exercise();
                try client.withNetns(gateway, Gateway.exercise);
                if (ethernet and mode == .auto) try partialRefresh(&controller, io);
                std.log.info("{s}: L2 LAN + {s} WAN, TCP/UDP IPv4/IPv6 passed", .{ if (net.netkit) "netkit" else "veth", if (ethernet) "L2" else "L3" });
            }
            try expect(c.if_nametoindex("engwiz-host") == 0);
        }
        if (!ethernet) try interfaces(init, client, rules);
        try it.ip(io, &.{ "ip", "link", "del", "wan" });
    }
}

const Suite = enum {
    dns,
    routing,
    proxy,
    process,
    reload,
    update,

    fn run(suite: Suite, init: std.process.Init) !void {
        const io = init.io;
        try check(linux.unshare(linux.CLONE.NEWNET));
        if (suite == .reload or suite == .update) {
            // Discard daemon sockets, configs and caches even if the worker crashes.
            try check(linux.unshare(linux.CLONE.NEWNS));
            try check(linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0));
            try check(linux.mount("tmpfs", "/tmp", "tmpfs", 0, 0));
            if (suite == .reload) return @import("reload_test.zig").run(init);
            return @import("update_test.zig").run(init);
        }

        const client = try it.topology(io, "lan", "7");
        defer client.deinit();
        switch (suite) {
            .dns => {
                try bootstrap(init);
                try unknownDomain(init);
                try dnsProjection(init);
            },
            .routing => try routing(init, client),
            .proxy => {
                try proxyIntegration(init, client, .lan);
                try proxyIntegration(init, client, .wan);
                try proxyIntegration(init, client, .original_ip);
                try setupWan(io, true);
                try proxyIntegration(init, client, .both);
            },
            .process => {
                try setupWan(io, true);
                try queuedReload(init);
                var cfg = try routingConfig(init);
                defer cfg.deinit();
                var net = try network.Network.init(io, init.gpa, &.{}, &.{"wan"}, .auto);
                defer net.deinit(io);
                var controller = try Controller.init(init.gpa, &net, &cfg.policy);
                defer controller.deinit();
                try argvCapture(init, &controller);
            },
            .reload, .update => unreachable,
        }
    }
};

fn waitWorker(io: std.Io, child: *std.process.Child, stop_fd: i32) !std.process.Child.Term {
    const fd = try network.descriptor(linux.pidfd_open(child.id.?, 0));
    defer _ = linux.close(fd);
    var fds = [_]linux.pollfd{
        .{ .fd = stop_fd, .events = linux.POLL.IN },
        .{ .fd = fd, .events = linux.POLL.IN },
    };
    _ = try std.posix.poll(&fds, -1);
    if (fds[0].revents != 0) return error.Interrupted;
    return child.wait(io);
}

fn runChild(io: std.Io, exe: []const u8, suite: Suite, stop_fd: i32) !bool {
    var child = try std.process.spawn(io, .{ .argv = &.{ exe, "--suite", @tagName(suite) }, .pgid = 0 });
    const pid = child.id.?;
    const worker = waitWorker(io, &child, stop_fd);

    // Stop the entire group before reaping, including on interruption or wait failure.
    const rc = linux.kill(-pid, .KILL);
    child.kill(io);
    const leftover = linux.errno(rc) != .SRCH;
    if (leftover) try check(rc);
    var status: i32 = undefined;
    while (true) {
        const result = linux.waitpid(-pid, &status, 0);
        switch (linux.errno(result)) {
            .CHILD => break,
            .INTR => continue,
            else => try check(result),
        }
    }
    const term = try worker;
    if (!term.success()) std.log.err("{t}: {f}", .{ suite, term });
    if (leftover) std.log.err("{t}: cleaned up leftover processes", .{suite});
    return term.success() and !leftover;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 3 and std.mem.eql(u8, args[1], "--argv-tag")) {
        var result: anyerror!void = undefined;
        const thread = try std.Thread.spawn(.{}, argvWorker, .{ args[2], &result });
        thread.join();
        return result;
    }
    var mask = std.posix.sigemptyset();
    std.posix.sigaddset(&mask, .INT);
    std.posix.sigaddset(&mask, .TERM);
    if (args.len == 3 and std.mem.eql(u8, args[1], "--suite")) {
        std.posix.sigprocmask(std.posix.SIG.UNBLOCK, &mask, null);
        const suite = std.meta.stringToEnum(Suite, args[2]) orelse return error.UnknownSuite;
        return suite.run(init);
    }
    if (args.len == 2 and std.mem.eql(u8, args[1], "--list")) {
        inline for (comptime std.meta.fieldNames(Suite)) |name|
            try std.Io.File.stdout().writeStreamingAll(io, name ++ "\n");
        return;
    }
    const filter: []const u8 = if (args.len == 1)
        ""
    else if (args.len == 2 and std.mem.eql(u8, args[1], "--update"))
        "update"
    else if (args.len == 3 and std.mem.eql(u8, args[1], "--filter") and
        args[2].len != 0 and std.mem.findAny(u8, args[2], &std.ascii.whitespace) == null)
        args[2]
    else {
        std.log.err("usage: engwiz-integration [--list | --filter <substring> | --update]", .{});
        return error.InvalidArguments;
    };

    const exe = try std.process.executablePathAlloc(io, init.arena.allocator());
    std.posix.sigprocmask(std.posix.SIG.BLOCK, &mask, null);
    const stop_fd = try std.posix.signalfd(-1, &mask, linux.SFD.CLOEXEC);
    defer _ = linux.close(stop_fd);
    try check(linux.prctl(@backingInt(linux.PR.SET_CHILD_SUBREAPER), 1, 0, 0, 0));
    const start = std.Io.Clock.boot.now(io);
    var passed: usize = 0;
    var failed: usize = 0;
    for (std.meta.tags(Suite)) |suite| {
        if (std.mem.find(u8, @tagName(suite), filter) == null) continue;
        std.log.info("RUN {t}", .{suite});
        const before = std.Io.Clock.boot.now(io);
        const ok = try runChild(io, exe, suite, stop_fd);
        const elapsed = before.durationTo(std.Io.Clock.boot.now(io));
        std.log.info("{s} {t} ({d} ms)", .{ if (ok) "PASS" else "FAIL", suite, elapsed.toMilliseconds() });
        if (ok) passed += 1 else failed += 1;
    }
    if (passed + failed == 0) {
        std.log.err("no integration suite matches '{s}'", .{filter});
        return error.NoMatchingSuite;
    }
    const total = start.durationTo(std.Io.Clock.boot.now(io));
    std.log.info("integration: {d} passed, {d} failed ({d} ms)", .{ passed, failed, total.toMilliseconds() });
    if (failed != 0) return error.IntegrationFailed;
}
