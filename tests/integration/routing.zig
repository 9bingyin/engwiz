const std = @import("std");
const engwiz = @import("engwiz");
const linux = std.os.linux;
const c = @import("c");
const abi = engwiz.abi;
const network = engwiz.network;
const Policy = engwiz.Policy;
const Controller = engwiz.Controller;
const check = engwiz.errors.check;
const expect = std.testing.expect;
const be = std.mem.nativeToBig;
const it = @import("support.zig");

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
        const key = it.flow(try it.source(tcp, T), dst, linux.IPPROTO.TCP);
        try self.checkPath(key);
        const proxy = (try self.controller.lookup(key)).?;
        try expect(proxy.action == .proxy and proxy.outbound == 1);
        const service = self.rules.services.get(.{ .protocol = key.protocol, .port = std.mem.bigToNative(u16, key.dport) }) orelse return error.MissingService;
        // Evict the result alone after a rule change, then both LRUs.
        for ([_]abi.Action{ .direct, .direct, .block }, 0..) |action, i| {
            try setAction(self.controller, service.bits, .{ .action = action });
            try it.evict(self.controller, "engwiz_routes", key);
            if (i != 0) try it.evict(self.controller, "engwiz_paths", key);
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
        const udp_key = it.flow(reply.to, dst, linux.IPPROTO.UDP);
        for (0..2) |i| {
            try send(udp);
            try receive(self.net.udp);
            try self.checkPath(udp_key);
            if (i == 0) {
                try it.evict(self.controller, "engwiz_udp", udp_key);
                try it.evict(self.controller, "engwiz_routes", udp_key);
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

fn policy(controller: *Controller, rules: *const Policy, io: std.Io, wan: ?u32) !void {
    var frame = [_]u8{
        2,    0, 0,   0,  0,   1, 2,    0, 0,  0,  0, 2, 8,   0,
        0x45, 0, 0,   28, 0,   0, 0,    0, 64, 17, 0, 0, 192, 168,
        7,    2, 203, 0,  113, 1, 0x80, 1, 0,  53, 0, 8, 0,   0,
    };
    try it.verdict(controller, &frame, c.TCX_NEXT, .{ .mark = 7, .expected_mark = 7 });
    try it.verdict(controller, frame[0..40], c.TCX_DROP, .{});
    // honk #710: malformed short IP tot_len (< IHL*4), short UDP len (< 8), and truncated TCP SYN must drop.
    var malformed = frame;
    malformed[17] = 12; // IP tot_len < 20-byte IPv4 header
    try it.verdict(controller, &malformed, c.TCX_DROP, .{});
    malformed[17] = 28;
    malformed[39] = 4; // UDP len < 8-byte UDP header
    try it.verdict(controller, &malformed, c.TCX_DROP, .{});
    malformed[23] = linux.IPPROTO.TCP; // 28-byte IPv4 packet cannot hold a 20-byte TCP header
    try it.verdict(controller, &malformed, c.TCX_DROP, .{});
    // honk #710: unicast .255 destination (e.g. inside a /23) must not be treated as broadcast.
    var unicast255 = frame;
    unicast255[33] = 255; // 203.0.113.255
    unicast255[36..38].* = .{ 0x01, 0xbb }; // port 443 -> DST-PORT,443,a
    try it.verdict(controller, &unicast255, c.TCX_REDIRECT, .{});
    var aggregate = frame;
    aggregate[17] = 0; // IP and UDP lengths omitted on a GSO skb.
    aggregate[39] = 0;
    try it.verdict(controller, &aggregate, c.TCX_DROP, .{});
    try it.verdict(controller, &aggregate, c.TCX_NEXT, .{ .gso_size = 1400 });
    frame[20] = 0x20; // IPv4 MF
    try it.verdict(controller, &frame, c.TCX_DROP, .{});
    frame[20] = 0x00;
    frame[21] = 0x01; // RFC 791 non-first fragment (offset > 0)
    try it.verdict(controller, &frame, c.TCX_DROP, .{});
    frame[21] = 0x00;
    frame[39] = 32;
    try it.verdict(controller, &frame, c.TCX_DROP, .{});
    frame[39] = 8;
    frame[20] = 0;
    frame[23] = linux.IPPROTO.ICMP;
    try it.verdict(controller, &frame, c.TCX_NEXT, .{});
    frame[23] = linux.IPPROTO.UDP;

    // RFC 791 IPv4 header with options (IHL=6, 4 NOP option bytes) before UDP.
    var v4_opts: [14 + 24 + 8]u8 = @splat(0);
    @memcpy(v4_opts[0..34], frame[0..34]);
    v4_opts[14] = 0x46; // version 4, IHL 6 (24 bytes)
    v4_opts[17] = 32; // tot_len = 24 + 8
    v4_opts[34..38].* = .{ 1, 1, 1, 1 }; // NOP options
    @memcpy(v4_opts[38..46], frame[34..42]);
    try it.verdict(controller, &v4_opts, c.TCX_NEXT, .{}); // port 53 -> IP-CIDR direct
    v4_opts[40] = 0x01;
    v4_opts[41] = 0xbb; // port 443 -> DST-PORT,443,a (proves options were skipped)
    try it.verdict(controller, &v4_opts, c.TCX_REDIRECT, .{});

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
        try it.verdict(controller, &special4, c.TCX_NEXT, .{});
    }

    var v6: [14 + 40 + 8 + 20]u8 = @splat(0);
    v6[12..15].* = .{ 0x86, 0xdd, 0x60 };
    v6[19] = 28;
    v6[20] = linux.IPPROTO.FRAGMENT;
    v6[38] = 0x20;
    v6[57] = 1; // First fragment, more to come.
    for ([_]u8{ linux.IPPROTO.ICMPV6, linux.IPPROTO.ESP, linux.IPPROTO.UDP }) |next| {
        v6[54] = next;
        try it.verdict(controller, &v6, if (next == linux.IPPROTO.UDP) c.TCX_DROP else c.TCX_NEXT, .{});
    }
    v6[54] = linux.IPPROTO.UDP;
    v6[56] = 0x00;
    v6[62..70].* = .{ 0x80, 1, 0, 80, 0, 8, 0, 0 };
    v6[57] = 0x08; // Only the offset distinguishes this from the direct atomic fragment below.
    try it.verdict(controller, &v6, c.TCX_DROP, .{});
    // RFC 8200 §4.5 atomic fragment (offset=0, M=0) traverses the fragment header normally.
    v6[57] = 0;
    try it.verdict(controller, &v6, c.TCX_NEXT, .{});
    v6[64..66].* = .{ 0x1f, 0x45 };
    try it.verdict(controller, &v6, c.TCX_DROP, .{});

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
    try it.verdict(controller, &v6_chain, c.TCX_NEXT, .{}); // dport=80 -> direct
    v6_chain[80..82].* = .{ 0x1f, 0x45 };
    try it.verdict(controller, &v6_chain, c.TCX_DROP, .{}); // dport=8005 -> DST-PORT,8000-8010,block

    var v6_deep: [14 + 40 + 9 * 8 + 8]u8 = @splat(0);
    v6_deep[12..15].* = .{ 0x86, 0xdd, 0x60 };
    v6_deep[19] = 9 * 8 + 8;
    v6_deep[20] = linux.IPPROTO.DSTOPTS;
    v6_deep[38] = 0x20;
    for (0..8) |i| v6_deep[54 + i * 8] = linux.IPPROTO.DSTOPTS;
    v6_deep[54 + 8 * 8] = linux.IPPROTO.UDP;
    v6_deep[54 + 9 * 8 ..][0..8].* = .{ 0x80, 1, 0, 80, 0, 8, 0, 0 };
    try it.verdict(controller, &v6_deep, c.TCX_DROP, .{}); // exceeds 8-header parse bound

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
        try it.verdict(controller, &special6, c.TCX_NEXT, .{});
    }

    v6[19] = 0;
    v6[54] = linux.IPPROTO.TCP;
    v6[57] = 0;
    v6[62..70].* = @splat(0);
    v6[74] = 0x50;
    v6[75] = 2;
    try it.verdict(controller, &v6, c.TCX_DROP, .{});
    try it.verdict(controller, &v6, c.TCX_DROP, .{ .gso_size = 1400 }); // MATCH,block
    v6[65] = 80;
    try it.verdict(controller, &v6, c.TCX_NEXT, .{ .gso_size = 1400 });

    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 53) };
    const udp = try it.socket(linux.AF.INET, linux.SOCK.DGRAM);
    defer _ = linux.close(udp);
    try check(linux.connect(udp, &dst, @sizeOf(@TypeOf(dst))));
    const key = it.flow(try it.source(udp, linux.sockaddr.in), dst, linux.IPPROTO.UDP);
    try network.markBypass(udp);
    try send(udp);
    try expect(try controller.lookup(key) == null);
    try std.posix.setsockopt(udp, linux.SOL.SOCKET, linux.SO.MARK, std.mem.asBytes(&@as(u32, 0)));
    try send(udp);
    try expect((try controller.lookup(key)).?.action == .direct);
    if (wan) |index| {
        // The late reverse packet must not make the next outbound packet skip a new block rule.
        try it.evict(controller, "engwiz_udp", key);
        var reply = frame;
        reply[26..30].* = key.dst.bytes[0..4].*;
        reply[30..34].* = key.src.bytes[0..4].*;
        reply[34..36].* = @bitCast(key.dport);
        reply[36..38].* = @bitCast(key.sport);
        try it.verdict(controller, &reply, c.TCX_NEXT, .{ .ifindex = index });
    }
    const local: abi.Address = .{ .ip = it.address(dst), .version = 4 };
    const prefix = rules.matchIp(local).bits;
    try setAction(controller, prefix, .{ .mark = 123 });
    try it.verdict(controller, &frame, c.TCX_NEXT, .{ .expected_mark = 123 });
    // dae #938: direct(mark: N) on LAN ingress must mark both TCP SYN and subsequent established packets.
    var tcp_frame: [14 + 20 + 20]u8 = @splat(0);
    @memcpy(tcp_frame[0..34], frame[0..34]);
    tcp_frame[17] = 40; // tot_len = 20 + 20
    tcp_frame[23] = linux.IPPROTO.TCP;
    tcp_frame[34..38].* = .{ 0x80, 2, 0, 53 };
    tcp_frame[46] = 0x50; // doff = 5 (20 bytes)
    tcp_frame[47] = 0x02; // SYN
    try it.verdict(controller, &tcp_frame, c.TCX_NEXT, .{ .expected_mark = 123 });
    tcp_frame[47] = 0x18; // PSH+ACK (non-SYN established packet)
    try it.verdict(controller, &tcp_frame, c.TCX_NEXT, .{ .expected_mark = 123 });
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
        try it.verdict(controller, &frame, if (present) c.TCX_NEXT else c.TCX_DROP, .{});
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
        const addr: abi.Address = .{ .version = 4, .ip = it.address(dst) };
        try controller.putDomain(addr, .{ .bits = if (case[1]) |host| try rules.matchDomain(host) else .{} });
        frame[30..34].* = @bitCast(dst.addr);
        frame[36..38].* = @bitCast(dst.port);
        const expected = try rules.matchFlow(case[1], null, addr, linux.IPPROTO.UDP, case[2], null, null);
        try std.testing.expectEqual(case[3], expected.action);
        try it.verdict(controller, &frame, switch (expected.action) {
            .direct => c.TCX_NEXT,
            .block => c.TCX_DROP,
            .proxy, .dns => c.TCX_REDIRECT,
        }, .{});
        try std.testing.expectEqual(expected, (try controller.lookup(it.flow(src, dst, linux.IPPROTO.UDP))).?);
    }

    const dst6: abi.Address = .{ .version = 6, .ip = .{ .bytes = (try std.Io.net.Ip6Address.parse("2001:db8:1::2", 0)).bytes } };
    var v6: [14 + 40 + 8]u8 = @splat(0);
    v6[12..15].* = .{ 0x86, 0xdd, 0x60 };
    v6[19] = 8;
    v6[20] = linux.IPPROTO.UDP;
    v6[38..54].* = dst6.ip.bytes;
    v6[54..62].* = .{ 128, 1, 0, 53, 0, 8, 0, 0 };
    try std.testing.expectEqual(.block, (try rules.matchFlow(null, null, dst6, linux.IPPROTO.UDP, 53, null, null)).action);
    try it.verdict(controller, &v6, c.TCX_DROP, .{});
    try controller.putDomain(dst6, .{ .bits = try rules.matchDomain("later.test") });
    try it.verdict(controller, &v6, c.TCX_REDIRECT, .{});
    try controller.deleteDomain(dst6);
    try controller.deleteDomain(dst6);
    const domains = c.bpf_object__find_map_by_name(controller.object, "engwiz_domains") orelse return error.MissingMap;
    var bits: abi.Projection = undefined;
    try std.testing.expectError(error.ENOENT, check(c.bpf_map__lookup_elem(domains, &dst6, @sizeOf(abi.Address), &bits, @sizeOf(abi.Projection), 0)));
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
        try expect((try self.controller.lookup(it.flow(src, self.dst, linux.IPPROTO.TCP))).?.action == .direct);

        const udp = try it.dial(self.dst, linux.SOCK.DGRAM);
        defer _ = linux.close(udp);
        const from = try it.source(udp, linux.sockaddr.in);
        const key = it.flow(from, self.dst, linux.IPPROTO.UDP);
        try check(linux.connect(self.udp, &from, @sizeOf(@TypeOf(from))));
        try send(udp);
        try receive(self.udp);
        try expect((try self.controller.lookup(key)).?.action == .direct);
        // A late reply must not seed a reverse initiator after LRU eviction.
        try it.evict(self.controller, "engwiz_udp", key);
        try send(self.udp);
        try receive(udp);
        try expect(try self.controller.lookup(it.flow(self.dst, from, linux.IPPROTO.UDP)) == null);
        try it.evict(self.controller, "engwiz_routes", key);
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
            try expect(try ctx.controller.lookup(it.flow(ctx.dst, ctx.src, linux.IPPROTO.UDP)) == null);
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
    const key = it.flow(src, dst, linux.IPPROTO.UDP);
    const reverse = it.flow(dst, src, linux.IPPROTO.UDP);
    const now: u64 = @intCast(std.Io.Clock.awake.now(io).toNanoseconds());
    // dae #1097: a concurrent CPU can publish a timestamp newer than this packet's clock sample.
    const future = now + std.time.ns_per_s;
    const udp = c.bpf_object__find_map_by_name(controller.object, "engwiz_udp") orelse return error.MissingMap;
    try check(c.bpf_map__update_elem(udp, &reverse, @sizeOf(abi.Flow), &future, @sizeOf(u64), 0));
    try it.verdict(controller, &frame, c.TCX_NEXT, .{});
    try it.evict(controller, "engwiz_udp", reverse);

    var request: abi.CachedRoute = .{ .route = .{}, .ifindex = c.if_nametoindex("lan2"), .seen_ns = future };
    try check(c.bpf_map__update_elem(controller.routes, &reverse, @sizeOf(abi.Flow), &request, @sizeOf(abi.CachedRoute), 0));
    try it.verdict(controller, &frame, c.TCX_NEXT, .{});
    try it.evict(controller, "engwiz_udp", reverse);
    // The VM may have been up for less than one idle interval.
    request.seen_ns = now -% (engwiz.transparent.udp_idle_ms * std.time.ns_per_ms);
    try check(c.bpf_map__update_elem(controller.routes, &reverse, @sizeOf(abi.Flow), &request, @sizeOf(abi.CachedRoute), 0));
    try it.verdict(controller, &frame, c.TCX_REDIRECT, .{});
    frame[4] = 8;
    frame[10] = 8;
    try it.verdict(controller, &frame, c.TCX_DROP, .{ .ifindex = c.if_nametoindex("lan2") });
    const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_paths") orelse return error.MissingMap;
    var path: abi.Path = undefined;
    try check(c.bpf_map__lookup_elem(map, &key, @sizeOf(abi.Flow), &path, @sizeOf(abi.Path), 0));
    try expect(path.ifindex == c.if_nametoindex("lan") and path.src[4] == 7 and path.dst[4] == 7);

    // A direct flow on lan2 has a cached route but no path or proxy owner.
    var direct = key;
    direct.dport = be(u16, 9001);
    request.seen_ns = now;
    try check(c.bpf_map__update_elem(controller.routes, &direct, @sizeOf(abi.Flow), &request, @sizeOf(abi.CachedRoute), 0));
    try std.testing.expectError(error.UnexpectedSource, controller.prepareInbound(direct, path.ifindex, now));
    try controller.prepareInbound(direct, path.ifindex, now + engwiz.transparent.udp_idle_ms * std.time.ns_per_ms);
    try controller.forgetInbound(direct);

    // Each LRU alone must protect the first LAN before userspace claims the flow.
    try it.evict(controller, "engwiz_routes", key);
    path.seen_ns = future;
    try check(c.bpf_map__update_elem(map, &key, @sizeOf(abi.Flow), &path, @sizeOf(abi.Path), c.BPF_EXIST));
    try it.verdict(controller, &frame, c.TCX_DROP, .{ .ifindex = c.if_nametoindex("lan2") });
    try it.evict(controller, "engwiz_paths", key);
    request.ifindex = path.ifindex;
    request.seen_ns = future;
    try check(c.bpf_map__update_elem(controller.routes, &key, @sizeOf(abi.Flow), &request, @sizeOf(abi.CachedRoute), 0));
    try it.verdict(controller, &frame, c.TCX_DROP, .{ .ifindex = c.if_nametoindex("lan2") });
    try controller.claim(key, path.ifindex);
    try it.evict(controller, "engwiz_routes", key);
    try it.verdict(controller, &frame, c.TCX_DROP, .{ .ifindex = c.if_nametoindex("lan2") });
    try expect(try controller.lookup(key) == null);
    try controller.release(key);
    try it.verdict(controller, &frame, c.TCX_REDIRECT, .{ .ifindex = c.if_nametoindex("lan2") });
    // A different remote tuple cannot disambiguate the same endpoint on two LANs.
    var inbound = key;
    inbound.dport = be(u16, 9000);
    try std.testing.expectError(error.UnexpectedSource, controller.prepareInbound(inbound, path.ifindex, now));
    try std.testing.expectError(error.UnexpectedSource, controller.prepareInbound(inbound, c.if_nametoindex("lan2"), now));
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
    try it.verdict(controller, &frame, c.TCX_NEXT, .{ .egress = egress });
    try it.evict(controller, "engwiz_udp", key);
    frame[57] = 15; // Nonzero offset: the payload is not a UDP header.
    try it.verdict(controller, &frame, c.TCX_NEXT, .{ .egress = egress });
    try std.testing.expectError(error.ENOENT, it.evict(controller, "engwiz_udp", key));
}

fn ownerCapacity(controller: *const Controller) !u32 {
    const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_owners") orelse return error.MissingMap;
    return c.bpf_map__max_entries(map);
}

fn failedReplacement(net: *const network.Network, old: *Controller, fail_restore: bool) !void {
    var next = try Controller.prepare(net.gpa, net, &net.ifaces, &.{ .fallback = .{ .action = .block } }, .{}, old);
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
            try it.verdict(&controller, &tcp, c.TCX_DROP, .{ .egress = true });
            var one = try network.Interfaces.init(init.gpa, &.{}, names[0..1]);
            defer one.deinit(init.gpa);
            var next = try Controller.prepare(init.gpa, &net, &one, &.{ .fallback = .{} }, .{}, &controller);
            defer next.deinit();
            try next.commit(&net, &controller);
            tcp[47] = 0x10;
            try it.verdict(&next, &tcp, c.TCX_DROP, .{ .egress = true });
            tcp[47] = 2;
            try it.verdict(&next, &tcp, c.TCX_NEXT, .{ .egress = true });
        }
        std.log.info("{t}: {d} interfaces, TCP/UDP proxy and direct passed", .{ case.mode, count });
    }
}

pub fn run(init: std.process.Init, client: network.Namespace) !void {
    const io = init.io;
    var cfg = try it.routingConfig(init);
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
        try it.setupWan(io, ethernet);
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
