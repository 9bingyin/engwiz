const std = @import("std");
const engwiz = @import("engwiz");
const linux = std.os.linux;
const c = @import("c");
const abi = engwiz.abi;
const network = engwiz.network;
const Controller = engwiz.Controller;
const check = engwiz.errors.check;
const expect = std.testing.expect;
const be = std.mem.nativeToBig;
const it = @import("support.zig");
const sendUdp = it.sendUdp;
const dnsAnswer = @import("dns.zig").dnsAnswer;
const dnsQuery = @import("dns.zig").dnsQuery;

pub fn run(init: std.process.Init, client: network.Namespace) !void {
    try proxyIntegration(init, client, .lan);
    try proxyIntegration(init, client, .wan);
    try proxyIntegration(init, client, .original_ip);
    try it.setupWan(init.io, true);
    try proxyIntegration(init, client, .both);
    try proxyIntegration(init, client, .mixed);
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
    controller: *Controller,
    proxy: *engwiz.Proxy,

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

    fn occupyReplyPort(fd: *i32) !void {
        const addr: linux.sockaddr.in = .{ .addr = 0, .port = be(u16, 9001) };
        fd.* = try it.socket(linux.AF.INET, linux.SOCK.DGRAM);
        errdefer _ = linux.close(fd.*);
        try check(linux.bind(fd.*, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)));
    }

    fn lanCone(self: ProxyCases) !void {
        try self.fullCone(false);
    }

    fn fullCone(self: ProxyCases, local: bool) !void {
        const client = try it.socket(linux.AF.INET, linux.SOCK.DGRAM);
        defer _ = linux.close(client);
        const first: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 8443) };
        const second: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007102), .port = be(u16, 8444) };
        const third: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007109), .port = be(u16, if (local) @as(u16, 9002) else 9000) };
        // Both requests arrive before the single ASSOCIATE handshake completes.
        try sendUdp(client, first, "one");
        try sendUdp(client, second, "two");
        const control = try self.v4.handshake(null);
        defer _ = linux.close(control);
        var a: linux.sockaddr.in = undefined;
        var b: linux.sockaddr.in = undefined;
        const header = "\x00\x00\x00\x01";
        const one = header ++ "\xcb\x00\x71\x01\x20\xfbone";
        const two = header ++ "\xcb\x00\x71\x02\x20\xfctwo";
        var buf: [64]u8 = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        try it.readable(self.v4.relay);
        const n = linux.recvfrom(self.v4.relay, &buf, buf.len, 0, @ptrCast(&a), &len);
        try check(n);
        if (std.mem.eql(u8, buf[0..n], one)) {
            try it.dnsRead(self.v4.relay, false, two, &b);
        } else {
            try std.testing.expectEqualSlices(u8, two, buf[0..n]);
            try it.dnsRead(self.v4.relay, false, one, &b);
        }
        try expect(a.port == b.port and a.addr == b.addr);
        var pending = [_]linux.pollfd{.{ .fd = self.v4.listener, .events = linux.POLL.IN }};
        try expect(try std.posix.poll(&pending, 0) == 0);

        // Neither a blocked port, a special/local IP nor an unrelated IPv6 origin may be admitted.
        for ([_][]const u8{
            header ++ "\xcb\x00\x71\x09\x20\xfdblocked",
            header ++ "\x7f\x00\x00\x01\x23\x28loopback",
            header ++ "\xc0\xa8\x07\x01\x23\x28local",
            "\x00\x00\x00\x04\x20\x01\x0d\xb8" ++ @as([11]u8, @splat(0)) ++ "\x03\x23\x28v6",
        }) |bad| try sendUdp(self.v4.relay, a, bad);
        // A failed first transparent bind must not retain a session, pin or LAN owner.
        var busy: i32 = undefined;
        try self.proxy.net.ns.withNetns(&busy, occupyReplyPort);
        defer _ = linux.close(busy);
        try sendUdp(self.v4.relay, a, header ++ "\xcb\x00\x71\x09\x23\x29busy");
        // Port 9002 is allowed only by the local process rule.
        const from_c = if (local) header ++ "\xcb\x00\x71\x09\x23\x2a" else header ++ "\xcb\x00\x71\x09\x23\x28";
        try sendUdp(self.v4.relay, a, from_c ++ "incoming");
        var source: linux.sockaddr.in = undefined;
        try it.dnsRead(client, false, "incoming", &source);
        try expect(source.addr == third.addr and source.port == third.port);
        try check(linux.connect(client, &third, @sizeOf(linux.sockaddr.in)));
        const src = try it.source(client, linux.sockaddr.in);
        const inbound = it.flow(src, third, linux.IPPROTO.UDP);
        var failed = inbound;
        failed.dport = be(u16, 9001);
        try std.testing.expectError(error.ENOENT, it.evict(self.controller, "engwiz_inbound", failed));
        try std.testing.expectError(error.ENOENT, it.evict(self.controller, "engwiz_owners", failed));
        const reverse = it.flow(third, src, linux.IPPROTO.UDP);
        const udp = c.bpf_object__find_map_by_name(self.controller.object, "engwiz_udp") orelse return error.MissingMap;
        const now: u64 = @intCast(std.Io.Clock.awake.now(self.proxy.io).toNanoseconds());
        try check(c.bpf_map__update_elem(udp, &reverse, @sizeOf(abi.Flow), &now, @sizeOf(u64), 0));
        try sendUdp(client, source, "response");
        try it.dnsRead(self.v4.relay, false, from_c ++ "response", &b);
        try expect(a.port == b.port and a.addr == b.addr);
        try it.evict(self.controller, "engwiz_udp", reverse);
        try it.evict(self.controller, "engwiz_paths", inbound);
        try it.evict(self.controller, "engwiz_routes", inbound);
        try sendUdp(client, source, "evicted");
        try it.dnsRead(self.v4.relay, false, from_c ++ "evicted", &b);
        try expect(a.port == b.port and a.addr == b.addr);
        try check(linux.connect(client, &first, @sizeOf(linux.sockaddr.in)));
        try sendUdp(self.v4.relay, a, one);
        try it.dnsRead(client, false, "one", &source);
        try expect(source.addr == first.addr and source.port == first.port);
        {
            try self.proxy.stage(self.proxy.current);
            defer self.proxy.publish(null);
            try expect(!self.proxy.datagrams.contains(failed));
            for ([_]linux.sockaddr.in{ first, second, third }) |dst| {
                const s = self.proxy.datagrams.get(it.flow(src, dst, linux.IPPROTO.UDP)) orelse return error.MissingSession;
                try expect(s.transport.udp.inbound == (dst.port == third.port));
                if (s.transport.udp.inbound) try expect((s.process_name != null) == (s.index == 0));
                try expect(s.transport.udp.replied == (dst.port != second.port));
                try expect(s.udpIdle() == @as(i64, if (s.transport.udp.replied) 120_000 else 30_000));
            }
        }
        try check(linux.shutdown(control, linux.SHUT.WR));
        try it.eof(control);
        try std.testing.expectError(error.ENOENT, it.evict(self.controller, "engwiz_inbound", inbound));
        try sendUdp(client, second, "again");
        const fresh = try self.v4.handshake(null);
        defer _ = linux.close(fresh);
        try it.dnsRead(self.v4.relay, false, header ++ "\xcb\x00\x71\x02\x20\xfcagain", null);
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
        // honk #709: binary body bytes arriving with the headers must survive sniffing.
        try self.v4.tcp(cidr, "\x03\x06a.test\x01\xbb", "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 6\r\n\r\n\x00\xff\r\n\x80\x01");
        try self.v4.tcp(cidr, "\x01\xc0\x00\x02\x67\x01\xbb", "opaque");
        try self.quicTarget(cidr, b, 1);

        // Both DNS names select plain. SNI may change the target, not the outbound.
        const shared: linux.sockaddr.in = .{ .addr = be(u32, 0xc0000268), .port = be(u16, 443) };
        try self.v4.tcp(shared, b, tls);
    }

    const udp_dst = linux.sockaddr.in{ .addr = be(u32, 0xc000026d), .port = be(u16, 8443) };

    fn lanUdp(fd: *i32) !void {
        fd.* = try it.dial(udp_dst, linux.SOCK.DGRAM);
    }

    fn moveToLocal(self: ProxyCases, client: network.Namespace) !void {
        var fd: i32 = undefined;
        try client.withNetns(&fd, lanUdp);
        defer _ = linux.close(fd);
        const src = try it.source(fd, linux.sockaddr.in);
        const ip = "\x01\xc0\x00\x02\x6d\x20\xfb";
        try it.writeBytes(fd, "lan");
        const first = try self.v4.handshake(null);
        defer _ = linux.close(first);
        try self.v4.datagram(fd, ip, ip, "lan");

        // Same tuple, generation and DNS state, but now a local process owns the address.
        try it.ip(self.proxy.io, &.{ "ip", "addr", "add", "192.168.7.2/32", "dev", "lo" });
        try self.controller.refreshAddresses();
        const local = try it.bound(src, linux.SOCK.DGRAM);
        defer _ = linux.close(local);
        try sendUdp(local, udp_dst, "local");
        try it.eof(first);
        const second = try self.v6.handshake(null);
        defer _ = linux.close(second);
        try self.v6.datagram(local, ip, ip, "local");
    }

    fn domainChange(self: ProxyCases, client: network.Namespace) !void {
        var fd: i32 = undefined;
        try client.withNetns(&fd, lanUdp);
        defer _ = linux.close(fd);
        const ip = "\x01\xc0\x00\x02\x6d\x20\xfb";
        try it.writeBytes(fd, "initial");
        const first = try self.v4.handshake(null);
        defer _ = linux.close(first);
        try self.v4.datagram(fd, ip, ip, "initial");
        try it.writeBytes(fd, "repeat");
        try self.v4.datagram(fd, ip, ip, "repeat");

        // TCX already classified this packet when the new DNS projection is published.
        {
            try self.proxy.stage(self.proxy.current);
            defer self.proxy.publish(null);
            try it.writeBytes(fd, "queued");
            try it.readable(self.proxy.net.udp);
            try dnsQuery(false, 'b', 109, 60);
        }
        try self.v4.datagram(fd, ip, ip, "queued");
        try it.writeBytes(fd, "mapped");
        try it.eof(first);
        const second = try self.v6.handshake(null);
        defer _ = linux.close(second);
        const domain = "\x03\x06b.test\x20\xfb";
        try self.v6.datagram(fd, domain, domain, "mapped");

        try dnsQuery(false, 'b', 109, 0);
        try it.writeBytes(fd, "expired");
        try it.eof(second);
        const last = try self.v4.handshake(null);
        defer _ = linux.close(last);
        try self.v4.datagram(fd, ip, ip, "expired");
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
        const packet = engwiz.quic.testing.packet(&initial, 1, 0, 0, comptime hello(true));
        try it.writeBytes(udp, packet);
        try expectProxy(self.controller, udp, dst, linux.IPPROTO.UDP, outbound);
        const control = try self.v4.handshake(null);
        defer _ = linux.close(control);
        const origin = if (target[0] == 3) "\x04\x20\x01\x0d\xb8" ++ @as([11]u8, @splat(0)) ++ "\x03\x01\xbb" else target;
        try self.v4.datagram(udp, target, origin, packet);
    }

    fn sniffing(self: ProxyCases) !void {
        const shared: linux.sockaddr.in = .{ .addr = be(u32, 0xc0000265), .port = be(u16, 443) };
        const b = "\x03\x06b.test\x01\xbb";
        try self.v4.tcp(shared, "\x03\x06a.test\x01\xbb", http_a);
        try self.v6.tcp(shared, b, comptime hello(false));

        const resumed: engwiz.quic.testing = .{ .token = "saved", .grease_quic_bit = true };
        const crypto = comptime hello(true);
        var first: [1200]u8 = undefined;
        var early: [64]u8 = undefined;
        var second: [1200]u8 = undefined;
        var unpadded = resumed;
        unpadded.pad = false;
        const fragment = unpadded.build(&first, 1, 1, 60, crypto[60..]);
        @memset(first[fragment.len..], 0xff); // RFC 9000 §14.1: pad with an invalid packet.
        const tail = &first;
        const data = resumed.zeroRtt(&early, 1);
        const head = resumed.build(&second, 1, 0, 0, crypto[0..60]);
        // Include 0-RTT in the queue and finish at and just beyond its normal limit.
        for ([_]usize{ 1, 6, 7 }) |copies| {
            const udp = try it.dial(shared, linux.SOCK.DGRAM);
            defer _ = linux.close(udp);
            for (0..copies) |_| try it.writeBytes(udp, tail);
            try it.writeBytes(udp, data);
            try it.writeBytes(udp, head);
            const control = try self.v6.handshake(null);
            defer _ = linux.close(control);
            try expectProxy(self.controller, udp, shared, linux.IPPROTO.UDP, 0);
            const origin = "\x01\xc0\x00\x02\x65\x01\xbb";
            for (0..copies) |_| try self.v6.datagram(udp, b, origin, tail);
            try self.v6.datagram(udp, b, origin, data);
            try self.v6.datagram(udp, b, origin, head);
        }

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
    const key = it.flow(try it.source(fd, linux.sockaddr.in), dst, protocol);
    const route = (try controller.lookup(key)) orelse return error.MissingRoute;
    try std.testing.expectEqual(abi.Route{ .action = .proxy, .outbound = outbound }, route);
}

fn smallWrites(client: i32, server: i32) !void {
    const micros = @import("daemon.zig").micros;
    const first: [20]u8 = @splat('a');
    const second: [20]u8 = @splat('b');
    try network.noDelay(client);
    try network.noDelay(server);
    for ([_]i32{ client, server }, [_]i32{ server, client }) |tx, rx| {
        var best: i64 = std.math.maxInt(i64);
        for (0..3) |_| {
            // Force separate proxy writes while the first segment awaits its delayed ACK.
            try std.posix.setsockopt(rx, linux.IPPROTO.TCP, linux.TCP.QUICKACK, std.mem.asBytes(&@as(i32, 0)));
            try it.writeBytes(tx, &first);
            try it.expectBytes(rx, &first);
            const start = try micros();
            try it.writeBytes(tx, &second);
            try it.expectBytes(rx, &second);
            best = @min(best, try micros() - start);
        }
        if (best >= 20 * std.time.us_per_ms) return error.DelayedAckStall;
    }
}

const Echo = struct {
    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xc0a80702), .port = be(u16, 8080) };
    const udp_dst: linux.sockaddr.in = .{ .addr = dst.addr, .port = be(u16, 8081) };
    listener: i32,
    udp: i32,
    second: i32,
    third: i32,
    denied: i32,

    fn open(self: *Echo) !void {
        self.listener = try it.bound(dst, linux.SOCK.STREAM);
        errdefer _ = linux.close(self.listener);
        self.udp = try it.bound(udp_dst, linux.SOCK.DGRAM);
        errdefer _ = linux.close(self.udp);
        self.second = try it.bound(linux.sockaddr.in{ .addr = dst.addr, .port = be(u16, 8083) }, linux.SOCK.DGRAM);
        errdefer _ = linux.close(self.second);
        self.third = try it.bound(linux.sockaddr.in{ .addr = dst.addr, .port = be(u16, 8084) }, linux.SOCK.DGRAM);
        errdefer _ = linux.close(self.third);
        self.denied = try it.bound(linux.sockaddr.in{ .addr = dst.addr, .port = be(u16, 8444) }, linux.SOCK.DGRAM);
    }

    fn tcpEcho(self: Echo, controller: *const Controller, action: abi.Action) !void {
        const tcp = try it.dial(dst, linux.SOCK.STREAM);
        defer _ = linux.close(tcp);
        try it.writeBytes(tcp, http_a);
        const server = try it.accept(self.listener);
        defer _ = linux.close(server);
        const key = it.flow(try it.source(tcp, linux.sockaddr.in), dst, linux.IPPROTO.TCP);
        try std.testing.expectEqual(abi.Route{ .action = action }, (try controller.lookup(key)).?);
        try it.expectBytes(server, http_a);
        if (action == .proxy) try smallWrites(tcp, server);
        try it.halfClose(tcp, server);
    }

    fn reclassify(self: Echo, controller: *const Controller, plain: it.Socks) !void {
        const addr: [4]u8 = @bitCast(dst.addr);
        const client = try it.dial(udp_dst, linux.SOCK.DGRAM);
        defer _ = linux.close(client);
        try it.writeBytes(client, "direct");
        try it.dnsRead(self.udp, false, "direct", null);
        try expectProxy(controller, client, udp_dst, linux.IPPROTO.UDP, 0);

        try dnsAnswer(true, 'c', addr, 60);
        try it.writeBytes(client, "denied");
        try expectProxy(controller, client, udp_dst, linux.IPPROTO.UDP, 2);
        var fds = [_]linux.pollfd{
            .{ .fd = self.udp, .events = linux.POLL.IN },
            .{ .fd = plain.listener, .events = linux.POLL.IN },
        };
        try expect(try std.posix.poll(&fds, 500) == 0);

        const other = try it.Socks.init(linux.sockaddr.in{ .addr = be(u32, 0x7f000001), .port = be(u16, 1082) }, false);
        defer other.deinit();
        try dnsAnswer(false, 'c', addr, 0);
        try dnsAnswer(true, 'e', addr, 60);
        try it.writeBytes(client, "plain");
        const first = try plain.handshake(null);
        defer _ = linux.close(first);
        const e = "\x03\x06e.test\x1f\x91";
        try plain.datagram(client, e, e, "plain");
        try dnsAnswer(false, 'e', addr, 0);
        try dnsAnswer(true, 'f', addr, 60);
        try it.writeBytes(client, "other");
        try it.eof(first);
        const second = try other.handshake(null);
        defer _ = linux.close(second);
        const f = "\x03\x06f.test\x1f\x91";
        try other.datagram(client, f, f, "other");
        try dnsAnswer(false, 'f', addr, 0);

        // Both names select plain, but an earlier STUN rule still requires sniffing.
        try dnsAnswer(true, 'b', addr, 60);
        try dnsAnswer(false, 'g', addr, 60);
        try it.writeBytes(client, "not STUN");
        try it.eof(second);
        const third = try plain.handshake(null);
        defer _ = linux.close(third);
        const ip_target = "\x01\xc0\xa8\x07\x02\x1f\x91";
        try plain.datagram(client, ip_target, ip_target, "not STUN");
        try dnsAnswer(false, 'g', addr, 0);
        try dnsAnswer(true, 'b', addr, 0);
    }

    fn direct(self: Echo, controller: *const Controller) !void {
        defer _ = linux.close(self.listener);
        defer _ = linux.close(self.udp);
        defer _ = linux.close(self.second);
        defer _ = linux.close(self.third);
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
        try dnsAnswer(true, 'b', addr, 60);
        try socks.tcp(dst, target, "unique DNS");
        try socks.udp(dst, target);
        try dnsAnswer(false, 'b', addr, 0);
        try dnsAnswer(false, 'd', addr, 60);
        try self.tcpEcho(controller, .direct);
        try dnsAnswer(true, 'a', addr, 60);
        try self.tcpEcho(controller, .direct);
        try dnsAnswer(true, 'b', addr, 60);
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
        const tail = engwiz.quic.testing.packet(&initial, 1, 1, 60, (comptime hello(true))[60..]);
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

        const cone = try it.socket(linux.AF.INET, linux.SOCK.DGRAM);
        defer _ = linux.close(cone);
        try sendUdp(cone, udp_dst, stun);
        try it.dnsRead(self.udp, false, stun, &peer);
        try expect(peer.port != (try it.source(cone, linux.sockaddr.in)).port);
        try sendUdp(cone, try it.source(self.second, linux.sockaddr.in), stun);
        var other: linux.sockaddr.in = undefined;
        try it.dnsRead(self.second, false, stun, &other);
        try expect(peer.addr == other.addr and peer.port == other.port);
        try sendUdp(self.third, peer, "incoming");
        try it.dnsRead(cone, false, "incoming", &other);
        try expect(other.addr == dst.addr and other.port == be(u16, 8084));
        try sendUdp(cone, other, "response");
        try it.dnsRead(self.third, false, "response", &other);
        try expect(peer.addr == other.addr and peer.port == other.port);
    }
};

const proxy_rules =
    \\ "outbounds":{"plain":{"type":"socks5","server":"127.0.0.1","port":1080},"auth":{"type":"socks5","server":"::1","port":1081,"username":"bob","password":"pass"}},
    \\ "sniffing":{"enable":true,"timeout_ms":5000,"protocols":["http,443","tls,443","quic,443"],"skip":["IP-CIDR,203.0.113.2/32"]},
    \\ "route":{"rules":["IP-CIDR,192.0.2.103/32,plain","DOMAIN,e.test,plain","DOMAIN,f.test,plain",
    \\ "DOMAIN,c.test,block","DOMAIN,a.test,plain","DOMAIN,b.test,auth","PROTOCOL,http,block",
    \\ "IP-CIDR6,2001:db8:1::/48,auth",
;

const ProxyMode = enum { lan, wan, both, mixed, original_ip };

fn replyPool(init: std.process.Init, ns: network.Namespace) !void {
    const transparent = engwiz.transparent;
    var pool: transparent.Pool = .{};
    try pool.start(init.io, init.gpa, ns, 2);
    defer pool.stop();
    const src: linux.sockaddr.in = .{ .addr = be(u32, 0xc0a80702), .port = be(u16, 10000) };
    const dst: linux.sockaddr.in = .{ .addr = be(u32, 0xcb007101), .port = be(u16, 443) };
    var key = it.flow(src, dst, linux.IPPROTO.UDP);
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

// Pause the real loop to reproduce listener-first ordering without racing a TCP reset.
fn reconnect(proxy: *engwiz.Proxy, index: u32, other: u32) !void {
    const sessions = engwiz.Proxy.testing;
    const controller = proxy.current.controller;
    try proxy.stage(proxy.current);
    defer proxy.publish(null);
    const key = it.flow(linux.sockaddr.in{ .addr = 0, .port = 0 }, .{ .addr = be(u32, 0xcb007101), .port = be(u16, 443) }, linux.IPPROTO.TCP);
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
        ++ proxy_rules ++ "\"MATCH,plain\"]}}",
        .both => "{\"gateway\":{\"lan\":[\"lan\",\"wan\"],\"wan\":[\"wan\"]}," ++ proxy_rules ++
            \\"DST-PORT,8445,block","DST-PORT,8443-8444,plain","DST-PORT,443,plain","PROCESS-NAME,engwiz-integration,direct","DST-PORT,9002,block","MATCH,direct"]}}
        ,
        .mixed => "{\"gateway\":{\"lan\":[\"lan\"],\"wan\":[\"wan\"]}," ++ proxy_rules ++
            \\"PROCESS-NAME,engwiz-integration,auth","MATCH,plain"]}}
        ,
        .original_ip =>
        \\{"gateway":{"lan":["lan"]},"sniffing":{"enable":true,"override_destination":false,"protocols":["tls","quic"]},
        \\ "outbounds":{"plain":{"type":"socks5","server":"127.0.0.1","port":1080}},"route":{"rules":["DOMAIN,b.test,plain","MATCH,block"]}}
        ,
        // Use the existing client veth as a real upstream on the WAN.
        .wan =>
        \\{"gateway":{"wan":["lan"]},"sniffing":{"enable":true,"timeout_ms":1000,"protocols":["http,8080,8082","tls,8080","stun,8081,8083","quic,8081"]},
        \\ "dns":{"listen":["127.0.0.1:5353","[::1]:5353"],"upstream":"tcp+udp://127.0.0.1:5354","reject_qtypes":["HTTPS"]},
        \\ "outbounds":{"plain":{"type":"socks5","server":"127.0.0.1","port":1080},"tcp-only":{"type":"socks5","server":"127.0.0.1","port":1080,"udp":false},"other":{"type":"socks5","server":"127.0.0.1","port":1082}},
        \\ "route":{"rules":["DST-PORT,8082,plain","DOMAIN,c.test,tcp-only","DOMAIN,e.test,plain","DOMAIN,f.test,other","PROTOCOL,stun,direct","DST-PORT,8444,tcp-only","DOMAIN,a.test,direct","DOMAIN,b.test,plain","DOMAIN,g.test,plain","MATCH,direct"]}}
        ,
    };
    const Proxy = engwiz.Proxy;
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
    var dns = try engwiz.dns.Service.init(init.io, init.gpa, cfg);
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
    const cases: ProxyCases = .{ .v4 = v4, .v6 = v6, .controller = &controller, .proxy = &proxy };
    if (mode == .mixed) return cases.moveToLocal(client);
    if (mode == .original_ip) {
        try client.withNetns(cases, ProxyCases.originalIp);
        std.log.info("TLS/QUIC domain routing with original SOCKS IP passed", .{});
        return;
    }
    try client.withNetns(cases, ProxyCases.exchange);
    if (mode == .both) {
        try cases.exchange();
        try client.withNetns(cases, ProxyCases.lanCone);
        try cases.fullCone(true);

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
        const key = it.flow(try it.source(queued, linux.sockaddr.in), dst, linux.IPPROTO.TCP);
        try it.evict(&controller, "engwiz_routes", key);
        try expect(try controller.lookup(key) == null);
        gen.table = null;
        try proxy.start();
        const recovered = try v4.handshake("\x01\xcb\x00\x71\x01\x20\xfb");
        defer _ = linux.close(recovered);
        try it.writeBytes(recovered, "recovered");
        try it.expectBytes(queued, "recovered");
        try smallWrites(queued, recovered);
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
        try cases.domainChange(client);
        try dnsQuery(false, 'c', 101, 60);
        try dnsQuery(true, 'a', 101, 60);
        try dnsQuery(false, 'b', 101, 60);
        var name_buf: [std.Io.net.HostName.max_len]u8 = undefined;
        const snapshot = dns.handler.table.lookup(&name_buf, .{
            .version = 4,
            .ip = .{ .bytes = .{ 192, 0, 2, 101 } ++ @as([12]u8, @splat(0)) },
        });
        try expect(snapshot.count == 3 and snapshot.host == null and snapshot.projection.?.pending());
        try it.dnsVerdict(&controller, 101, 443, .{ .action = .proxy });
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
