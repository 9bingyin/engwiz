const std = @import("std");
const engwiz = @import("engwiz");
const linux = std.os.linux;
const abi = engwiz.abi;
const network = engwiz.network;
const Controller = engwiz.Controller;
const check = engwiz.errors.check;
const expect = std.testing.expect;
const be = std.mem.nativeToBig;
const it = @import("support.zig");
const dns_request = it.dns_request;

fn dnsUpstream(tcp: bool) !i32 {
    const kind: u32 = if (tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const upstream = try it.socket(linux.AF.INET, kind);
    errdefer _ = linux.close(upstream);
    const addr: linux.sockaddr.in = .{ .addr = be(u32, 0x7f000001), .port = be(u16, 5354) };
    try std.posix.setsockopt(upstream, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&@as(i32, 1)));
    try check(linux.bind(upstream, @ptrCast(&addr), @sizeOf(@TypeOf(addr))));
    if (tcp) try check(linux.listen(upstream, 1));
    return upstream;
}

pub fn dnsAnswer(tcp: bool, name: u8, addr: [4]u8, ttl: u8) !void {
    const upstream = try dnsUpstream(tcp);
    defer _ = linux.close(upstream);
    const client = try it.dnsClient(tcp);
    defer _ = linux.close(client);
    var query = dns_request.*;
    query[23] = 65;
    query[15] = name;
    const start: usize = if (tcp) 0 else 2;
    const request = query[start..];
    try std.testing.expectEqual(request.len, linux.write(client, request.ptr, request.len));
    var empty = query;
    empty[4..6].* = .{ 0x81, 0x80 };
    try it.dnsRead(client, tcp, empty[start..], null);
    query[23] = 1;
    try std.testing.expectEqual(request.len, linux.write(client, request.ptr, request.len));
    try it.readable(upstream);
    const connection = if (tcp) linux.accept(upstream, null, null) else @as(usize, @intCast(upstream));
    try check(connection);
    const server: i32 = @intCast(connection);
    defer if (tcp) {
        _ = linux.close(server);
    };
    var peer: linux.sockaddr.in = undefined;
    try it.dnsRead(server, tcp, request, if (tcp) null else &peer);
    var reply: [42]u8 = undefined;
    reply[0..26].* = query;
    reply[1] = 40;
    reply[4..6].* = .{ 0x81, 0x80 };
    reply[9] = 1;
    reply[26..].* = .{ 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, ttl, 0, 4 } ++ addr;
    const response = reply[start..];
    const sent = linux.sendto(server, response.ptr, response.len, 0, if (tcp) null else @ptrCast(&peer), if (tcp) 0 else @sizeOf(@TypeOf(peer)));
    try std.testing.expectEqual(response.len, sent);
    try it.dnsRead(client, tcp, response, null);
}

pub fn dnsQuery(tcp: bool, name: u8, last: u8, ttl: u8) !void {
    try dnsAnswer(tcp, name, .{ 192, 0, 2, last }, ttl);
}

pub fn run(init: std.process.Init) !void {
    try bootstrap(init);
    try unknownDomain(init);
    try dnsProjection(init);
}

fn unknownDomain(init: std.process.Init) !void {
    var cfg = try engwiz.config.parse(init.arena, init.io, "unknown",
        \\{"gateway":{"lan":["lan"]},"sniffing":{"enable":true,"protocols":["quic,443,444","stun,3478"],
        \\ "skip":["IP-CIDR,192.0.2.99/32"]},
        \\ "route":{"rules":["DST-PORT,444,block","DOMAIN,a.test,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    var net = try network.Network.init(init.io, init.gpa, &.{"lan"}, &.{}, .auto);
    defer net.deinit(init.io);
    var controller = try Controller.init(init.gpa, &net, &cfg.policy);
    defer controller.deinit();
    try it.dnsVerdict(&controller, 101, 443, .{ .action = .proxy });
    try it.dnsVerdict(&controller, 101, 444, .{ .action = .block });
    try it.dnsVerdict(&controller, 101, 445, .{});
    try it.dnsVerdict(&controller, 99, 443, .{});
}

fn dnsTransports(init: std.process.Init, cfg: *engwiz.config.Config, controller: *Controller) !void {
    const original = cfg.settings.dns.?.upstream;
    defer cfg.settings.dns.?.upstream = original;
    for ([_]bool{ true, false }) |tcp| {
        cfg.settings.dns.?.upstream = if (tcp) "127.0.0.1:5354" else "tcp://127.0.0.1:5354";
        var dns = try engwiz.dns.Service.init(init.io, init.gpa, cfg);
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
        const listener = try dnsUpstream(true);
        defer _ = linux.close(listener);
        if (tcp) {
            const udp = try dnsUpstream(false);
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

            const udp = try dnsUpstream(false);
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
    var cfg = try engwiz.config.parse(init.arena, init.io, "dns",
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
    var dns = try engwiz.dns.Service.init(init.io, init.gpa, &cfg);
    try dns.start(&controller);
    defer dns.stop();

    const table = &dns.handler.table;
    table.mutex.lockUncancelable(init.io);
    table.capacity = 2;
    table.mutex.unlock(init.io);
    try dnsQuery(false, 'b', 107, 60);
    try dnsQuery(false, 'b', 107, 60);
    try dnsQuery(false, 'a', 107, 60);
    try it.dnsVerdict(&controller, 107, 445, .{});
    try dnsQuery(false, 's', 106, 60);
    try it.dnsVerdict(&controller, 107, 445, .{ .action = .block });
    table.mutex.lockUncancelable(init.io);
    table.capacity = abi.domain_capacity;
    table.mutex.unlock(init.io);
    try it.dnsVerdict(&controller, 106, 443, .{});
    try it.dnsVerdict(&controller, 106, 3478, .{ .action = .block });
    try dnsQuery(false, 'a', 101, 60);
    try it.dnsVerdict(&controller, 101, 443, .{});
    try dnsQuery(true, 'c', 102, 60);
    try it.dnsVerdict(&controller, 102, 443, .{ .action = .proxy, .outbound = 1 });
    try dnsQuery(false, 'b', 103, 60);
    try it.dnsVerdict(&controller, 103, 443, .{ .action = .block });
    try dnsQuery(true, 'd', 103, 60);
    try it.dnsVerdict(&controller, 103, 443, .{ .action = .proxy });
    try dnsQuery(true, 'b', 101, 60);
    try it.dnsVerdict(&controller, 101, 443, .{ .action = .proxy });
    try it.dnsVerdict(&controller, 101, 444, .{ .action = .block });
    try it.dnsVerdict(&controller, 101, 445, .{});
    try it.dnsVerdict(&controller, 103, 3478, .{ .action = .proxy });
    const addr: abi.Address = .{ .version = 4, .ip = .{ .bytes = .{ 192, 0, 2, 101 } ++ @as([12]u8, @splat(0)) } };
    var name_buf: [std.Io.net.HostName.max_len]u8 = undefined;
    const snapshot = dns.handler.table.lookup(&name_buf, addr);
    try expect(snapshot.count == 2 and snapshot.host == null and snapshot.projection.?.pending());
    try dnsQuery(false, 'b', 99, 60);
    try dnsQuery(true, 'c', 99, 60);
    try it.dnsVerdict(&controller, 99, 443, .{});
    try it.dnsVerdict(&controller, 105, 443, .{ .action = .proxy });
    try dnsQuery(false, 'd', 105, 1);
    try it.dnsVerdict(&controller, 105, 443, .{});
    try dnsQuery(false, 'a', 104, 1);
    try it.dnsVerdict(&controller, 104, 445, .{});
    try dnsQuery(true, 'b', 101, 1);
    try std.Io.sleep(init.io, .fromMilliseconds(2200), .boot);
    try it.dnsVerdict(&controller, 105, 443, .{ .action = .proxy });
    try it.dnsVerdict(&controller, 104, 445, .{ .action = .block });
    try it.dnsVerdict(&controller, 101, 443, .{});
    // RFC 2181 / dae #1201: TTL=0 must neither cache a new address nor retain a stale binding.
    try dnsQuery(false, 'a', 108, 0);
    try it.dnsVerdict(&controller, 108, 445, .{ .action = .block });
    try dnsQuery(false, 'a', 108, 60);
    try it.dnsVerdict(&controller, 108, 445, .{});
    try dnsQuery(false, 'a', 108, 0);
    try it.dnsVerdict(&controller, 108, 445, .{ .action = .block });
    std.log.info("DNS UDP/TCP NODATA, forwarding, projection, conflicts and TTL passed", .{});
}

fn bootstrap(init: std.process.Init) !void {
    const Ip = std.Io.net.IpAddress;
    const Conf = std.Io.net.HostName.ResolvConf;
    const Worker = struct {
        fn run(io: std.Io, conf: Conf, result: *anyerror!Ip) void {
            result.* = engwiz.resolver.resolve(io, std.heap.page_allocator, "boot.test:1080", conf);
        }

        const Query = struct { peer: linux.sockaddr.in, msg: [27]u8 };

        fn queries(fd: i32) ![2]Query {
            var pair: [2]Query = undefined;
            for (&pair, [_]u16{ 1, 28 }) |*q, kind| {
                var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
                try it.readable(fd);
                const n = linux.recvfrom(fd, &q.msg, q.msg.len, 0, @ptrCast(&q.peer), &len);
                try check(n);
                try expect(n == q.msg.len and (try engwiz.dns_wire.query(&q.msg)).qtype == kind);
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
