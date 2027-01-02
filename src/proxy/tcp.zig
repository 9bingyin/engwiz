const std = @import("std");
const linux = std.os.linux;
const EP = linux.EPOLL;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Allocator = std.mem.Allocator;
const abi = @import("../net/abi.zig");
const Controller = @import("../net/controller.zig");
const errors = @import("../errors.zig");
const network = @import("../net/network.zig");
const descriptor = network.descriptor;
const retry = network.retry;
const outbound = @import("../outbound/outbound.zig");
const transparent = @import("../net/transparent.zig");
const Proxy = @import("proxy.zig");
const flags = linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
const half_close_idle_ms = std.time.ms_per_min;
const session = @import("session.zig");
const Session = session.Session;
const sniff_prefix_limit = 16 * 1024;
const Datagram = session.Datagram;
const never = session.never;
const Generation = session.Generation;

pub fn accept(self: *Proxy, active: *?*Session) !void {
    const fd = try descriptor(linux.accept4(self.net.tcp, null, null, flags));
    const s, const index = blk: {
        errdefer _ = linux.close(fd);
        try network.keepAlive(fd);
        const flow = try transparent.tcpFlow(fd);
        const cached = try self.current.controller.interceptedRoute(flow);
        break :blk .{ try self.create(flow, fd, cached.route), cached.ifindex };
    };
    active.* = s;
    try self.begin(s, index, if (index == 0) try self.current.controller.process(s.flow) else null);
}

pub fn connect(self: *Proxy, s: *Session, peer: IpAddress) !void {
    s.phase = .connecting;
    try s.front.interest(self, s.id, 0);
    self.schedule(s, self.now() + Proxy.dial_ms);
    s.back.fd = try network.connect(peer, linux.SOCK.STREAM);
    try s.back.interest(self, s.id + 1, EP.OUT);
}

pub fn ready(self: *Proxy, s: *Session, back: bool, packet: *Datagram) !void {
    switch (s.phase) {
        .sniffing => {
            defer self.updatePressure();
            const up = &s.transport.tcp.up;
            const limit = @min(sniff_prefix_limit, up.pending.len + self.room());
            if (self.overloaded or up.end == limit) return self.route(s, .not_applicable, self.now());
            const n = linux.read(s.front.fd, packet, limit - up.end);
            if (retry(n)) return;
            try errors.check(n);
            const end = up.end + n;
            if (end > up.pending.len) {
                const old = up.pending.len;
                const capacity = @min(limit, @max(end, 2 * old));
                up.pending = try self.gpa.realloc(up.pending, capacity);
                self.charge(capacity - old);
            }
            @memcpy(up.pending[up.end..end], packet[0..n]);
            up.end = @intCast(end);
            const time = self.now();
            const result = try s.sniffer.?.session.feed(self.gpa, time, up.pending[0..end]);
            if (result == .need_more and n != 0 and end < sniff_prefix_limit and self.room() != 0) return;
            return self.route(s, result, time);
        },
        .connecting => {
            try network.checkConnect(s.back.fd);
            if (s.outbound == 0) return streamReady(self, s, packet);
            const gen = s.gen.?;
            const out = try gen.cfg.settings.outbound(s.outbound);
            const pending = try outbound.Handshake.create(self.gpa, out, .connect, s.target());
            s.phase = .{ .handshake = pending };
        },
        .handshake => {},
        .relay => return pump(self, s, packet, if (back) s.back.fd else s.front.fd),
        .blocked, .waiting => unreachable,
    }
    const handshake = s.phase.handshake;
    _ = try handshake.advance(s.back.fd) orelse
        return s.back.interest(self, s.id + 1, if (handshake.events() == linux.POLL.IN) EP.IN else EP.OUT);
    return streamReady(self, s, packet);
}

fn streamReady(self: *Proxy, s: *Session, packet: *Datagram) !void {
    std.debug.assert(s.transport == .tcp and s.sniffer == null);
    try s.revalidate(self.gpa, self.current);
    if (s.phase == .handshake) self.gpa.destroy(s.phase.handshake);
    s.phase = .relay;
    s.deadline = never;
    // Probe both directions once: a sniff prefix or server banner may already be waiting.
    try pump(self, s, packet, null);
}

fn pump(self: *Proxy, s: *Session, packet: *Datagram, fd: ?i32) !void {
    const d = &s.transport.tcp;
    const up = try d.up.move(self, s.front.fd, s.back.fd, packet, &s.tx_bytes, fd);
    self.updatePressure();
    const down = try d.down.move(self, s.back.fd, s.front.fd, packet, &s.rx_bytes, fd);
    if (d.up.eof and d.down.eof) return error.EndOfStream;
    if ((d.up.eof or d.down.eof) and (up or down))
        self.schedule(s, self.now() + half_close_idle_ms);
    self.updatePressure();
    try relayInterest(self, s);
}

pub fn relayInterest(self: *Proxy, s: *Session) !void {
    const d = &s.transport.tcp;
    if ((d.up.eof or d.down.eof) and d.up.pending.len == 0 and d.down.pending.len == 0) {
        // A paused reader cannot show progress. Stalled writers still time out.
        if (self.overloaded) {
            s.deadline = never;
        } else if (s.deadline == never) {
            self.schedule(s, self.now() + half_close_idle_ms);
        }
    }
    const mask: u32 = if (self.overloaded) EP.OUT else EP.IN | EP.OUT;
    try s.front.interest(self, s.id, d.up.events(&d.down) & mask);
    try s.back.interest(self, s.id + 1, d.down.events(&d.up) & mask);
}

fn fillSendBuffer(fd: i32, packet: *Datagram) !usize {
    try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&@as(i32, 4096)));
    @memset(packet, 0);
    var count: usize = 0;
    while (true) {
        const n = linux.write(fd, packet, packet.len);
        if (linux.errno(n) == .AGAIN) return count;
        try errors.check(n);
        count += n;
    }
}

test "TCP pressure pauses only idle half-close readers and isolates a failed epoll registration" {
    const t = std.testing;
    const fixtures = @import("proxy_test.zig");
    var net: network.Network = undefined;
    net.tcp = -1;
    var proxy = Proxy.init(t.io, t.allocator, &net, undefined);
    proxy.limit = 3;
    proxy.high = @sizeOf(Datagram) + 5;
    proxy.low = 4;
    proxy.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
    defer _ = linux.close(proxy.epoll);
    defer Proxy.testing.clearSessions(&proxy, error.Stopped);

    var packet: Datagram = undefined;
    const key = fixtures.testSession(linux.IPPROTO.TCP, 443, 0).flow;
    const front = try fixtures.streamPair();
    defer _ = linux.close(front[1]);
    const reader = try proxy.create(key, front[0], .{});
    const back = try fixtures.streamPair();
    defer _ = linux.close(back[1]);
    reader.back.fd = back[0];
    reader.phase = .relay;
    try errors.check(linux.shutdown(front[1], linux.SHUT.WR));
    try pump(&proxy, reader, &packet, null);
    try t.expect(reader.transport.tcp.up.eof and reader.deadline != never);

    const src = try fixtures.streamPair();
    defer _ = linux.close(src[1]);
    const writer = try proxy.create(key, src[0], .{});
    const dst = try fixtures.streamPair();
    defer _ = linux.close(dst[1]);
    writer.back.fd = dst[0];
    writer.phase = .relay;
    _ = try fillSendBuffer(dst[0], &packet);
    try errors.check(linux.shutdown(dst[1], linux.SHUT.WR));
    try t.expectEqual(5, linux.write(src[1], "stall", 5));
    try pump(&proxy, writer, &packet, null);
    try t.expectEqual(@sizeOf(Datagram), proxy.room());
    try t.expect(writer.transport.tcp.down.eof and writer.deadline != never);

    // One byte less than a full read must stop new reads before expiry runs.
    proxy.high -= 1;
    proxy.updatePressure();
    proxy.schedule(reader, 0);
    try t.expectEqual(5, linux.write(back[1], "reply", 5));
    _ = Proxy.testing.waitTimeout(&proxy);
    try t.expect(proxy.overloaded);
    try t.expectEqual(2, proxy.sessions.count());
    try t.expectEqual(never, reader.deadline);
    try t.expectEqual(0, reader.back.events);
    try t.expectEqual(EP.OUT, writer.back.events);
    try pump(&proxy, reader, &packet, null);
    try t.expectEqual(0, reader.rx_bytes);

    // /dev/null rejects EPOLL_CTL_ADD before the healthy reader is restored.
    const fd = try descriptor(linux.open("/dev/null", .{ .CLOEXEC = true }, 0));
    const broken = try proxy.create(key, fd, .{});
    broken.phase = .relay;
    const resumed_at = proxy.now();
    Proxy.testing.expire(&proxy, writer.deadline);
    _ = Proxy.testing.waitTimeout(&proxy);
    try t.expect(!proxy.overloaded);
    try t.expectEqual(1, proxy.sessions.count());
    try t.expectEqual(0, proxy.buffered_bytes);
    try t.expectEqual(EP.IN, reader.back.events);
    try t.expect(reader.deadline >= resumed_at + half_close_idle_ms and reader.deadline != never);
    try pump(&proxy, reader, &packet, null);
    try t.expectEqual(5, linux.read(front[1], &packet, packet.len));
    try t.expectEqualStrings("reply", packet[0..5]);
}

test "TCP pressure pauses listener and relays until draining or removing pending writes" {
    const t = std.testing;
    const fixtures = @import("proxy_test.zig");
    const gen = try Generation.load(t.io, t.allocator, 1, "pressure",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,direct"]}}
    );
    defer gen.release();
    const next = try Generation.load(t.io, t.allocator, 2, "reload",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["DST-PORT,444,block","MATCH,direct"]}}
    );
    defer next.release();
    var controller: Controller = undefined;
    controller.guard = false;
    next.controller = &controller;
    const address: IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(t.io, .{});
    defer listener.deinit(t.io);
    const client = try listener.socket.address.connect(t.io, .{ .mode = .stream });
    defer client.close(t.io);
    var net: network.Network = undefined;
    net.tcp = listener.socket.handle;
    for ([_]enum { drain, remove, reload }{ .drain, .remove, .reload }) |recovery| {
        var proxy = Proxy.init(t.io, t.allocator, &net, gen);
        proxy.limit = 3;
        proxy.high = 12;
        proxy.low = 4;
        proxy.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
        defer _ = linux.close(proxy.epoll);
        defer Proxy.testing.clearSessions(&proxy, error.Stopped);
        try proxy.watch(net.tcp, EP.CTL_ADD, EP.IN, 1);
        var events: [4]linux.epoll_event = undefined;
        try t.expectEqual(1, linux.epoll_wait(proxy.epoll, &events, events.len, 0));

        var packet: Datagram = undefined;
        var flows: [3]*Session = undefined;
        var fronts: [3]i32 = @splat(-1);
        var backs: [3]i32 = @splat(-1);
        defer for (fronts, backs) |front, back| {
            if (front >= 0) _ = linux.close(front);
            if (back >= 0) _ = linux.close(back);
        };
        for (&flows, &fronts, &backs, 0..) |*flow, *front, *back, i| {
            const key = fixtures.testSession(linux.IPPROTO.TCP, @intCast(443 + i), 0).flow;
            const f = try fixtures.streamPair();
            front.* = f[1];
            const s = try proxy.create(key, f[0], .{});
            flow.* = s;
            s.index = 1;
            s.phase = .connecting;
            s.gen = gen.retain();
            const b = try fixtures.streamPair();
            s.back.fd = b[0];
            back.* = b[1];
            if (i < 2) try streamReady(&proxy, s, &packet);
        }
        const first, const second, const late = flows;
        try t.expectEqual(5, linux.write(fronts[2], "GET /", 5));

        // Fill the send queues before feeding the relay so the entire read stays pending.
        var filled: [2]usize = .{ 0, 0 };
        for (flows[0..2], fronts[0..2], &filled, [_][]const u8{ "1234", "abcdefgh!" }) |s, fd, *count, data| {
            count.* = try fillSendBuffer(s.back.fd, &packet);
            try t.expectEqual(data.len, linux.write(fd, data.ptr, data.len));
            try pump(&proxy, s, &packet, null);
        }
        _ = Proxy.testing.waitTimeout(&proxy);
        try t.expect(proxy.overloaded);
        try t.expectEqual(proxy.high, proxy.buffered_bytes);
        try t.expectEqualStrings("abcdefgh", second.transport.tcp.up.pending);
        for (flows[0..2]) |s| {
            try t.expectEqual(0, s.front.events);
            try t.expectEqual(EP.OUT, s.back.events);
        }
        try streamReady(&proxy, late, &packet);
        try t.expectEqual(0, late.front.events | late.back.events);
        try t.expectEqual(0, linux.epoll_wait(proxy.epoll, &events, events.len, 0));

        if (recovery != .drain) {
            if (recovery == .reload) Proxy.testing.apply(&proxy, next) else proxy.remove(second);
            try t.expectEqual(2, proxy.sessions.count());
            try t.expectEqual(proxy.low, proxy.buffered_bytes);
        } else {
            for (flows[0..2], backs[0..2], filled, [_][]const u8{ "1234", "abcdefgh" }, 0..) |s, fd, count, data, i| {
                try t.expectEqual(count, linux.read(fd, &packet, packet.len));
                try t.expectEqual(1, linux.epoll_wait(proxy.epoll, &events, events.len, 0));
                try t.expectEqual(s.id + 1, events[0].data.u64);
                try ready(&proxy, s, true, &packet);
                try t.expectEqual(data.len, linux.read(fd, &packet, packet.len));
                try t.expectEqualStrings(data, packet[0..data.len]);
                if (i == 0) {
                    try t.expectEqual(8, proxy.buffered_bytes);
                    try t.expect(proxy.overloaded);
                    try t.expectEqual(0, first.front.events | first.back.events);
                }
            }
        }
        _ = Proxy.testing.waitTimeout(&proxy);
        try t.expect(!proxy.overloaded);
        try t.expectEqual(EP.IN, late.front.events);
        try t.expectEqual(EP.IN, late.back.events);
        const n = linux.epoll_wait(proxy.epoll, &events, events.len, 0);
        try errors.check(n);
        var resumed = false;
        for (events[0..n]) |ev| {
            if (ev.data.u64 == 1) resumed = true;
            if (ev.data.u64 == late.id) try ready(&proxy, late, false, &packet);
        }
        try t.expect(resumed);
        try t.expectEqual(5, linux.read(backs[2], &packet, packet.len));
        try t.expectEqualStrings("GET /", packet[0..5]);
        if (recovery == .drain) {
            try pump(&proxy, second, &packet, null);
            try t.expectEqual(1, linux.read(backs[1], &packet, packet.len));
            try t.expectEqual('!', packet[0]);
        }
        proxy.remove(first);
        try t.expectEqual(0, proxy.buffered_bytes);
    }
}

test "TCP sniffing stops at EOF, pressure or 16 KiB without consuming later bytes" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 1, "prefix",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,block"]}}
    );
    defer gen.release();
    for (std.enums.values(PrefixStop)) |reason|
        try t.checkAllAllocationFailures(t.allocator, checkPrefix, .{ gen, reason });
}

const PrefixStop = enum { eof, pressure, full };

fn checkPrefix(gpa: Allocator, gen: *Generation, reason: PrefixStop) !void {
    const t = std.testing;
    var net: network.Network = undefined;
    net.tcp = -1;
    var proxy = Proxy.init(t.io, gpa, &net, gen);
    proxy.limit = 1;
    defer Proxy.testing.clearSessions(&proxy, error.Stopped);
    var pair: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | flags, 0, &pair));
    defer _ = linux.close(pair[1]);
    var flow = std.mem.zeroes(abi.Flow);
    flow.version = 4;
    flow.protocol = linux.IPPROTO.TCP;
    const s = proxy.create(flow, pair[0], .{}) catch |err| {
        _ = linux.close(pair[0]);
        return err;
    };
    s.gen = gen.retain();
    s.sniffer = try gpa.create(session.Sniffing);
    s.sniffer.?.* = .{ .session = .{ .entries = &.{.{ .protocol = .http }}, .l4 = linux.IPPROTO.TCP, .port = 80, .deadline_ms = never } };
    var scratch: Datagram = undefined;
    const data = "GET /" ++ @as([sniff_prefix_limit - 4]u8, @splat('a'));
    for ([_][]const u8{ data[0..9000], data[9000..9001] }) |chunk| {
        try t.expectEqual(chunk.len, linux.write(pair[1], chunk.ptr, chunk.len));
        try ready(&proxy, s, false, &scratch);
    }
    if (reason == .pressure) {
        proxy.high = proxy.buffered_bytes;
        proxy.low = proxy.high / 2;
        proxy.updatePressure();
        Proxy.testing.refreshInterests(&proxy);
        try t.expectEqual(0, s.deadline);
    }
    const rest = if (reason == .eof) "" else data[9001..];
    if (reason == .eof) {
        try errors.check(linux.shutdown(pair[1], linux.SHUT.WR));
    } else {
        try t.expectEqual(rest.len, linux.write(pair[1], rest.ptr, rest.len));
    }
    try t.expectError(error.Blocked, ready(&proxy, s, false, &scratch));
    const up = &s.transport.tcp.up;
    try t.expectEqual(if (reason == .full) sniff_prefix_limit else @as(usize, 9001), up.end);
    try t.expectEqual(up.pending.len, proxy.buffered_bytes);
    try t.expect(s.sniffer == null);
    try t.expect(up.pending.len <= sniff_prefix_limit);
    try t.expectEqualSlices(u8, data[0..up.end], up.pending[0..up.end]);
    try t.expectEqual(9001 + rest.len - up.end, linux.read(pair[0], &scratch, scratch.len));
}

test "TCP pump drains simultaneous backpressure independently through epoll" {
    const t = std.testing;
    const fixtures = @import("proxy_test.zig");
    var proxy = Proxy.init(t.io, t.allocator, undefined, undefined);
    proxy.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
    defer _ = linux.close(proxy.epoll);
    const front = try fixtures.streamPair();
    defer for (front) |fd| {
        _ = linux.close(fd);
    };
    const back = try fixtures.streamPair();
    defer for (back) |fd| {
        _ = linux.close(fd);
    };
    for ([_]i32{ front[0], back[0] }) |fd|
        try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&@as(i32, 4096)));

    var s = fixtures.testSession(linux.IPPROTO.TCP, 443, 1);
    s.phase = .relay;
    s.front.fd = front[0];
    s.back.fd = back[0];
    const d = &s.transport.tcp;
    defer d.up.clear(&proxy);
    defer d.down.clear(&proxy);
    var packet: Datagram = undefined;
    var upload: Datagram = undefined;
    var download: [32 * 1024]u8 = undefined;
    for (&upload, 0..) |*byte, i| byte.* = @truncate(i);
    for (&download, 0..) |*byte, i| byte.* = @truncate(~i);
    try t.expectEqual(upload.len, linux.write(front[1], &upload, upload.len));
    try t.expectEqual(download.len, linux.write(back[1], &download, download.len));
    try ready(&proxy, &s, false, &packet);
    try t.expectEqual(0, s.rx_bytes);
    try ready(&proxy, &s, true, &packet);
    try t.expectEqual(EP.OUT, s.front.events);
    try t.expectEqual(EP.OUT, s.back.events);
    const stalled = s.rx_bytes;
    try t.expect(stalled > 0 and stalled < download.len);
    try t.expect(s.tx_bytes > 0 and s.tx_bytes < upload.len);

    for ([_]bool{ true, false }) |to_back| {
        const peer = if (to_back) back[1] else front[1];
        const expected: []const u8 = if (to_back) &upload else &download;
        var received: usize = 0;
        while (received < expected.len) {
            const n = linux.read(peer, &packet, packet.len);
            try errors.check(n);
            try t.expect(n > 0);
            try t.expectEqualSlices(u8, expected[received..][0..n], packet[0..n]);
            received += n;
            const sent = if (to_back) s.tx_bytes else s.rx_bytes;
            if (received < sent or received == expected.len) continue;
            var events: [1]linux.epoll_event = undefined;
            try t.expectEqual(1, linux.epoll_wait(proxy.epoll, &events, 1, 0));
            try t.expectEqual(if (to_back) s.id + 1 else s.id, events[0].data.u64);
            try t.expect(events[0].events & EP.OUT != 0);
            try ready(&proxy, &s, to_back, &packet);
        }
        if (to_back) {
            try t.expectEqual(upload.len, s.tx_bytes);
            try t.expectEqual(0, d.up.pending.len);
            try t.expectEqual(stalled, s.rx_bytes);
            try t.expectEqualSlices(u8, download[stalled..], d.down.pending);
            try t.expectEqual(EP.IN | EP.OUT, s.front.events);
            try t.expectEqual(0, s.back.events);
        }
    }
    try t.expectEqual(download.len, s.rx_bytes);
    try t.expectEqual(0, d.down.pending.len);
    try t.expectEqual(EP.IN, s.front.events);
    try t.expectEqual(EP.IN, s.back.events);
}

test "TCP flushes the sniff prefix before new data and expires half-close only after idle" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 1, "relay",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,direct"]}}
    );
    defer gen.release();
    var proxy: Proxy = .{
        .io = t.io,
        .gpa = t.allocator,
        .current = gen,
        .net = undefined,
        .limit = 1,
        .epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC)),
    };
    defer _ = linux.close(proxy.epoll);
    defer proxy.sessions.deinit(t.allocator);
    var front: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | flags, 0, &front));
    defer _ = linux.close(front[1]);
    var flow = std.mem.zeroes(abi.Flow);
    flow.version = 4;
    flow.protocol = linux.IPPROTO.TCP;
    const s = try proxy.create(flow, front[0], .{ .action = .proxy });
    defer if (proxy.sessions.count() != 0) proxy.remove(s);
    var back: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | flags, 0, &back));
    defer _ = linux.close(back[1]);
    s.back.fd = back[0];
    s.gen = gen.retain();
    var packet: Datagram = undefined;
    s.sniffer = try t.allocator.create(session.Sniffing);
    s.sniffer.?.* = .{ .session = .{ .entries = &.{.{ .protocol = .http }}, .l4 = linux.IPPROTO.TCP, .port = 80, .deadline_ms = never } };
    const prefix = "GET / HTTP/1.1\r\nHost: exa";
    for ([_][]const u8{ prefix[0..20], prefix[20..] }) |chunk| {
        try t.expectEqual(chunk.len, linux.write(front[1], chunk.ptr, chunk.len));
        try ready(&proxy, s, false, &packet);
        @memset(&packet, 0);
    }
    const up = &s.transport.tcp.up;
    try t.expect(up.pending.len > up.end);
    try t.expectEqualStrings(prefix, up.pending[0..up.end]);
    s.stopSniff(&proxy);
    const rest = "mple.org\r\n\r\n";
    try t.expectEqual(rest.len, linux.write(front[1], rest, rest.len));
    try streamReady(&proxy, s, &packet);
    try t.expectEqual(never, s.deadline);
    try t.expectEqual(prefix.len, s.tx_bytes);
    try t.expectEqual(0, s.transport.tcp.up.pending.len);
    try pump(&proxy, s, &packet, null);
    try t.expectEqual(prefix.len + rest.len, s.tx_bytes);
    try t.expectEqual(s.tx_bytes, linux.read(back[1], &packet, packet.len));
    try t.expectEqualStrings(prefix ++ rest, packet[0..s.tx_bytes]);
    try errors.check(linux.shutdown(front[1], linux.SHUT.WR));
    try pump(&proxy, s, &packet, null);
    try t.expect(s.deadline != never);
    try t.expectEqual(0, linux.read(back[1], &packet, packet.len));
    const near = proxy.now() + 1;
    proxy.schedule(s, near);
    try pump(&proxy, s, &packet, null);
    try t.expectEqual(near, s.deadline);
    try errors.check(linux.write(back[1], "x", 1));
    try pump(&proxy, s, &packet, null);
    var buf: [1]u8 = undefined;
    try t.expectEqual(1, linux.read(front[1], &buf, 1));
    try t.expectEqual(1, s.rx_bytes);
    Proxy.testing.expire(&proxy, near);
    try t.expectEqual(1, proxy.sessions.count());
    Proxy.testing.expire(&proxy, s.deadline);
    try t.expectEqual(0, proxy.sessions.count());
    try t.expectEqual(-1, Proxy.testing.waitTimeout(&proxy));
    try t.expectEqual(0, linux.read(front[1], &buf, 1));
}
