const std = @import("std");
const linux = std.os.linux;
const check = @import("../errors.zig").check;
const abi = @import("../net/abi.zig");
const config = @import("../config/compile.zig");
const sniff = @import("../sniff/sniff.zig");
const session = @import("session.zig");
const Proxy = @import("proxy.zig");
const Generation = session.Generation;
const Session = session.Session;
const Queue = session.Queue;
const Datagram = session.Datagram;

pub fn testSession(l4: u8, port: u16, outbound: u32) Session {
    var flow = std.mem.zeroes(abi.Flow);
    flow.version = 4;
    flow.dst.bytes[0..4].* = .{ 203, 0, 113, 1 };
    flow.dport = std.mem.nativeToBig(u16, port);
    flow.protocol = l4;
    return .{
        .id = 4,
        .opened_ms = 0,
        .flow = flow,
        .transport = if (l4 == linux.IPPROTO.TCP) .{ .tcp = .{} } else .{ .udp = .{} },
        .intercepted = .{ .action = .proxy, .outbound = outbound },
    };
}

fn testGeneration(id: u64, text: []const u8) !*Generation {
    const gen = try Generation.load(std.testing.io, std.testing.allocator, id, "reload", text);
    errdefer gen.release();
    try gen.resolve(std.testing.io, gen.resolver, -1);
    return gen;
}

test "route logs distinguish sniffed host from SOCKS target and escape fields" {
    const gen = try testGeneration(1,
        \\{"gateway":{"lan":["lan"]},"outbounds":{"jp":{"type":"socks5","server":"127.0.0.1","port":1082}},"route":{"rules":["MATCH,jp"]}}
    );
    defer gen.release();
    var s = testSession(linux.IPPROTO.TCP, 443, 1);
    s.gen = gen;
    s.flow.src.bytes[0..4].* = .{ 192, 168, 1, 5 };
    s.flow.sport = std.mem.nativeToBig(u16, 51234);
    const flow = "tcp 192.168.1.5:51234 -> 203.0.113.1:443";
    var entry: Session.RouteLog = .{ .session = &s, .route = s.intercepted };
    defer s.clearIdentity(std.testing.allocator);
    try s.setHost(std.testing.allocator, "sni.test");
    s.name_source = .route_only;
    s.detected_protocol = .tls;
    try std.testing.expectFmt(flow ++ " host=sni.test via=sniff proto=tls target=203.0.113.1:443 out=jp peer=127.0.0.1:1082", "{f}", .{entry});
    s.name_source = .sniff;
    try std.testing.expectFmt(flow ++ " host=sni.test via=sniff proto=tls target=sni.test:443 out=jp peer=127.0.0.1:1082", "{f}", .{entry});
    s.detected_protocol = null;
    try s.setHost(std.testing.allocator, "dns\r.test");
    entry.route = .{};
    try std.testing.expectFmt(flow ++ " host=dns\\r.test via=dns direct", "{f}", .{entry});
    s.clearIdentity(std.testing.allocator);
    try s.setProcess(std.testing.allocator, .{ .bytes = @splat(0) });
    @memcpy(s.process_name.?.bytes[0..5], "curl\n");
    entry.route = .{ .action = .block };
    try std.testing.expectFmt(flow ++ " proc=curl\\n block", "{f}", .{entry});
}

test "full-cone logs use the current outbound and escape the local process" {
    const gen = try testGeneration(1,
        \\{"gateway":{"wan":["wan"]},"outbounds":{"jp":{"type":"socks5","server":"127.0.0.1","port":1082}},"route":{"rules":["MATCH,jp"]}}
    );
    defer gen.release();
    var s = testSession(linux.IPPROTO.UDP, 443, 0);
    s.flow.src.bytes[0..4].* = .{ 192, 168, 1, 5 };
    s.flow.sport = std.mem.nativeToBig(u16, 51234);
    const entry: Session.FullConeLog = .{ .session = &s, .gen = gen };
    const flow = "udp 192.168.1.5:51234 <- 203.0.113.1:443";
    try std.testing.expectFmt(flow ++ " via=fullcone direct", "{f}", .{entry});
    s.outbound = 1;
    defer s.clearIdentity(std.testing.allocator);
    try s.setProcess(std.testing.allocator, .{ .bytes = "game\n".* ++ @as([59]u8, @splat(0)) });
    try std.testing.expectFmt(flow ++ " proc=game\\n via=fullcone out=jp peer=127.0.0.1:1082", "{f}", .{entry});
}

test "reloading without a DNS entry retains only the original DNS identity" {
    const policy =
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"127.0.0.1","port":1080}},
        \\ "sniffing":{"enable":true,"protocols":["tls"],"skip":["DOMAIN,a.test"]},
        \\ "route":{"rules":["PROTOCOL,tls,block","DOMAIN,a.test,p","MATCH,direct"]}}
    ;
    const old = try testGeneration(1, policy);
    defer old.release();
    const next = try testGeneration(2, policy);
    defer next.release();
    var s = testSession(linux.IPPROTO.TCP, 443, 1);
    s.index = 1;
    defer s.clearIdentity(std.testing.allocator);
    try s.setHost(std.testing.allocator, "a.test");
    s.detected_protocol = .tls;
    s.outbound = 1;
    s.gen = old.retain();
    defer s.releaseGeneration();
    try s.revalidate(std.testing.allocator, next);
    try std.testing.expect(s.gen == next);

    // A destination override from a sniffer is not a DNS binding.
    s.name_source = .sniff;
    const last = try testGeneration(3,
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"127.0.0.1","port":1080}},
        \\ "route":{"rules":["DOMAIN,a.test,p","MATCH,direct"]}}
    );
    defer last.release();
    try std.testing.expectError(error.Blocked, s.revalidate(std.testing.allocator, last));
}

test "TCP reload compares resolved endpoints and both credentials, not outbound slots" {
    const t = std.testing;
    const prefix =
        \\{"gateway":{"wan":["eth"]},"outbounds":{
    ;
    const original =
        \\"p":{"type":"socks5","server":"127.0.0.1","port":1080,"username":"a","password":"b"}
    ;
    const end =
        \\},"route":{"rules":["MATCH,p"]}}
    ;
    const old = try testGeneration(1, prefix ++ original ++ end);
    defer old.release();
    const same = try testGeneration(2, prefix ++ "\"other\":{\"type\":\"socks5\",\"server\":\"::1\",\"port\":1080}," ++ original ++ end);
    defer same.release();
    var s = testSession(linux.IPPROTO.TCP, 443, 1);
    s.index = 1;
    s.gen = old.retain();
    s.outbound = 1;
    defer s.releaseGeneration();
    try s.revalidate(std.testing.allocator, same);
    try t.expectEqual(2, s.outbound);
    try t.expectEqual(1, old.refs.load(.monotonic));
    try t.expectEqual(2, same.refs.load(.monotonic));
    for ([_][]const u8{
        prefix ++ "\"p\":{\"type\":\"socks5\",\"server\":\"127.0.0.1\",\"port\":1081,\"username\":\"a\",\"password\":\"b\"}" ++ end,
        prefix ++ "\"p\":{\"type\":\"socks5\",\"server\":\"127.0.0.1\",\"port\":1080,\"username\":\"x\",\"password\":\"b\"}" ++ end,
        prefix ++ "\"p\":{\"type\":\"socks5\",\"server\":\"127.0.0.1\",\"port\":1080,\"username\":\"a\",\"password\":\"x\"}" ++ end,
        prefix ++ "\"p\":{\"type\":\"socks5\",\"server\":\"127.0.0.1\",\"port\":1080}" ++ end,
        prefix ++ "},\"route\":{\"rules\":[\"MATCH,direct\"]}}",
        prefix ++ "},\"route\":{\"rules\":[\"MATCH,block\"]}}",
    }) |text| {
        const changed = try testGeneration(3, text);
        defer changed.release();
        try t.expectError(error.Blocked, s.revalidate(std.testing.allocator, changed));
        try t.expectEqual(1, changed.refs.load(.monotonic));
    }
    for ([_]u8{ linux.IPPROTO.TCP, linux.IPPROTO.UDP }) |l4| {
        var queued = testSession(l4, 443, 1);
        try t.expectEqual(2, (try queued.prepare(&same.cfg, t.allocator, 1, null)).?.outbound);
    }
    var udp = testSession(linux.IPPROTO.UDP, 53, 1);
    udp.generation = old.id;
    for ([_]@TypeOf(udp.phase){ .relay, .blocked, .{ .handshake = undefined } }) |phase| {
        udp.phase = phase;
        const cached: abi.CachedRoute = .{ .route = udp.intercepted, .ifindex = 0, .seen_ns = 1 };
        try t.expect(udp.reusable(old, cached, null));
        try t.expect(!udp.reusable(same, cached, null));
    }
}

test "in-flight sniff keeps old regex and arena alive, then revalidates direct TCP" {
    const t = std.testing;
    const base =
        \\{"gateway":{"wan":["eth"]},"sniffing":{"enable":true,"protocols":["http"],"override_destination":false},
        \\"outbounds":{"p":{"type":"socks5","server":"127.0.0.1","port":1080}},
    ;
    var s = testSession(linux.IPPROTO.TCP, 80, 0);
    s.index = 1;
    const next = try testGeneration(2, base ++
        \\"route":{"rules":["PROTOCOL,http,direct","MATCH,p"]}}
    );
    defer next.release();
    {
        const old = try testGeneration(1, base ++
            \\"route":{"rules":["DOMAIN-REGEX,^old[.]test$,direct","MATCH,p"]}}
        );
        defer old.release();
        try t.expect(try s.prepare(&old.cfg, t.allocator, 0, null) == null);
        s.gen = old.retain();
    }
    defer s.releaseGeneration();
    var proxy = Proxy.init(t.io, t.allocator, undefined, undefined);
    defer s.stopSniff(&proxy);
    defer s.clearIdentity(t.allocator);
    const result = try s.sniffer.?.session.feed(t.allocator, 1, "GET / HTTP/1.1\r\nHost: old.test\r\n\r\n");
    try t.expectEqual(.direct, (try s.finishSniff(&s.gen.?.cfg, std.testing.allocator, result)).action);
    s.stopSniff(&proxy);
    try t.expectEqualStrings("old.test", s.name.?);
    try t.expect(s.target().domain == null);
    try s.revalidate(t.allocator, next);
    try t.expect(s.gen == next);
    const restricted = try testGeneration(3,
        \\{"gateway":{"wan":["eth"]},"sniffing":{"enable":true,"protocols":["http,81","tls,80"]},
        \\"route":{"rules":["PROTOCOL,http,block","PROTOCOL,tls,block","DOMAIN,old.test,block","MATCH,direct"]}}
    );
    defer restricted.release();
    try s.revalidate(std.testing.allocator, restricted);
    const changed = try testGeneration(4, base ++
        \\"route":{"rules":["DOMAIN,old.test,p","MATCH,direct"]}}
    );
    defer changed.release();
    try t.expectError(error.Blocked, s.revalidate(std.testing.allocator, changed));
}

test "unique DNS rechecks a cached proxy route before dialing" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "snapshot",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"p","port":1080},"q":{"type":"socks5","server":"q","port":1080}},
        \\ "route":{"rules":["DOMAIN,a.test,p","DOMAIN,b.test,q","MATCH,block"]}}
    );
    defer cfg.deinit();
    for ([_][]const u8{ "b.test", "blocked.test" }, [_]abi.Route{ .{ .action = .proxy, .outbound = 2 }, .{ .action = .block } }) |name, expected| {
        var s = testSession(linux.IPPROTO.TCP, 443, 1);
        try s.setHost(arena.allocator(), name);
        const projection: abi.Projection = .{ .bits = try cfg.policy.matchDomain(name) };
        try t.expectEqual(expected, (try s.prepare(&cfg, arena.allocator(), 0, projection)).?);
        try t.expectEqualStrings(name, s.target().domain.?);
    }
}

test "UDP-disabled proxy skips destination sniff but still allows protocol routing" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "udp",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"p","port":1080,"udp":false}},
        \\ "sniffing":{"enable":true,"protocols":["quic","stun,3478"]},
        \\ "route":{"rules":["PROTOCOL,stun,direct","MATCH,p"]}}
    );
    defer cfg.deinit();
    var fixed = testSession(linux.IPPROTO.UDP, 443, 1);
    try t.expectEqual(cfg.policy.fallback, try fixed.prepare(&cfg, t.failing_allocator, 0, null));
    var pending = testSession(linux.IPPROTO.UDP, 3478, 0);
    try t.expect(try pending.prepare(&cfg, arena.allocator(), 0, null) == null);
    try t.expectEqual(.direct, (try pending.finishSniff(&cfg, arena.allocator(), .{ .found = .{ .protocol = .stun, .domain = null } })).action);
}

test "unique DNS wins over SNI; disabling destination override still routes by SNI without DNS" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "routing",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"p","port":1080},"q":{"type":"socks5","server":"q","port":1080}},
        \\ "sniffing":{"enable":true,"override_destination":false,"protocols":["http","tls"]},
        \\ "route":{"rules":["PROTOCOL,http,block","DOMAIN,dns.test,p","DOMAIN,sni.test,q","MATCH,block"]}}
    );
    defer cfg.deinit();
    try t.expect(!cfg.settings.sniffing.override_destination);
    const tls: sniff.Result = .{ .found = .{ .protocol = .tls, .domain = "sni.test" } };
    var dns = testSession(linux.IPPROTO.TCP, 443, 0);
    try dns.setHost(arena.allocator(), "dns.test");
    try t.expect(try dns.prepare(&cfg, arena.allocator(), 0, null) == null);
    try t.expectEqual(1, (try dns.finishSniff(&cfg, arena.allocator(), tls)).outbound);
    try t.expectEqualStrings("dns.test", dns.target().domain.?);

    var unknown = testSession(linux.IPPROTO.TCP, 443, 0);
    const original = unknown.target().ip;
    try t.expect(try unknown.prepare(&cfg, arena.allocator(), 0, null) == null);
    try t.expectEqual(2, (try unknown.finishSniff(&cfg, arena.allocator(), tls)).outbound);
    try t.expect(unknown.target().domain == null);
    try t.expectEqual(original, unknown.target().ip);

    var projected = testSession(linux.IPPROTO.TCP, 443, 0);
    const projection: abi.Projection = .{ .bits = try cfg.policy.matchDomain("dns.test") };
    try t.expect(try projected.prepare(&cfg, arena.allocator(), 0, projection) == null);
    try t.expectEqual(1, (try projected.finishSniff(&cfg, arena.allocator(), .not_applicable)).outbound);
}

test "only eligible proxy flows sniff for the destination, never for a second route" {
    const t = std.testing;
    const tcp = linux.IPPROTO.TCP;
    const udp = linux.IPPROTO.UDP;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = try config.parse(t.allocator, &arena, t.io, "destination",
        \\{"gateway":{"wan":["wan"]},"outbounds":{"p":{"type":"socks5","server":"p","port":1080}},
        \\ "sniffing":{"enable":true,"protocols":["dtls","stun","ntp","bittorrent","tls,443,8888","http,80,8080","quic,443"],
        \\ "skip":["IP-CIDR,203.0.113.2/32"]},
        \\ "route":{"rules":["DST-PORT,8080,direct","DST-PORT,8888,block","MATCH,p"]}}
    );
    defer cfg.deinit();
    try t.expect(cfg.settings.sniffing.override_destination);
    for ([_]struct { u8, u16, u32, sniff.Protocol }{
        .{ tcp, 443, 1, .tls }, .{ tcp, 80, 0, .http }, .{ udp, 443, 1, .quic },
    }) |case| {
        var s = testSession(case[0], case[1], case[2]);
        try t.expect(try s.prepare(&cfg, a, 10, null) == null);
        try t.expectEqual(cfg.policy.fallback, s.phase.sniffing.?);
        const state = &s.sniffer.?.session;
        try t.expectEqual(3, state.entries.len);
        for (state.entries) |entry| {
            if (entry.accepts(case[0], case[1])) try t.expectEqual(case[3], entry.protocol);
        }
        const result = try state.feed(a, 40, "");
        try t.expect(result == .not_applicable);
        try t.expectEqual(cfg.policy.fallback, try s.finishSniff(&cfg, a, result));
        try t.expect(s.target().domain == null);
    }
    for ([_]struct { u8, u16, abi.Action }{
        .{ udp, 80, .proxy },    .{ tcp, 3478, .proxy }, .{ udp, 123, .proxy },
        .{ tcp, 8080, .direct }, .{ tcp, 8888, .block },
    }) |case| {
        var s = testSession(case[0], case[1], 0);
        try t.expectEqual(case[2], (try s.prepare(&cfg, a, 0, null)).?.action);
        try t.expect(s.sniffer == null);
    }
    var skipped = testSession(tcp, 443, 1);

    try t.expectEqual(cfg.policy.fallback, (try skipped.prepare(&cfg, a, 0, .{ .skip = 1 })).?);

    skipped.flow.dst.bytes[3] = 2;
    try t.expectEqual(cfg.policy.fallback, (try skipped.prepare(&cfg, a, 0, null)).?);
    var known = testSession(tcp, 443, 1);
    try known.setHost(a, "dns.test");
    try t.expectEqual(cfg.policy.fallback, (try known.prepare(&cfg, a, 0, null)).?);
}

test "multiple DNS names with one proxy action allow a new target but not a new route" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "projection",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"p","port":1080}},
        \\ "sniffing":{"enable":true,"protocols":["http"]},
        \\ "route":{"rules":["DOMAIN,a.test,p","DOMAIN,b.test,p","MATCH,block"]}}
    );
    defer cfg.deinit();
    var names: @import("../route/policy.zig").DomainSet = .{};
    for ([_][]const u8{ "a.test", "b.test" }) |name| names.add(&cfg.policy, try cfg.policy.domainHits(name));
    var s = testSession(linux.IPPROTO.TCP, 80, 0);
    const projection = names.projection(&cfg.policy);
    try t.expect(!projection.pending());
    try t.expect(try s.prepare(&cfg, arena.allocator(), 0, projection) == null);
    const result = try s.sniffer.?.session.feed(arena.allocator(), 1, "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
    try t.expectEqual(1, (try s.finishSniff(&cfg, arena.allocator(), result)).outbound);
    try t.expectEqualStrings("other.test", s.target().domain.?);
}

test "destination sniff requires both enable and override_destination" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    inline for (.{ "\"enable\":false,\"override_destination\":true", "\"enable\":true,\"override_destination\":false" }) |options| {
        var cfg = try config.parse(t.allocator, &arena, t.io, "disabled", "{\"gateway\":{\"lan\":[\"lan\"]},\"outbounds\":{\"p\":{\"type\":\"socks5\",\"server\":\"p\",\"port\":1080}}," ++
            "\"sniffing\":{" ++ options ++ ",\"protocols\":[\"tls\"]},\"route\":{\"rules\":[\"MATCH,p\"]}}");
        defer cfg.deinit();
        var s = testSession(linux.IPPROTO.TCP, 443, 1);
        try t.expectEqual(cfg.policy.fallback, (try s.prepare(&cfg, arena.allocator(), 0, null)).?);
        try t.expect(s.sniffer == null);
    }
}

pub fn streamPair() ![2]i32 {
    var pair: [2]i32 = undefined;
    try check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK, 0, &pair));
    errdefer for (pair) |fd| {
        _ = linux.close(fd);
    };
    for (pair) |fd|
        try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&@as(i32, 128 * 1024)));
    return pair;
}

test "TCP relay moves a full scratch buffer without allocating" {
    const t = std.testing;
    const pair = try streamPair();
    defer for (pair) |fd| {
        _ = linux.close(fd);
    };
    var proxy = Proxy.init(t.io, t.failing_allocator, undefined, undefined);
    var d: session.Duplex = .{};
    var sent: u64 = 0;
    var scratch: Datagram = undefined;
    const payload: Datagram = @splat(0x5a);
    try t.expectEqual(payload.len, linux.write(pair[1], &payload, payload.len));
    try t.expect(try d.up.move(&proxy, pair[0], pair[0], &scratch, &sent, null));
    try t.expectEqual(payload.len, sent);
    try t.expectEqual(0, d.up.pending.len);
    @memset(&scratch, 0);
    try t.expectEqual(payload.len, linux.read(pair[1], &scratch, scratch.len));
    try t.expectEqualSlices(u8, &payload, &scratch);
}

test "TCP relay owns only the unsent tail across partial writes and EAGAIN" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkBackpressure, .{});
}

fn checkBackpressure(gpa: std.mem.Allocator) !void {
    const t = std.testing;
    const pair = try streamPair();
    defer for (pair) |fd| {
        _ = linux.close(fd);
    };
    try std.posix.setsockopt(pair[0], linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&@as(i32, 4096)));
    var d: session.Duplex = .{};
    var proxy = Proxy.init(t.io, gpa, undefined, undefined);
    defer d.up.clear(&proxy);
    defer d.down.clear(&proxy);
    var sent: u64 = 0;
    var scratch: Datagram = undefined;
    var payload: Datagram = undefined;
    for (&payload, 0..) |*byte, i| byte.* = @truncate(i);
    try t.expectEqual(payload.len, linux.write(pair[1], &payload, payload.len));
    try t.expect(try d.up.move(&proxy, pair[0], pair[0], &scratch, &sent, null));
    try t.expect(sent > 0 and sent < payload.len);
    @memset(&scratch, 0);
    try t.expectEqualSlices(u8, payload[sent..], d.up.pending);
    try t.expectEqual(payload.len - sent, proxy.buffered_bytes);
    try t.expectEqual(0, d.up.events(&d.down));
    try t.expect(d.down.events(&d.up) & linux.EPOLL.OUT != 0);
    try t.expect(!try d.up.move(&proxy, pair[0], pair[0], &scratch, &sent, null));

    // The same full send buffer forces EAGAIN on a fresh read, not just a retry.
    try t.expectEqual(4, linux.write(pair[1], "next", 4));
    try check(linux.shutdown(pair[1], linux.SHUT.WR));
    var other: u64 = 0;
    try t.expect(try d.down.move(&proxy, pair[0], pair[0], &scratch, &other, null));
    try t.expectEqual(0, other);
    try t.expectEqualStrings("next", d.down.pending);
    d.down.clear(&proxy);

    var received: usize = 0;
    while (received < payload.len) {
        const n = linux.read(pair[1], &scratch, scratch.len);
        try check(n);
        try t.expect(n > 0);
        try t.expectEqualSlices(u8, payload[received..][0..n], scratch[0..n]);
        received += n;
        try t.expectEqual(received, sent);
        if (received < payload.len) try t.expect(try d.up.move(&proxy, pair[0], pair[0], &scratch, &sent, null));
    }
    try t.expectEqual(0, d.up.pending.len);
    try t.expectEqual(0, d.up.start);
    try t.expectEqual(0, proxy.buffered_bytes);
    try t.expectEqual(linux.EPOLL.IN, d.up.events(&d.down));
    try t.expectEqual(linux.EPOLL.IN, d.down.events(&d.up));
    try t.expect(try d.up.move(&proxy, pair[0], pair[0], &scratch, &sent, null));
    try t.expect(d.up.eof);
    try t.expectEqual(0, linux.read(pair[1], &scratch, scratch.len));
}

test "UDP queue rejects metadata and payload growth before allocation" {
    const t = std.testing;
    var proxy = Proxy.init(t.io, t.allocator, undefined, undefined);
    var q: Queue = .{};
    defer q.clear(&proxy);
    try t.expect(try q.append(&proxy, "first", true));
    const used = q.packets.capacity * @sizeOf([]u8) + "first".len;
    try t.expectEqual(used, proxy.buffered_bytes);
    proxy.high = used + 1;
    try t.expect(!try q.append(&proxy, "xx", true));
    while (q.packets.items.len < q.packets.capacity) try t.expect(try q.append(&proxy, "", true));
    try t.expect(!try q.append(&proxy, "", true));
    try t.expectEqual(used, proxy.buffered_bytes);
    try t.expectEqualStrings("first", q.packets.items[0]);
    q.clear(&proxy);
    try t.expectEqual(0, proxy.buffered_bytes);
}

test "pending UDP preserves the last packet across byte and count thresholds" {
    const t = std.testing;
    var proxy = Proxy.init(t.io, t.allocator, undefined, undefined);
    var q: Queue = .{};
    defer q.clear(&proxy);
    const payload: Datagram = @splat(7);
    try t.expect(try q.append(&proxy, payload[0 .. payload.len - 1], false));
    try t.expect(try q.append(&proxy, "last", false));
    try t.expect(!try q.append(&proxy, "overflow", true));
    try t.expectEqualStrings("last", q.packets.items[1]);
    q.clear(&proxy);

    for (0..8) |i| try t.expect(try q.append(&proxy, payload[0..i], false));
    try t.expect(!try q.append(&proxy, "", false));
    proxy.gpa = t.failing_allocator;
    try t.expectError(error.OutOfMemory, q.append(&proxy, "ninth", true));
    proxy.gpa = t.allocator;
    try t.expect(try q.append(&proxy, "ninth", true));
    for (q.packets.items[0..8], 0..) |packet, i| try t.expectEqual(i, packet.len);
    try t.expectEqualStrings("ninth", q.packets.items[8]);
    try t.expect(!try q.append(&proxy, "", false));
    for (9..64) |_| try t.expect(try q.append(&proxy, "", true));
    try t.expect(!try q.append(&proxy, "overflow", true));
    try t.expectEqual(28 + "ninth".len, q.bytes);
}
