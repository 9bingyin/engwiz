const std = @import("std");
const engwiz = @import("engwiz");
const linux = std.os.linux;
const t = std.testing;
const it = @import("support.zig");
const dnsAnswer = @import("dns.zig").dnsAnswer;
const service = @import("daemon.zig");
const Daemon = service.Daemon;
const Stream = service.Stream;
const addr = service.addr;
const network = engwiz.network;
const check = engwiz.errors.check;
const cwd = std.Io.Dir.cwd();
const config = "/tmp/engwiz-reload.json";
const geo = "/tmp/engwiz-reload.dat";
const site = "/tmp/engwiz-site.dat";
const notify = "/tmp/engwiz-reload.sock";

const dns =
    \\"dns":{"listen":["127.0.0.1:5353","[::1]:5353","127.0.0.1:53"],"upstream":"tcp+udp://127.0.0.1:5354","reject_qtypes":["HTTPS"]},
;
const outbounds =
    \\"outbounds":{"fixed":{"type":"socks5","server":"127.0.0.1","port":1080},"moving":{"type":"socks5","server":"127.0.0.1","port":1082}},
;
const gateway =
    \\{"gateway":{"wan":["uplink","extra"],"geoip":"engwiz-reload.dat","geosite":"engwiz-site.dat"},
;
const rules =
    \\"route":{"rules":["DST-PORT,8081,fixed","DST-PORT,8082,moving",
;
const initial =
    \\{"gateway":{"wan":["uplink"],"geoip":"engwiz-reload.dat","geosite":"engwiz-site.dat"},
    \\"outbounds":{"fixed":{"type":"socks5","server":"127.0.0.1","port":1080},"moving":{"type":"socks5","server":"127.0.0.1","port":1081}},
    \\"dns":{"listen":["127.0.0.1:5353"],"upstream":"tcp+udp://127.0.0.1:5354","reject_qtypes":["HTTPS"]},
++ rules ++
    \\"GEOSITE,TEST,moving","DST-PORT,8080,direct","GEOIP,TEST,fixed","MATCH,direct"]}}
;
const updated = gateway ++ outbounds ++ dns ++ rules ++
    \\"DOMAIN,y.test,direct","GEOSITE,TEST,moving","DST-PORT,8080,direct","GEOIP,TEST,fixed","MATCH,direct"]}}
;

const primary = 0xc0a80902;
const extra = 0xc0a80602;
const loopback = 0x7f000001;
const dst = addr(primary, 8080);

const Peer = struct {
    tcp: i32,
    udp: i32,
    geo_tcp: i32,

    fn open(self: *Peer) !void {
        self.tcp = try it.bound(addr(0, 8080), linux.SOCK.STREAM);
        errdefer _ = linux.close(self.tcp);
        self.udp = try it.bound(dst, linux.SOCK.DGRAM);
        errdefer _ = linux.close(self.udp);
        self.geo_tcp = try it.bound(addr(0, 8083), linux.SOCK.STREAM);
    }

    fn close(self: Peer) void {
        _ = linux.close(self.tcp);
        _ = linux.close(self.udp);
        _ = linux.close(self.geo_tcp);
    }
};

fn dnsAlive(fd: i32) !void {
    var query = it.dns_request.*;
    query[23] = 65;
    try it.writeBytes(fd, &query);
    query[4..6].* = .{ 0x81, 0x80 };
    try it.expectBytes(fd, &query);
}

fn rollback(daemon: Daemon, direct: Stream, fixed: Stream, moving: it.Socks) !void {
    const occupied = try it.bound(addr(loopback, 5355), linux.SOCK.STREAM);
    defer _ = linux.close(occupied);
    const tcp = try it.dnsClient(true);
    defer _ = linux.close(tcp);
    try dnsAlive(tcp);
    const block = "\"route\":{\"rules\":[\"MATCH,block\"]}}";
    for ([_][]const u8{
        "{",
        gateway ++ "\"route\":{\"rules\":[\"DST-PORT,65536,direct\",\"MATCH,block\"]}}",
        "{\"gateway\":{\"wan\":[\"uplink\"],\"link\":\"veth\"}," ++ block,
        gateway ++ "\"dns\":{\"listen\":[\"127.0.0.1:5355\"],\"upstream\":\"127.0.0.1:5354\"}," ++ block,
    }) |bad| {
        try daemon.reload(bad);
        try direct.exchange();
        try fixed.exchange();
        try dnsAlive(tcp);
        try dnsAnswer(false, 'y', .{ 192, 0, 2, 10 }, 60);
        const fresh = try Stream.proxy(addr(primary, 8082), moving, null, "rollback");
        defer fresh.close();
        try fresh.exchange();
    }
}

const process_base = gateway ++ outbounds ++ dns;
const http = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

fn processCases(daemon: Daemon, peer: Peer, fixed: it.Socks, moving: it.Socks) !void {
    try check(linux.prctl(@backingInt(linux.PR.SET_NAME), @intFromPtr("reload-worker"), 0, 0, 0));
    const before = try Stream.proxy(addr(primary, 8082), moving, null, "preexisting");
    defer before.close();
    try before.exchange();
    // The same connected socket predates the first PROCESS-NAME rule.
    const udp = try it.dial(dst, linux.SOCK.DGRAM);
    defer _ = linux.close(udp);
    try it.writeBytes(udp, "before");
    try it.expectBytes(peer.udp, "before");
    try daemon.reload(process_base ++
        \\"route":{"rules":["PROCESS-NAME,reload-worker,block","PROCESS-NAME,engwiz-integration,fixed","MATCH,moving"]}}
    );
    try it.eof(before.server);
    try it.eof(before.client);
    try it.writeBytes(udp, "after");
    const control = try fixed.handshake(null);
    defer _ = linux.close(control);
    const target = "\x01\xc0\xa8\x09\x02\x1f\x90";
    try fixed.datagram(udp, target, target, "after");
    (try Stream.proxy(dst, fixed, null, "tcp")).close();

    // Rebuilding the only flow on an unchanged endpoint must retain its control socket.
    try daemon.reload(gateway ++
        \\"outbounds":{"moving":{"type":"socks5","server":"127.0.0.1","port":1082},"fixed":{"type":"socks5","server":"127.0.0.1","port":1080}},
        \\"route":{"rules":["PROCESS-NAME,engwiz-integration,fixed","MATCH,block"]}}
    );
    try it.writeBytes(udp, "same");
    try fixed.datagram(udp, target, target, "same");
    var unchanged = [_]linux.pollfd{
        .{ .fd = control, .events = linux.POLL.IN },
        .{ .fd = fixed.listener, .events = linux.POLL.IN },
    };
    try t.expect(try std.posix.poll(&unchanged, 0) == 0);

    // Same numeric slot, different endpoint, then the same slot with UDP disabled/enabled.
    const reordered = gateway ++
        \\"outbounds":{"moving":{"type":"socks5","server":"127.0.0.1","port":1082},"fixed":{"type":"socks5","server":"127.0.0.1","port":1080}},
        \\"route":{"rules":["PROCESS-NAME,engwiz-integration,moving","MATCH,block"]}}
    ;
    try daemon.reload(reordered);
    try it.writeBytes(udp, "reordered");
    try it.eof(control);
    const switched = try moving.handshake(null);
    defer _ = linux.close(switched);
    try moving.datagram(udp, target, target, "reordered");
    try daemon.reload(gateway ++
        \\"outbounds":{"moving":{"type":"socks5","server":"127.0.0.1","port":1082,"udp":false}},"route":{"rules":["MATCH,moving"]}}
    );
    try it.writeBytes(udp, "denied");
    try it.eof(switched);
    try daemon.reload(reordered);
    try it.writeBytes(udp, "enabled");
    const enabled = try moving.handshake(null);
    defer _ = linux.close(enabled);
    try moving.datagram(udp, target, target, "enabled");

    const sniff = process_base ++ "\"sniffing\":{\"enable\":true,\"protocols\":[\"http,8080\"],\"timeout_ms\":5000";
    try daemon.reload(sniff ++
        \\},"route":{"rules":["PROCESS-NAME,engwiz-integration,direct","DOMAIN,a.test,fixed","PROTOCOL,http,block","MATCH,block"]}}
    );
    // The real listener must accept before any client bytes are available.
    const direct = try Stream.direct(dst, peer.tcp);
    defer direct.close();
    try direct.exchange();
    try it.writeBytes(udp, "direct");
    try it.expectBytes(peer.udp, "direct");
    try daemon.reload(process_base ++
        \\"route":{"rules":["PROCESS-NAME,engwiz-integration,block","MATCH,fixed"]}}
    );
    try it.writeBytes(udp, "blocked");
    var fds = [_]linux.pollfd{
        .{ .fd = peer.udp, .events = linux.POLL.IN },
        .{ .fd = fixed.listener, .events = linux.POLL.IN },
        .{ .fd = fixed.relay, .events = linux.POLL.IN },
    };
    try t.expect(try std.posix.poll(&fds, 500) == 0);

    try direct.exchange();
    const route =
        \\},"route":{"rules":["DOMAIN,a.test,moving","PROCESS-NAME,engwiz-integration,fixed","MATCH,block"]}}
    ;
    try daemon.reload(sniff ++ route);
    (try Stream.proxy(dst, moving, "a.test", http)).close();
    (try Stream.proxy(dst, fixed, "b.test", "GET / HTTP/1.1\r\nHost: b.test\r\n\r\n")).close();
    try daemon.reload(sniff ++
        \\,"skip":["PROCESS-NAME,engwiz-integration"]
    ++ route);
    const kept = try Stream.proxy(dst, fixed, null, http);
    defer kept.close();
    const shared =
        \\{"gateway":{"lan":["uplink","extra"],"wan":["uplink"]},
    ++ outbounds;
    try daemon.reload(shared ++ "\"route\":{\"rules\":[\"MATCH,fixed\"]}}");
    try kept.exchange();
    try daemon.reload(shared ++ "\"route\":{\"rules\":[\"DST-PORT,8080,direct\",\"MATCH,fixed\"]}}");
    try it.eof(kept.server);
    try it.eof(kept.client);
    try direct.exchange();

    // A sniffed direct stream still needs the relay after usesProxy() turns false.
    try daemon.reload(sniff ++
        \\},"route":{"rules":["DOMAIN,a.test,direct","MATCH,fixed"]}}
    );
    const client = try it.dial(dst, linux.SOCK.STREAM);
    defer _ = linux.close(client);
    try it.writeBytes(client, http);
    const upstream = try it.accept(peer.tcp);
    defer _ = linux.close(upstream);
    try it.expectBytes(upstream, http);
    const relayed: Stream = .{ .client = client, .server = upstream };
    try daemon.reload(gateway ++ "\"route\":{\"rules\":[\"MATCH,direct\"]}}");
    try relayed.exchange();
    try daemon.reload(gateway ++ "\"route\":{\"rules\":[\"MATCH,block\"]}}");
    try it.eof(upstream);
    try it.eof(client);
    try direct.exchange();

    // Drop both WAN hooks and DNS, drain the proxy, then restore them.
    try daemon.reload(
        \\{"gateway":{"lan":["uplink"]},"route":{"rules":["MATCH,block"]}}
    );
    (try Stream.direct(dst, peer.tcp)).close();
    try daemon.reload(process_base ++ "\"route\":{\"rules\":[\"MATCH,fixed\"]}}");
    (try Stream.proxy(dst, fixed, null, "reactivated")).close();
    try dnsAnswer(false, 'z', .{ 192, 0, 2, 11 }, 60);

    // The VM's only system resolver is the daemon's own UDP listener.
    try daemon.reload(process_base ++ "\"route\":{\"rules\":[\"MATCH,fixed\"]}}");
    const listener = try it.bound(addr(loopback, 5354), linux.SOCK.DGRAM);
    defer _ = linux.close(listener);
    try fixed.namedRelay(dst, &.{listener});
}

fn worker(daemon: Daemon, peer: Peer, fixed: it.Socks, moving: it.Socks, result: *anyerror!void) void {
    result.* = processCases(daemon, peer, fixed, moving);
}

fn reuseIndex(daemon: Daemon, fixed: it.Socks) !void {
    var buf: [10]u8 = undefined;
    const index = try std.mem.print(&buf, "{d}", .{@import("c").if_nametoindex("extra")});
    try it.ip(daemon.io, &.{ "ip", "link", "del", "extra" });
    try it.ip(daemon.io, &.{ "ip", "link", "add", "extra", "index", index, "type", "dummy" });
    try it.ip(daemon.io, &.{ "ip", "link", "set", "extra", "up" });
    try it.ip(daemon.io, &.{ "ip", "addr", "add", "192.168.6.1/24", "dev", "extra" });
    try it.ip(daemon.io, &.{ "ip", "neigh", "add", "192.168.6.2", "lladdr", "02:00:00:00:06:02", "dev", "extra" });
    try daemon.reload(gateway ++ outbounds ++ "\"route\":{\"rules\":[\"MATCH,fixed\"]}}");
    (try Stream.proxy(addr(extra, 8080), fixed, null, "recreated")).close();
}

fn reuseTuple(daemon: Daemon, peer: Peer, fixed: ?it.Socks) !void {
    const block = "\"route\":{\"rules\":[\"MATCH,block\"]}}";
    const src = if (fixed) |socks| blk: {
        const old = try Stream.proxy(dst, socks, null, "reuse");
        defer old.close();
        try check(linux.shutdown(old.server, linux.SHUT.WR));
        try it.eof(old.client);
        break :blk try it.source(old.client, linux.sockaddr.in);
    } else blk: {
        try daemon.reload(gateway ++ block);
        const fd = try it.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.NONBLOCK);
        defer _ = linux.close(fd);
        try t.expectError(error.EINPROGRESS, check(linux.connect(fd, &dst, @sizeOf(@TypeOf(dst)))));
        break :blk try it.source(fd, linux.sockaddr.in);
    };
    try daemon.reload("{\"gateway\":{\"wan\":[\"extra\"]}," ++ block);
    const client = try it.socket(linux.AF.INET, linux.SOCK.STREAM);
    defer _ = linux.close(client);
    try check(linux.bind(client, @ptrCast(&src), @sizeOf(@TypeOf(src))));
    try check(linux.connect(client, &dst, @sizeOf(@TypeOf(dst))));
    const stream: Stream = .{ .client = client, .server = try it.accept(peer.tcp) };
    defer _ = linux.close(stream.server);
    try stream.exchange();
    try daemon.reload(gateway ++ block);
    try stream.exchange();
}

pub fn run(init: std.process.Init) !void {
    const io = init.io;
    const first = try it.topology(io, "uplink", "9");
    defer first.deinit();
    const second = try it.topology(io, "extra", "6");
    defer second.deinit();
    const Alias = struct {
        fn add(ctx: std.Io) !void {
            try it.ip(ctx, &.{ "ip", "addr", "add", "192.168.9.3/24", "dev", "client" });
        }
    };
    try first.withNetns(io, Alias.add);
    var peer: Peer = undefined;
    try first.withNetns(&peer, Peer.open);
    defer peer.close();
    const fixed = try it.Socks.init(addr(loopback, 1080), false);
    defer fixed.deinit();
    const old = try it.Socks.init(addr(loopback, 1081), false);
    defer old.deinit();
    const moving = try it.Socks.init(addr(loopback, 1082), false);
    defer moving.deinit();

    const fd = try service.notifySocket(notify);
    defer _ = linux.close(fd);
    // GeoIPList with one TEST group and a single IPv4 /32.
    const group = "\x0a\x10\x0a\x04TEST\x12\x08\x0a\x04\xc0\xa8";
    try cwd.writeFile(io, .{ .sub_path = geo, .data = group ++ "\x09\x02\x10\x20" });
    const group_site = "\x0a\x12\x0a\x04TEST\x12\x0a\x08\x03\x12\x06";
    try cwd.writeFile(io, .{ .sub_path = site, .data = group_site ++ "z.test" });
    try cwd.writeFile(io, .{ .sub_path = config, .data = initial });
    var child = try service.launch(init, config, notify);
    defer child.kill(io);
    const daemon: Daemon = .{ .io = io, .pid = child.id.?, .fd = fd, .config = config };
    const pidfd = try network.descriptor(linux.pidfd_open(daemon.pid, 0));
    defer _ = linux.close(pidfd);
    try daemon.expect("READY=1");

    const direct = try Stream.direct(dst, peer.tcp);
    defer direct.close();
    try direct.exchange();
    const stable = try Stream.proxy(addr(primary, 8081), fixed, null, "stable");
    defer stable.close();
    const affected = try Stream.proxy(addr(primary, 8082), old, null, "affected");
    defer affected.close();
    (try Stream.proxy(addr(primary, 8083), fixed, null, "geo")).close();
    const cached = addr(0xc0a80903, 8080);
    try dnsAnswer(false, 'x', @bitCast(cached.addr), 120);
    (try Stream.direct(cached, peer.tcp)).close();
    try cwd.writeFile(io, .{ .sub_path = geo, .data = group ++ "\x06\x02\x10\x20" });
    // Change GeoSite membership without refreshing the cached DNS entry.
    try cwd.writeFile(io, .{ .sub_path = site, .data = group_site ++ "x.test" });
    // Leave CONNECT in flight, with the old outbound still waiting for REP.
    const pending = try it.dial(addr(primary, 8082), linux.SOCK.STREAM);
    defer _ = linux.close(pending);
    const handshake = try old.request("\x01\xc0\xa8\x09\x02\x1f\x92");
    defer _ = linux.close(handshake);
    try daemon.reload(updated);
    try it.writeBytes(handshake, "\x05\x00\x00\x01\x7f\x00\x00\x01\x04\x38");
    try it.eof(handshake);
    try it.eof(pending);
    try direct.exchange();
    try stable.exchange();
    try it.eof(affected.server);
    try it.eof(affected.client);
    (try Stream.proxy(addr(primary, 8082), moving, null, "changed")).close();
    (try Stream.direct(addr(primary, 8083), peer.geo_tcp)).close();
    (try Stream.proxy(addr(extra, 8083), fixed, null, "new WAN and GeoIP")).close();
    const by_domain = try Stream.proxy(cached, moving, "x.test", "cached");
    defer by_domain.close();
    try dnsAnswer(false, 'y', .{ 192, 0, 2, 10 }, 60);
    try dnsAnswer(true, 'y', .{ 192, 0, 2, 10 }, 60);
    try rollback(daemon, direct, stable, moving);
    // A second name and then expiry must not discard this stream's DNS identity.
    try dnsAnswer(false, 'y', @bitCast(cached.addr), 60);
    try daemon.reload(updated);
    try by_domain.exchange();
    try dnsAnswer(false, 'y', @bitCast(cached.addr), 0);
    try dnsAnswer(false, 'x', @bitCast(cached.addr), 0);
    try daemon.reload(updated);
    (try Stream.direct(cached, peer.tcp)).close();
    try by_domain.exchange();
    // A new unique mapping still takes precedence over the retained name.
    try dnsAnswer(false, 'y', @bitCast(cached.addr), 60);
    try daemon.reload(updated);
    try it.eof(by_domain.server);
    try it.eof(by_domain.client);

    var result: anyerror!void = undefined;
    const thread = try std.Thread.spawn(.{}, worker, .{ daemon, peer, fixed, moving, &result });
    thread.join();
    try result;
    try reuseTuple(daemon, peer, fixed);
    try reuseTuple(daemon, peer, null);
    try reuseIndex(daemon, fixed);
    try daemon.stop(&child, pidfd);
    std.log.info("SIGHUP: lifecycle, LAN/WAN, GeoIP/GeoSite, DNS projection, TCP continuity, rollback and PROCESS-NAME passed", .{});
}
