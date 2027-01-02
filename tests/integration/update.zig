const std = @import("std");
const engwiz = @import("engwiz");
const linux = std.os.linux;
const t = std.testing;
const it = @import("support.zig");
const network = engwiz.network;
const check = engwiz.errors.check;
const service = @import("daemon.zig");
const Stream = service.Stream;
const addr = service.addr;
const cwd = std.Io.Dir.cwd();
const dir = "/tmp/engwiz-update";
const config = dir ++ "/config.json";
const notify = dir ++ "/notify.sock";
const cache = dir ++ "/data/";
const primary = 0xc0a80902;
const loopback = 0x7f000001;

const settings =
    \\{"gateway":{"wan":["uplink"],"data_dir":"/tmp/engwiz-update/data",
    \\"geoip":{"path":"ip.dat","url":"http://127.0.0.1:18080/i","interval_sec":3600,"outbound":"direct","size_limit":256,"headers":{"X-Update":"i"}},
    \\"geosite":{"path":"site.dat","url":"http://127.0.0.1:18080/g","interval_sec":3600,"outbound":"direct","size_limit":256,"headers":{"X-Update":"g"}}},
    \\"outbounds":{"a":{"type":"socks5","server":"127.0.0.1","port":1080},"b":{"type":"socks5","server":"127.0.0.1","port":1081},"fetch":{"type":"socks5","server":"127.0.0.1","port":11080}},
    \\"sniffing":{"enable":true,"protocols":["http,8080"],"timeout_ms":5000},
    \\"rule_sets":{
    \\"names":{"type":"http","behavior":"domain","format":"mrs","path":"names.mrs","url":"http://rules.test/m","interval_sec":2,"outbound":"fetch","size_limit":96,"headers":{"X-Update":"m"}},
    \\"ports":{"type":"http","behavior":"classical","format":"yaml","path":"ports.yaml","url":"http://rules.test/y","interval_sec":3600,"outbound":"fetch","size_limit":256,"headers":{"X-Update":"y"}},
    \\"ips":{"type":"http","behavior":"ipcidr","format":"text","path":"ips.txt","url":"http://127.0.0.1:18080/t","interval_sec":3600,"outbound":"direct","size_limit":256,"headers":{"X-Update":"t"}}},
    \\"route":{"rules":["DST-PORT,444,block","RULE-SET,names,a","GEOSITE,TEST,a","DST-PORT,8080,b","RULE-SET,ports,b","RULE-SET,ips,b","GEOIP,TEST,a","MATCH,b"]}}
;

// mihomo convert-ruleset domain text: {m,s}.test, {n,s}.test, then the first set plus rule1..12.example.org.
const old =
    "\x28\xb5\x2f\xfd\x04\x00\x35\x01\x00\x34\x01\x4d\x52\x53\x01\x00" ++
    "\x02\xc0\x01\x72\xaa\x00\x07\x74\x73\x65\x74\x2e\x6d\x73\x07\x00" ++
    "\x60\x20\x18\x0c\x64\x59\x21\x50\x93\x00\x0b\xb9\x64\x4e\x0b\x8d" ++
    "\xdb\x7a\xe5";
const updated =
    "\x28\xb5\x2f\xfd\x04\x00\x35\x01\x00\x34\x01\x4d\x52\x53\x01\x00" ++
    "\x02\xc0\x01\x72\xaa\x00\x07\x74\x73\x65\x74\x2e\x6e\x73\x07\x00" ++
    "\x60\x20\x18\x0c\x64\x59\x21\x50\x93\x00\x0b\xb9\x64\x4e\x0b\x66" ++
    "\x5f\xf1\x85";
const oversized =
    "\x28\xb5\x2f\xfd\x04\x00\x5d\x03\x00\xe4\x04\x4d\x52\x53\x01\x00" ++
    "\x0e\x02\x00\x30\x01\xff\xd0\x00\x00\x00\x03\x55\x25\x00\x2a\xae" ++
    "\x95\x55\x54\x55\x00\x00\x00\x01\xff\xed\x55\x55\x00\x50\x67\x74" ++
    "\x72\x73\x6f\x65\x2e\x74\x65\x2e\x6c\x6d\x73\x70\x6d\x61\x78\x65" ++
    "\x2e\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\x31\x31\x65\x31\x65" ++
    "\x6c\x65\x6c\x75\x6c\x75\x72\x75\x72\x0c\x00\x60\x0f\x50\x06\x28" ++
    "\x63\xa0\x3c\x30\x0e\x5c\x7e\x60\x47\x65\x2e\xb8\x58\x93\x04\x0b" ++
    "\xb9\x64\x4e\x0b\x56\x4b\xd8\x21";

const files = [_]struct { id: u8, path: []const u8, data: []const u8 }{
    .{ .id = 'i', .path = cache ++ "ip.dat", .data = "\x0a\x10\x0a\x04TEST\x12\x08\x0a\x04\xc0\xa8\x09\x02\x10\x20" },
    .{ .id = 'g', .path = cache ++ "site.dat", .data = "\x0a\x12\x0a\x04TEST\x12\x0a\x08\x03\x12\x06z.test" },
    .{ .id = 'm', .path = cache ++ "names.mrs", .data = old },
    .{ .id = 'y', .path = cache ++ "ports.yaml", .data = "payload:\n  - 'DST-PORT,8081'\n" },
    .{ .id = 't', .path = cache ++ "ips.txt", .data = "192.168.9.3/32\n" },
};

const new_ip = "\x0a\x10\x0a\x04TEST\x12\x08\x0a\x04\xc0\xa8\x09\x04\x10\x20";

fn expectCache(io: std.Io, names: []const u8, geo: []const u8) !void {
    var buf: [257]u8 = undefined;
    for (files) |file| {
        const data = try cwd.readFile(io, file.path, &buf);
        try t.expectEqualSlices(u8, switch (file.id) {
            'm' => names,
            'i' => geo,
            else => file.data,
        }, data);
    }
}

const Origin = struct {
    http: i32,
    socks: it.Socks,

    fn request(self: Origin, id: u8) !i32 {
        const via_socks = id == 'm' or id == 'y';
        const listener = if (via_socks) self.socks.listener else self.http;
        var fds = [_]linux.pollfd{.{ .fd = listener, .events = linux.POLL.IN }};
        if (try std.posix.poll(&fds, 15000) == 0) return error.UpdateTimeout;
        const fd = if (via_socks) try self.socks.handshake("\x03\x0arules.test\x00\x50") else try it.accept(listener);
        errdefer _ = linux.close(fd);
        var buf: [1024]u8 = undefined;
        var n: usize = 0;
        while (!std.mem.endsWith(u8, buf[0..n], "\r\n\r\n")) {
            try it.readable(fd);
            const got = linux.read(fd, buf[n..].ptr, buf.len - n);
            try check(got);
            if (got == 0) return error.InvalidRequest;
            n += got;
        }
        try t.expect(std.mem.startsWith(u8, buf[0..n], "GET /" ++ [_]u8{id} ++ " HTTP/1.1\r\n"));
        try t.expect(std.mem.find(u8, buf[0..n], "\r\nX-Update: " ++ [_]u8{id} ++ "\r\n") != null);
        return fd;
    }

    fn reply(fd: i32, failure: bool, data: []const u8) !void {
        defer _ = linux.close(fd);
        var buf: [512]u8 = undefined;
        try it.writeBytes(fd, try std.mem.print(&buf, "HTTP/1.1 {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ if (failure) @as([]const u8, "500 Error") else "200 OK", data.len, data }));
    }

    fn cold(self: Origin) !void {
        for (files) |file| try reply(try self.request(file.id), false, file.data);
    }
};

fn domain(comptime name: []const u8, socks: it.Socks) !Stream {
    return Stream.proxy(addr(primary, 8080), socks, name, "GET / HTTP/1.1\r\nHost: " ++ name ++ "\r\n\r\n");
}

fn routes(a: it.Socks, b: it.Socks) !void {
    (try Stream.proxy(addr(primary, 8083), a, null, "GeoIP")).close();
    (try domain("z.test", a)).close();
    (try Stream.proxy(addr(primary, 8081), b, null, "classical")).close();
    (try Stream.proxy(addr(primary + 1, 8083), b, null, "ipcidr")).close();
}

fn refresh(daemon: service.Daemon, origin: Origin, a: it.Socks, b: it.Socks) !void {
    // The origin cannot finish the stale request until READY and the old routes work.
    const geo_request = try origin.request('i');
    try expectCache(daemon.io, old, files[0].data);
    try routes(a, b);
    const affected = try domain("m.test", a);
    defer affected.close();
    const stable = try domain("s.test", a);
    defer stable.close();
    (try domain("n.test", b)).close();
    try affected.exchange();
    try stable.exchange();

    const geo = try Stream.proxy(addr(primary, 8083), a, null, "changing GeoIP");
    defer geo.close();
    try daemon.expectRing(false);
    try cwd.writeFile(daemon.io, .{ .sub_path = config, .data = "{\"log_level\":\"trace\"," ++ settings[1..] });
    const start = try service.micros();
    try Origin.reply(geo_request, false, new_ip);
    var request = try origin.request('m');
    try Origin.reply(request, false, updated);
    try daemon.expectReload(start);
    try daemon.expectRing(true);
    const blocked = try it.dial(addr(primary, 444), linux.SOCK.DGRAM);
    defer _ = linux.close(blocked);
    try it.writeBytes(blocked, "local");
    try expectCache(daemon.io, updated, new_ip);
    try it.eof(geo.client);
    (try Stream.proxy(addr(primary, 8083), b, null, "removed GeoIP")).close();
    (try Stream.proxy(addr(primary + 2, 8083), a, null, "added GeoIP")).close();
    try it.eof(affected.server);
    try it.eof(affected.client);
    try stable.exchange();
    const moved = try domain("m.test", b);
    defer moved.close();
    const added = try domain("n.test", a);
    defer added.close();

    const mtime = (try cwd.statFile(daemon.io, cache ++ "names.mrs", .{})).mtime;
    request = try origin.request('m');
    try t.expect(std.Io.Timestamp.now(daemon.io, .real).toSeconds() >= mtime.toSeconds() + 2);
    // The next request is a barrier: the preceding failed attempt has finished.
    for ([_]struct { body: []const u8, http_error: bool = false }{
        .{ .body = "not a ruleset" },
        .{ .body = oversized },
        .{ .body = old, .http_error = true },
    }) |bad| {
        try Origin.reply(request, bad.http_error, bad.body);
        request = try origin.request('m');
        try expectCache(daemon.io, updated, new_ip);
        try stable.exchange();
        try moved.exchange();
        try added.exchange();
        (try domain("n.test", a)).close();
    }
    try cwd.writeFile(daemon.io, .{ .sub_path = config, .data = settings });
    const recovery = try service.micros();
    try Origin.reply(request, false, old);
    try daemon.expectReload(recovery);
    try daemon.expectRing(false);
    try expectCache(daemon.io, old, new_ip);
    try it.eof(moved.client);
    try it.eof(added.client);
    try stable.exchange();
    (try domain("m.test", a)).close();
    (try domain("n.test", b)).close();

    // Replacing a provider cancels even a response that never arrived.
    const stalled = try origin.request('m');
    defer _ = linux.close(stalled);
    var newer = settings.*;
    try t.expectEqual(1, std.mem.replace(u8, settings, "http://rules.test/m", "http://rules.test/n", &newer));
    try cwd.writeFile(daemon.io, .{ .sub_path = config, .data = &newer });
    const hup = try service.micros();
    try check(linux.kill(daemon.pid, .HUP));
    try daemon.expectReload(hup);
    try it.eof(stalled);
    try stable.exchange();
}

fn alias(io: std.Io) !void {
    for ([_][]const u8{ "192.168.9.3/24", "192.168.9.4/24" }) |ip|
        try it.ip(io, &.{ "ip", "addr", "add", ip, "dev", "client" });
}

pub fn run(init: std.process.Init) !void {
    const io = init.io;
    const peer = try it.topology(io, "uplink", "9");
    defer peer.deinit();
    try peer.withNetns(io, alias);
    const a = try it.Socks.init(addr(loopback, 1080), false);
    defer a.deinit();
    const b = try it.Socks.init(addr(loopback, 1081), false);
    defer b.deinit();

    try cwd.createDir(io, dir, .default_dir);
    try cwd.writeFile(io, .{ .sub_path = config, .data = settings });
    const fd = try service.notifySocket(notify);
    defer _ = linux.close(fd);
    const origin: Origin = .{ .http = try it.bound(addr(loopback, 18080), linux.SOCK.STREAM), .socks = try it.Socks.init(addr(loopback, 11080), false) };
    defer origin.socks.deinit();
    defer _ = linux.close(origin.http);

    // A blocked bootstrap must not delay shutdown until the HTTP deadline.
    {
        var child = try service.launch(init, config, notify);
        defer child.kill(io);
        const stalled = try origin.request('i');
        defer _ = linux.close(stalled);
        try check(linux.kill(child.id.?, .INT));
        try it.eof(stalled);
        try t.expect((try child.wait(io)).success());
        try t.expectError(error.FileNotFound, cwd.statFile(io, files[0].path, .{}));
    }

    for ([_]bool{ true, false }) |cold| {
        errdefer std.log.err("update: {s}", .{if (cold) "cold start" else "stale cache"});
        if (!cold) {
            for ([_][]const u8{ cache ++ "names.mrs", cache ++ "ip.dat" }) |path|
                try cwd.setTimestamps(io, path, .{ .modify_timestamp = .{ .new = .fromNanoseconds(0) } });
        }
        var child = try service.launch(init, config, notify);
        defer child.kill(io);
        const daemon: service.Daemon = .{ .io = io, .pid = child.id.?, .fd = fd, .config = config };
        const pidfd = try network.descriptor(linux.pidfd_open(daemon.pid, 0));
        defer _ = linux.close(pidfd);
        if (cold) try origin.cold() else try it.readable(fd);
        try daemon.expect("READY=1");
        if (cold) {
            try expectCache(io, old, files[0].data);
            try routes(a, b);
            (try domain("m.test", a)).close();

            // Hold the main loop in bootstrap while the old TCX program emits its last event.
            try daemon.reload("{\"log_level\":\"trace\"," ++ settings[1..]);
            try daemon.expectRing(true);
            try cwd.deleteFile(io, files[0].path);
            const start = try service.micros();
            try cwd.writeFile(io, .{ .sub_path = config, .data = settings });
            try check(linux.kill(daemon.pid, .HUP));
            try daemon.expectReloading(start);
            const pending = try origin.request('i');
            const udp = try it.dial(addr(primary + 2, 444), linux.SOCK.DGRAM);
            defer _ = linux.close(udp);
            try it.writeBytes(udp, "before switch");
            try Origin.reply(pending, false, files[0].data);
            try daemon.expect("READY=1");
            try daemon.expectRing(false);
        } else {
            try refresh(daemon, origin, a, b);
            try cwd.deleteFile(io, files[0].path);
            const hup = try service.micros();
            try check(linux.kill(daemon.pid, .HUP));
            try daemon.expectReloading(hup);
            const stalled = try origin.request('i');
            defer _ = linux.close(stalled);
            try daemon.stop(&child, pidfd);
            try it.eof(stalled);
            continue;
        }
        try daemon.stop(&child, pidfd);
    }
    std.log.info("HTTP/SOCKS5 updates: cold start, stale cache, automatic reload, TCP continuity and rollback passed", .{});
}
