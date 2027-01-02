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
    try hijack(init);
}

const service = @import("daemon.zig");
const v4 = service.addr;
const origin = v4(0xc0a80902, 53);
const specific = v4(0xc0a80902, 5355);
const resolver_ip = 0xc0a80803;

const base =
    \\{"gateway":{"lan":["dns-lan","dns-wan"]},"outbounds":{"edge":{"type":"socks5","server":"127.0.0.1","port":1080}},
    \\ "route":{"rules":["DST-PORT,444,block","DOMAIN,a.test,edge","MATCH,direct"]},
    \\ "dns":{"listen":["192.168.8.1:5353"],"upstream":"resolver.test:5354"
;
const wan_only =
    \\{"gateway":{"wan":["dns-wan"]},"route":{"rules":["MATCH,direct"]}}
;
const plain = base ++ "}}";
const split = base ++
    \\,"hijack":["any:53","tcp://192.168.9.2:5355"]}}
;
const combined = base ++
    \\,"hijack":["tcp+udp://any:53"],"cache_size":8}}
;

fn level(comptime config: []const u8, comptime name: []const u8) []const u8 {
    return "{\"log_level\":\"" ++ name ++ "\"," ++ config[1..];
}

fn sendDrops() !void {
    const udp = try it.dial(v4(0xc0a80902, 444), linux.SOCK.DGRAM);
    defer _ = linux.close(udp);
    try it.writeBytes(udp, "blocked");
    try it.writeBytes(udp, "same flow");

    // IPPROTO_RAW supplies the IPv4 checksum. MF is set; only the UDP header is present.
    const raw = try network.descriptor(linux.socket(linux.AF.INET, linux.SOCK.RAW | linux.SOCK.CLOEXEC, linux.IPPROTO.RAW));
    defer _ = linux.close(raw);
    const fragment = [_]u8{
        0x45, 0,   0, 28, 0,   1,   0x20, 0, 64,   17, 0, 0,
        192,  168, 8, 2,  192, 168, 9,    2, 0x80, 1,  0, 53,
        0,    16,  0, 0,
    };
    const n = linux.sendto(raw, &fragment, fragment.len, 0, @ptrCast(&origin), @sizeOf(linux.sockaddr.in));
    try check(n);
    try std.testing.expectEqual(fragment.len, n);

    var syn = [_]u8{
        0x45, 0,   0, 40, 0,   0,   0, 0, 64,   6, 0, 0,
        192,  168, 8, 2,  192, 168, 9, 2, 0x80, 2, 1, 188,
        0,    0,   0, 0,  0,   0,   0, 0, 0x50, 2, 0, 0,
        0,    0,   0, 0,
    };
    for ([_]u8{ 1, 1, 2 }) |seq| {
        syn[27] = seq;
        const sent = linux.sendto(raw, &syn, syn.len, 0, @ptrCast(&origin), @sizeOf(linux.sockaddr.in));
        try check(sent);
        try std.testing.expectEqual(syn.len, sent);
    }
}

const Origin = struct {
    io: std.Io,
    udp: i32 = -1,
    tcp: i32 = -1,
    other: i32 = -1,
    specific_udp: i32 = -1,

    fn open(self: *Origin) !void {
        try it.ip(self.io, &.{ "ip", "addr", "add", "192.168.9.3/24", "dev", "client" });
        self.udp = try it.bound(origin, linux.SOCK.DGRAM);
        errdefer _ = linux.close(self.udp);
        self.tcp = try it.bound(origin, linux.SOCK.STREAM);
        errdefer _ = linux.close(self.tcp);
        self.other = try it.bound(v4(0, 5355), linux.SOCK.STREAM);
        errdefer _ = linux.close(self.other);
        self.specific_udp = try it.bound(specific, linux.SOCK.DGRAM);
    }

    fn direct(dst: linux.sockaddr.in, server: i32, src: u32) !void {
        const fd = try it.bound(v4(src, 0), linux.SOCK.DGRAM);
        defer _ = linux.close(fd);
        try check(linux.connect(fd, &dst, @sizeOf(linux.sockaddr.in)));
        try it.writeBytes(fd, dns_request[2..]);
        var peer: linux.sockaddr.in = undefined;
        try it.dnsRead(server, false, dns_request[2..], &peer);
        try std.testing.expectEqual(be(u32, src), peer.addr);
        try std.testing.expectEqual((try it.source(fd, linux.sockaddr.in)).port, peer.port);
    }
};

const cache_ttl = 4;
const positive = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00" ++ [_]u8{cache_ttl} ++ "\x00\x04\xc0\x00\x02\x65";
// NXDOMAIN: the SOA's MINIMUM, not its 60-second RR TTL, limits negative caching.
const negative = "\xc0\x0e\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x18\xc0\x0e\xc0\x0e" ++
    @as([19]u8, @splat(0)) ++ [_]u8{cache_ttl};

fn question(name: u8) [dns_request.len]u8 {
    var q = dns_request.*;
    q[15] = name;
    return q;
}

fn wireAnswer(comptime name: u8, comptime nx: bool) [dns_request.len + (if (nx) negative.len else positive.len)]u8 {
    var q = question(name);
    q[4..6].* = .{ 0x81, if (nx) 0x83 else 0x80 };
    q[if (nx) 11 else 9] = 1;
    const rr = if (nx) negative else positive;
    q[1] += rr.len;
    return q ++ rr.*;
}

fn forward(upstream: i32, dst: linux.sockaddr.in, tcp: bool, comptime name: u8, comptime nx: bool) !void {
    const q = question(name);
    const reply = wireAnswer(name, nx);
    const start: usize = if (tcp) 0 else 2;
    try exchange(upstream, dst, tcp, q[start..], reply[start..]);
}

fn exchange(upstream: i32, dst: linux.sockaddr.in, tcp: bool, request: []const u8, reply: []const u8) !void {
    const fd = try it.dial(dst, if (tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM);
    defer _ = linux.close(fd);
    try it.writeBytes(fd, request);
    const prefix: usize = if (tcp) 2 else 0;
    var peer: linux.sockaddr.in = undefined;
    try it.dnsRead(upstream, false, request[prefix..], &peer);
    const body = reply[prefix..];
    const sent = linux.sendto(upstream, body.ptr, body.len, 0, @ptrCast(&peer), @sizeOf(linux.sockaddr.in));
    try check(sent);
    try std.testing.expectEqual(body.len, sent);
    try it.dnsRead(fd, tcp, reply, null);
}

fn cached(upstream: i32, comptime name: u8, comptime nx: bool) !void {
    const fd = try it.dial(v4(0xc0a80801, 5353), linux.SOCK.DGRAM);
    defer _ = linux.close(fd);
    var q = question(name);
    q[3] += 1;
    try it.writeBytes(fd, q[2..]);
    var fds = [_]linux.pollfd{
        .{ .fd = upstream, .events = linux.POLL.IN },
        .{ .fd = fd, .events = linux.POLL.IN },
    };
    try expect(try std.posix.poll(&fds, 3000) == 1 and fds[0].revents == 0);
    var expected = wireAnswer(name, nx);
    expected[3] = q[3];
    var buf: [512]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    try check(n);
    try std.testing.expectEqual(expected.len - 2, n);
    const ttl = dns_request.len - 2 + 6;
    const remaining = std.mem.readInt(u32, buf[ttl..][0..4], .big);
    const original = std.mem.readInt(u32, expected[ttl + 2 ..][0..4], .big);
    try expect(remaining < original and original - remaining < cache_ttl);
    @memcpy(expected[ttl + 2 ..][0..4], buf[ttl..][0..4]);
    try std.testing.expectEqualSlices(u8, expected[2..], buf[0..n]);
}

const Hijack = struct {
    daemon: service.Daemon,
    peer: Origin,
    other_lan: network.Namespace,
    socks: it.Socks,
    stderr: std.Io.File,
    trace_start: u64 = 0,
    info_start: u64 = 0,

    fn secondLan(upstream: i32) !void {
        try forward(upstream, v4(0xc0000201, 53), false, 'd', false);
    }

    fn probe(self: Hijack, upstream: i32, comptime last: u8) !void {
        try sendDrops();
        var reply = wireAnswer('a', false);
        reply[reply.len - 1] = last;
        try exchange(upstream, origin, false, dns_request[2..], reply[2..]);
        (try service.Stream.proxy(v4(0xc0000200 + @as(u32, last), 443), self.socks, "a.test", "domain")).close();
    }

    fn warn(self: *Hijack) !void {
        const upstream = try it.bound(v4(resolver_ip, 5354), linux.SOCK.DGRAM);
        defer _ = linux.close(upstream);
        try self.probe(upstream, 102);
        try self.daemon.reload(level(split, "trace"));
        try self.daemon.expectRing(false);
        try self.daemon.reload("{");
        try self.daemon.reload(wan_only);
        try self.probe(upstream, 101);
    }

    fn run(self: *Hijack) !void {
        const io = self.daemon.io;
        try it.ip(io, &.{ "ip", "addr", "add", "192.168.8.3/24", "dev", "client" });
        const upstream = try it.bound(v4(resolver_ip, 5354), linux.SOCK.DGRAM);
        defer _ = linux.close(upstream);
        const client_ip = 0xc0a80802;
        try Origin.direct(origin, self.peer.udp, client_ip);
        try self.daemon.reload(level(split, "info"));
        try self.daemon.expectRing(false);
        self.trace_start = try self.stderr.length(io);
        try self.daemon.reload(
            \\{"log_level":"trace","gateway":{"lan":["dns-lan","dns-wan"]},
            \\ "outbounds":{"edge":{"type":"socks5","server":"127.0.0.1","port":1080}},
            \\ "sniffing":{"enable":true,"protocols":["tls,443"],"timeout_ms":300,"skip":["IP-CIDR,192.168.9.3/32"]},
            \\ "route":{"rules":["DST-PORT,5355,block","MATCH,edge"]}}
        );
        const active = try it.bound(v4(client_ip, 15001), linux.SOCK.DGRAM);
        defer _ = linux.close(active);
        try check(linux.connect(active, &specific, @sizeOf(linux.sockaddr.in)));
        try it.writeBytes(active, "blocked");
        (try service.Stream.proxy(v4(0xc0a80903, 443), self.socks, null, "skip")).close();
        (try service.Stream.proxy(v4(0xc0a80903, 80), self.socks, null, "other port")).close();
        (try service.Stream.proxy(v4(0xc0a80902, 443), self.socks, null, "not TLS")).close();
        (try service.Stream.proxy(v4(0xc0a80902, 443), self.socks, null, "\x16")).close();
        try self.daemon.reload(level(split, "trace"));
        try it.writeBytes(active, "direct");
        try it.expectBytes(self.peer.specific_udp, "direct");
        try self.daemon.expectRing(true);
        try self.probe(upstream, 101);
        try Origin.direct(origin, self.peer.udp, resolver_ip);
        try Origin.direct(specific, self.peer.specific_udp, client_ip);
        (try service.Stream.direct(origin, self.peer.tcp)).close();
        (try service.Stream.direct(v4(0xc0a80903, 5355), self.peer.other)).close();
        try forward(upstream, specific, true, 'b', false);

        try self.daemon.reload(level(combined, "trace"));
        try self.other_lan.withNetns(upstream, secondLan);
        try forward(upstream, origin, false, 'c', false);
        try forward(upstream, origin, true, 'n', true);
        const expiry = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .boot, .raw = .fromSeconds(cache_ttl) });
        {
            const udp = try it.dial(origin, linux.SOCK.DGRAM);
            defer _ = linux.close(udp);
            const tcp = try it.dial(origin, linux.SOCK.STREAM);
            defer _ = linux.close(tcp);
            try it.writeBytes(udp, "not DNS");
            try it.writeBytes(tcp, "\x00\x07not DNS");
            it.eof(tcp) catch |err| if (err != error.ECONNRESET) return err;
            var fds = [_]linux.pollfd{
                .{ .fd = udp, .events = linux.POLL.IN },
                .{ .fd = upstream, .events = linux.POLL.IN },
                .{ .fd = self.peer.udp, .events = linux.POLL.IN },
            };
            try expect(try std.posix.poll(&fds, std.time.ms_per_s) == 0);
        }
        // An opaque TSIG RR must reach the upstream unchanged even with a warm cache.
        const signed = question('c');
        const request = signed[2..13] ++ "\x01" ++ signed[14..] ++
            "\x03key\x00\x00\xfa\x00\xff\x00\x00\x00\x00\x00\x11\x00" ++ @as([16]u8, @splat(0));
        const negative_reply = wireAnswer('c', true);
        try exchange(upstream, origin, false, request, negative_reply[2..]);
        try cached(upstream, 'c', false);
        try cached(upstream, 'n', true);
        try expiry.wait(io);
        try forward(upstream, origin, false, 'c', false);
        try forward(upstream, origin, true, 'n', false);

        // Domain bindings survive SIGHUP, but response bytes must not.
        try self.daemon.reload(level(combined, "info"));
        try self.daemon.expectRing(false);
        self.info_start = try self.stderr.length(io);
        try forward(upstream, origin, false, 'c', true);
        try self.probe(upstream, 102);
        try self.daemon.reload(plain);
        try Origin.direct(origin, self.peer.udp, client_ip);
        (try service.Stream.direct(origin, self.peer.tcp)).close();
    }
};

fn sample(logs: []const u8, prefix: []const u8, fields: []const []const u8) ![]const u8 {
    var lines = std.mem.tokenizeScalar(u8, logs, '\n');
    outer: while (lines.next()) |line| {
        const body = std.mem.cutPrefix(u8, line, prefix) orelse continue;
        for (fields) |field| {
            if (std.mem.find(u8, body, field) == null) continue :outer;
        }
        std.debug.print("{s}\n", .{line});
        return body;
    }
    std.log.err("missing {s} in daemon stderr:\n{s}", .{ prefix, logs });
    return error.MissingLog;
}

fn proxyId(body: []const u8, message: []const u8) !u64 {
    const id, const rest = std.mem.cutScalar(u8, body, ' ') orelse return error.InvalidSession;
    const elapsed, const text = std.mem.cut(u8, rest, "] ") orelse return error.InvalidDuration;
    if (std.mem.cutSuffix(u8, elapsed, "ms")) |ms| {
        _ = try std.fmt.parseInt(u64, ms, 10);
    } else {
        const sec = std.mem.cutSuffix(u8, elapsed, "s") orelse return error.InvalidDuration;
        try expect(try std.fmt.parseFloat(f64, sec) >= 1);
    }
    try expect(std.mem.startsWith(u8, text, message));
    return std.fmt.parseInt(u64, id, 10);
}

fn checkTrace(logs: []const u8) !void {
    const index = @import("c").if_nametoindex("dns-lan");
    try expect(index != 0);
    var buf: [64]u8 = undefined;
    inline for (.{ .{ "tcp", "53", "direct" }, .{ "udp", "444", "block" } }) |event| {
        const suffix = try std.mem.print(&buf, " -> 192.168.9.2:" ++ event[1] ++ " if={d} " ++ event[2], .{index});
        const body = try sample(logs, "TRACE kern: " ++ event[0] ++ " 192.168.8.2:", &.{suffix});
        const port = std.mem.cutSuffix(u8, body, suffix) orelse return error.InvalidFlow;
        try expect(try std.fmt.parseInt(u16, port, 10) != 0);
        try std.testing.expectEqual(1, std.mem.count(u8, logs, body));
    }
    try std.testing.expectEqual(2, std.mem.count(u8, logs, "TRACE kern: tcp 192.168.8.2:32770 -> 192.168.9.2:444 "));
    _ = try sample(logs, "TRACE kern: drop ", &.{try std.mem.print(&buf, " if={d} reason=fragment", .{index})});
    const flow = "TRACE kern: udp 192.168.8.2:15001 -> 192.168.9.2:5355 ";
    _ = try sample(logs, flow, &.{" block"});
    _ = try sample(logs, flow, &.{" direct"});
    inline for (.{ "skip", "none", "timeout" }) |reason| {
        const suffix = "] sniff " ++ reason;
        _ = try sample(logs, "DEBUG proxy: [", &.{suffix});
        try std.testing.expectEqual(1, std.mem.count(u8, logs, suffix));
    }
    _ = try sample(logs, "DEBUG dns: udp://192.168.8.2:", &.{" -> 192.168.8.1:5353 q=c.test/A cache"});
    _ = try sample(logs, "TRACE dns: map ", &.{ "192.0.2.101", " += ", "a.test" });
    _ = try sample(logs, "DEBUG dns: ", &.{ "q=a.test/A ", "upstream=" });
    const opened = try sample(logs, "INFO proxy: [", &.{ "tcp 192.168.8.2:", " -> 192.0.2.101:443" });
    const id = try proxyId(opened, "tcp ");
    const closed = try sample(logs, "DEBUG proxy: [", &.{ try std.mem.print(&buf, "{d} ", .{id}), "] close ", " tx=6 rx=0" });
    try std.testing.expectEqual(id, try proxyId(closed, "close "));
}

fn noVerbose(logs: []const u8) !void {
    try expect(std.mem.find(u8, logs, "TRACE ") == null);
    try expect(std.mem.find(u8, logs, "DEBUG ") == null);
}

fn hijack(init: std.process.Init) !void {
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    const config = "/tmp/config.json";
    const notify = "/tmp/dns.sock";
    try check(linux.unshare(linux.CLONE.NEWNS | linux.CLONE.NEWNET));
    try check(linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0));
    // Fail WAN preparation without affecting the LAN-only generation.
    try check(linux.umount2("/sys/fs/cgroup", linux.MNT.DETACH));
    try check(linux.mount("tmpfs", "/tmp", "tmpfs", 0, 0));
    try cwd.writeFile(io, .{ .sub_path = "/tmp/hosts", .data = "192.168.8.3 resolver.test\n" });
    try check(linux.mount("/tmp/hosts", "/etc/hosts", null, linux.MS.BIND, 0));
    const client = try it.topology(io, "dns-lan", "8");
    defer client.deinit();
    const server = try it.topology(io, "dns-wan", "9");
    defer server.deinit();
    try cwd.writeFile(io, .{ .sub_path = "/proc/sys/net/ipv4/ip_forward", .data = "1" });
    var peer: Origin = .{ .io = io };
    try server.withNetns(&peer, Origin.open);
    defer _ = linux.close(peer.udp);
    defer _ = linux.close(peer.tcp);
    defer _ = linux.close(peer.other);
    defer _ = linux.close(peer.specific_udp);
    const socks = try it.Socks.init(v4(0x7f000001, 1080), false);
    defer socks.deinit();
    const fd = try service.notifySocket(notify);
    defer _ = linux.close(fd);
    // The VM's default resolver is loopback. Wait for a real query before
    // signaling, so neither case can pass by stopping before DNS preparation.
    const pending =
        \\{"gateway":{"lan":["dns-lan"]},"route":{"rules":["MATCH,direct"]},
        \\ "dns":{"listen":["127.0.0.1:5353"],"upstream":"silent.test:53"}}
    ;
    for ([_]bool{ false, true }) |reload| {
        const silent = try it.bound(v4(0x7f000001, 53), linux.SOCK.DGRAM);
        defer _ = linux.close(silent);
        try cwd.writeFile(io, .{ .sub_path = config, .data = if (reload) plain else pending });
        var child = try service.launch(init, config, notify);
        defer child.kill(io);
        const daemon: service.Daemon = .{ .io = io, .pid = child.id.?, .fd = fd, .config = config };
        const pidfd = try network.descriptor(linux.pidfd_open(daemon.pid, 0));
        defer _ = linux.close(pidfd);
        if (reload) {
            try daemon.expect("READY=1");
            try cwd.writeFile(io, .{ .sub_path = config, .data = pending });
            const start = try service.micros();
            try check(linux.kill(daemon.pid, .HUP));
            try daemon.expectReloading(start);
        }
        try it.readable(silent);
        try check(linux.kill(daemon.pid, if (reload) .TERM else .INT));
        try it.readable(pidfd);
        try expect((try child.wait(io)).success());
        if (reload) try daemon.expect("STOPPING=1");
        try expect(@import("c").if_nametoindex("engwiz-host") == 0);
    }
    const path = "/tmp/dns.stderr";
    const argv = [_][]const u8{ "/bin/engwiz", "-c", config, "-l", "warn" };
    const Mode = enum { reload, warn, invalid, no_cgroup };
    for (std.enums.values(Mode)) |mode| {
        const stderr = try cwd.createFile(io, path, .{});
        defer stderr.close(io);
        const data: []const u8 = switch (mode) {
            .reload => plain,
            .warn => level(split, "trace"),
            .invalid => "{",
            .no_cgroup => wan_only,
        };
        try cwd.writeFile(io, .{ .sub_path = config, .data = data });
        var child = try service.launchWith(init, notify, if (mode == .warn) &argv else argv[0..3], .{ .file = stderr });
        defer child.kill(io);
        if (mode == .invalid or mode == .no_cgroup) {
            try expect(!(try child.wait(io)).success());
            const errors = try cwd.readFileAlloc(io, path, init.gpa, .unlimited);
            defer init.gpa.free(errors);
            _ = try sample(errors, "ERROR main: ", &.{if (mode == .invalid) config else "Cgroup2NotMounted"});
            try std.testing.expectEqual(1, std.mem.count(u8, errors, "ERROR "));
            continue;
        }

        const daemon: service.Daemon = .{ .io = io, .pid = child.id.?, .fd = fd, .config = config };
        const pidfd = try network.descriptor(linux.pidfd_open(daemon.pid, 0));
        defer _ = linux.close(pidfd);
        try daemon.expect("READY=1");
        try daemon.expectRing(false);
        const startup = try stderr.length(io);
        var ctx: Hijack = .{ .daemon = daemon, .peer = peer, .other_lan = server, .socks = socks, .stderr = stderr };
        if (mode == .warn) try client.withNetns(&ctx, Hijack.warn) else try client.withNetns(&ctx, Hijack.run);
        try daemon.stop(&child, pidfd);

        const logs = try cwd.readFileAlloc(io, path, init.gpa, .unlimited);
        defer init.gpa.free(logs);
        if (mode == .warn) {
            try noVerbose(logs);
            try expect(std.mem.find(u8, logs, "INFO ") == null);
            _ = try sample(logs, "WARN main: ", &.{ "reload", "UnexpectedEndOfInput" });
            _ = try sample(logs, "WARN main: ", &.{ "Cgroup2NotMounted", "keeping generation 2" });
            try expect(std.mem.find(u8, logs, "ERROR ") == null);
        } else {
            try noVerbose(logs[0..ctx.trace_start]);
            _ = try sample(logs[0..startup], "INFO ", &.{});
            try checkTrace(logs[ctx.trace_start..ctx.info_start]);
            try noVerbose(logs[ctx.info_start..]);
            _ = try sample(logs[ctx.info_start..], "INFO proxy: [", &.{" -> 192.0.2.102:443"});
        }
    }
    std.log.info("DNS hijack, loop prevention, domain routing, reload and shared positive/negative cache passed", .{});
}

fn domainCapacity(controller: *const Controller) !u32 {
    const c = @import("c");
    const map = c.bpf_object__find_map_by_name(controller.object, "engwiz_domains") orelse return error.MissingMap;
    return c.bpf_map__max_entries(map);
}

fn unknownDomain(init: std.process.Init) !void {
    var cfg = try engwiz.config.parse(init.gpa, init.arena, init.io, "unknown",
        \\{"gateway":{"lan":["lan"]},"sniffing":{"enable":true,"protocols":["quic,443,444","stun,3478"],
        \\ "skip":["IP-CIDR,192.0.2.99/32"]},
        \\ "route":{"rules":["DST-PORT,444,block","DOMAIN,a.test,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    var net = try network.Network.init(init.io, init.gpa, &.{"lan"}, &.{}, .auto);
    defer net.deinit(init.io);
    var first = try Controller.init(init.gpa, &net, &cfg.policy);
    defer first.deinit();
    const capacity = try domainCapacity(&first);
    try expect(capacity > 1);
    var controller = try Controller.prepare(init.gpa, &net, &net.ifaces, &cfg.policy, .{ .dns = false }, &first);
    defer controller.deinit();
    try controller.commit(&net, &first);
    try std.testing.expectEqual(1, try domainCapacity(&controller));
    try it.dnsVerdict(&controller, 101, 443, .{ .action = .proxy });
    try it.dnsVerdict(&controller, 101, 444, .{ .action = .block });
    try it.dnsVerdict(&controller, 101, 445, .{});
    try it.dnsVerdict(&controller, 99, 443, .{});

    var restored = try Controller.prepare(init.gpa, &net, &net.ifaces, &cfg.policy, .{ .dns = true }, &controller);
    defer restored.deinit();
    try restored.commit(&net, &controller);
    try std.testing.expectEqual(capacity, try domainCapacity(&restored));
}

fn maxFrame(client: i32, listener: i32) !void {
    // Fill a 65535-byte DNS message with an EDNS Padding option.
    var msg: [2 + std.math.maxInt(u16)]u8 = @splat(0);
    @memcpy(msg[0..dns_request.len], dns_request);
    msg[0..2].* = .{ 0xff, 0xff };
    msg[13] = 1;
    const opt = msg[dns_request.len..];
    opt[2] = 41;
    std.mem.writeInt(u16, opt[3..5], 1232, .big);
    std.mem.writeInt(u16, opt[9..11], opt.len - 11, .big);
    opt[12] = 12;
    std.mem.writeInt(u16, opt[13..15], opt.len - 15, .big);
    try it.writeBytes(client, msg[0..1]);
    try it.writeBytes(client, msg[1..32768]);
    try it.writeBytes(client, msg[32768..]);
    const upstream = try it.accept(listener);
    defer _ = linux.close(upstream);
    var received: [msg.len]u8 = undefined;
    try it.readExact(upstream, &received);
    try std.testing.expectEqualSlices(u8, &msg, &received);
    msg[4..6].* = .{ 0x81, 0x80 };
    try it.writeBytes(upstream, msg[0..32768]);
    try it.writeBytes(upstream, msg[32768..]);
    try it.readExact(client, &received);
    try std.testing.expectEqualSlices(u8, &msg, &received);
}

fn dnsTransports(init: std.process.Init, cfg: *engwiz.config.Config, controller: *Controller) !void {
    const original = cfg.settings.dns.?;
    defer cfg.settings.dns = original;
    for ([_]bool{ true, false }) |tcp| {
        if (!tcp) cfg.settings.dns.?.cache_size = 1;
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
            // The question is intact but TC cuts the answer inside its first RR.
            var partial = truncated ++ [_]u8{0xc0};
            partial[9] = 1;
            try std.testing.expectEqual(udp_request.len + 1, linux.sendto(udp, partial[2..].ptr, udp_request.len + 1, 0, @ptrCast(&peer), @sizeOf(@TypeOf(peer))));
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
            response[dns_request.len + 16 * i ..][0..16].* = .{ 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, if (tcp) 119 else @intCast(120 + i) };
        }
        try std.testing.expectEqual(len, linux.write(server, &response, len));
        try it.dnsRead(client, tcp, if (tcp) response[0..len] else truncated[2..], null);
        if (!tcp) {
            // A full TCP upstream answer must survive downstream UDP truncation.
            try it.dnsVerdict(controller, 120, 445, .{});
            const retry = try it.dnsClient(true);
            defer _ = linux.close(retry);
            try it.writeBytes(retry, dns_request);
            var received: [response.len]u8 = undefined;
            try it.readExact(retry, &received);
            for (0..count) |i| {
                const offset = dns_request.len + 16 * i + 9;
                try expect(received[offset] > 0 and received[offset] <= 60);
                response[offset] = received[offset];
            }
            try std.testing.expectEqualSlices(u8, &response, &received);

            try maxFrame(retry, listener);
        } else {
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

            if (try std.Thread.getCpuCount() == 1) {
                // Both streams are already accepted by the same worker.
                try it.writeBytes(client, dns_request);
                var peer: linux.sockaddr.in = undefined;
                try it.dnsRead(udp, false, udp_request, &peer);
                try it.writeBytes(idle[0], &rejected);
                var wait = [_]linux.pollfd{.{ .fd = client, .events = linux.POLL.IN }};
                try std.testing.expectEqual(1, try std.posix.poll(&wait, 7000));
                var failed = dns_request.*;
                failed[4..6].* = .{ 0x81, 0x82 };
                try it.dnsRead(client, true, &failed, null);
                var empty = rejected;
                empty[4..6].* = .{ 0x81, 0x80 };
                try it.dnsRead(idle[0], true, &empty, null);
                try it.eof(idle[2]);
            }
        }
    }
    std.log.info("DNS TCP partial frames, retry, UDP truncation, SERVFAIL and reply passthrough passed", .{});
}

fn dnsProjection(init: std.process.Init) !void {
    var cfg = try engwiz.config.parse(init.gpa, init.arena, init.io, "dns",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"edge":{"type":"socks5","server":"127.0.0.1","port":1080}},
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
    const epoch = table.epoch.load(.acquire);
    try dnsQuery(false, 'b', 107, 60);
    try std.testing.expectEqual(epoch, table.epoch.load(.acquire));
    try dnsQuery(false, 'a', 107, 60);
    try it.dnsVerdict(&controller, 107, 445, .{});
    const before_eviction = table.epoch.load(.acquire);
    try dnsQuery(false, 's', 106, 60);
    try std.testing.expectEqual(before_eviction + 2, table.epoch.load(.acquire));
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
            result.* = engwiz.resolver.resolve(io, std.heap.page_allocator, "boot.test:1080", conf, -1);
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
