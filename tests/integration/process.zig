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

pub fn run(init: std.process.Init) !void {
    const io = init.io;
    try it.setupWan(io, true);
    try queuedReload(init);
    try inboundReload(init);
    var cfg = try it.routingConfig(init);
    defer cfg.deinit();
    var net = try network.Network.init(io, init.gpa, &.{}, &.{"wan"}, .auto);
    defer net.deinit(io);
    var controller = try Controller.init(init.gpa, &net, &cfg.policy);
    defer controller.deinit();
    try argvCapture(init, &controller);
}

const other: abi.ProcessName = .{ .bytes = "other".* ++ @as([59]u8, @splat(0)) };

fn changeProcess(controller: *const Controller, udp: i32) !void {
    const tags = c.bpf_object__find_map_by_name(controller.object, "engwiz_sk_process") orelse return error.MissingMap;
    try check(c.bpf_map__update_elem(tags, &udp, @sizeOf(i32), &other, @sizeOf(abi.ProcessName), c.BPF_EXIST));
}

fn expectLocalPin(pins: *c.struct_bpf_map, flow: abi.Flow, present: bool) !void {
    var index: u32 = undefined;
    const result = check(c.bpf_map__lookup_elem(pins, &flow, @sizeOf(abi.Flow), &index, @sizeOf(u32), 0));
    if (!present) return std.testing.expectError(error.ENOENT, result);
    try result;
    try expect(index == 0);
}

fn inboundReload(init: std.process.Init) !void {
    const Proxy = engwiz.Proxy;
    const prefix =
        \\{"gateway":{"wan":["wan"]},"outbounds":{"p":{"type":"socks5","server":"127.0.0.1","port":1080},"q":{"type":"socks5","server":"127.0.0.1","port":1081}},
        \\ "route":{"rules":[
    ;
    const gen = try Proxy.Generation.load(init.io, init.gpa, 1, "proxy", prefix ++
        \\"PROCESS-NAME,other,q","MATCH,p"]}}
    );
    defer gen.release();
    try gen.resolve(init.io, gen.resolver, -1);
    const direct = try Proxy.Generation.load(init.io, init.gpa, 2, "direct", prefix ++ "\"MATCH,direct\"]}}");
    defer direct.release();
    try direct.resolve(init.io, direct.resolver, -1);
    var net = try network.Network.init(init.io, init.gpa, &.{}, &.{"wan"}, .auto);
    defer net.deinit(init.io);
    var first = try Controller.init(init.gpa, &net, &gen.cfg.policy);
    defer first.deinit();
    gen.controller = &first;
    var last = try Controller.prepare(init.gpa, &net, &net.ifaces, &direct.cfg.policy, .{}, &first);
    defer last.deinit();
    direct.controller = &last;
    var proxy = Proxy.init(init.io, init.gpa, &net, gen);
    try proxy.start();
    defer proxy.stop();
    const p = try it.Socks.init(linux.sockaddr.in{ .addr = be(u32, 0x7f000001), .port = be(u16, 1080) }, false);
    defer p.deinit();
    const q = try it.Socks.init(linux.sockaddr.in{ .addr = be(u32, 0x7f000001), .port = be(u16, 1081) }, false);
    defer q.deinit();
    const udp = try it.bound(linux.sockaddr.in{ .addr = be(u32, 0xc000020a), .port = 0 }, linux.SOCK.DGRAM);
    defer _ = linux.close(udp);
    const src = try it.source(udp, linux.sockaddr.in);
    try it.sendUdp(udp, .{ .addr = be(u32, 0xcb007101), .port = be(u16, 8443) }, "seed");
    const control = try p.handshake(null);
    defer _ = linux.close(control);
    var relay: linux.sockaddr.in = undefined;
    const header = "\x00\x00\x00\x01\xcb\x00\x71";
    try it.dnsRead(p.relay, false, header ++ "\x01\x20\xfbseed", &relay);

    // Simulate a concurrent endpoint refresh after host_ingress sampled its clock.
    const returns = c.bpf_object__find_map_by_name(first.object, "engwiz_udp_return") orelse return error.MissingMap;
    const endpoint: abi.UdpEndpoint = .{ .src = it.address(src), .sport = src.port, .version = 4 };
    var ret: abi.UdpReturn = undefined;
    try check(c.bpf_map__lookup_elem(returns, &endpoint, @sizeOf(abi.UdpEndpoint), &ret, @sizeOf(abi.UdpReturn), 0));
    const future: u64 = @intCast(std.Io.Clock.awake.now(init.io).toNanoseconds() + 10 * std.time.ns_per_s);
    ret.seen_ns = future;
    try check(c.bpf_map__update_elem(returns, &endpoint, @sizeOf(abi.UdpEndpoint), &ret, @sizeOf(abi.UdpReturn), c.BPF_EXIST));
    const target = "\x01\xcb\x00\x71\x02\x23\x28";
    try it.sendUdp(p.relay, relay, "\x00\x00\x00" ++ target ++ "move");
    var move: linux.sockaddr.in = undefined;
    try it.dnsRead(udp, false, "move", &move);
    try check(c.bpf_map__lookup_elem(returns, &endpoint, @sizeOf(abi.UdpEndpoint), &ret, @sizeOf(abi.UdpReturn), 0));
    try std.testing.expectEqual(future, ret.seen_ns);
    try it.sendUdp(p.relay, relay, header ++ "\x03\x23\x28stay");
    var stay: linux.sockaddr.in = undefined;
    try it.dnsRead(udp, false, "stay", &stay);

    // Reuse the pinned tuple under another process. Only the moved flow must switch to q.
    const pins = c.bpf_object__find_map_by_name(first.object, "engwiz_inbound") orelse return error.MissingMap;
    const moved = it.flow(src, move, linux.IPPROTO.UDP);
    const retained = it.flow(src, stay, linux.IPPROTO.UDP);
    try expectLocalPin(pins, moved, true);
    try changeProcess(&first, udp);
    try it.sendUdp(udp, move, "moved");
    const switched = try q.handshake(null);
    defer _ = linux.close(switched);
    try q.datagram(udp, target, target, "moved");
    try expectLocalPin(pins, moved, false);
    try expectLocalPin(pins, retained, true);

    // Keep both outbounds configured, but disable interception entirely.
    try proxy.stage(direct);
    {
        errdefer proxy.publish(null);
        try last.commit(&net, &first);
    }
    proxy.publish(direct);
    try it.eof(control);
    try it.eof(switched);
    try it.readable(proxy.failureFd());
    try expect(proxy.reap());
    try expectLocalPin(pins, retained, false);
}

fn queuedReload(init: std.process.Init) !void {
    const Proxy = engwiz.Proxy;
    const prefix =
        \\{"gateway":{"wan":["wan"]},"sniffing":{"enable":true,"protocols":["stun"]},
        \\ "outbounds":{"p":{"type":"socks5","server":"127.0.0.1","port":1080}},"route":{"rules":[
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
    var second = try Controller.prepare(init.gpa, &net, &net.ifaces, &next.cfg.policy, .{}, &first);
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
    try changeProcess(&second, udp);
    try it.writeBytes(udp, "denied");
    try it.eof(control);
    const key = it.flow(src, dst, linux.IPPROTO.UDP);
    try std.testing.expectEqual(other, (try second.process(key)).?);
    // First enablement and LRU eviction both leave only the socket's tag.
    try it.evict(&second, "engwiz_flow_process", key);
    try std.testing.expectEqual(other, try second.process(key));
    var relay = [_]linux.pollfd{.{ .fd = socks.relay, .events = linux.POLL.IN }};
    try expect(try std.posix.poll(&relay, 0) == 0);

    proxy.stop();
    var last = try Controller.prepare(init.gpa, &net, &net.ifaces, &disabled.cfg.policy, .{}, &second);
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

pub fn argvWorker(expected: []const u8, result: *anyerror!void) void {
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
