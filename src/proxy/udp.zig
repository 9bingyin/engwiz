const std = @import("std");
const linux = std.os.linux;
const EP = linux.EPOLL;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Allocator = std.mem.Allocator;
const abi = @import("../net/abi.zig");
const Controller = @import("../net/controller.zig");
const DomainTable = @import("../dns/service.zig").DomainTable;
const log = @import("../log.zig").scoped(.proxy);
const duration = @import("../log.zig").duration;
const errors = @import("../errors.zig");
const network = @import("../net/network.zig");
const descriptor = network.descriptor;
const retry = network.retry;
const outbound = @import("../outbound/outbound.zig");
const resolver = @import("../dns/resolver.zig");
const transparent = @import("../net/transparent.zig");
const Proxy = @import("proxy.zig");
const Association = session.Association;
const dial_ms = Proxy.dial_ms;
const session = @import("session.zig");
const Session = session.Session;
const Datagram = session.Datagram;
const never = session.never;
const Generation = session.Generation;

pub fn remapAssociations(self: *Proxy, prev: *const Generation) void {
    // Rebuild the endpoint index in place: outbound slots can swap on reload.
    self.associations.clearRetainingCapacity();
    var i = self.assoc_ids.count();
    while (i != 0) {
        i -= 1;
        const a = self.assoc_ids.values()[i];
        a.key.outbound = remapOutbound(prev, self.current, a.key.outbound) orelse {
            closeAssociation(self, a, error.GenerationChanged);
            continue;
        };
        if (self.associations.contains(a.key)) {
            closeAssociation(self, a, error.GenerationChanged);
            continue;
        }
        self.associations.putAssumeCapacityNoClobber(a.key, a);
        var member = a.head;
        while (member) |s| : (member = s.transport.udp.link.next) s.outbound = a.key.outbound;
    }
}

pub fn expireAssociations(self: *Proxy, time: i64) void {
    var i = self.assoc_ids.count();
    while (i != 0) {
        i -= 1;
        const a = self.assoc_ids.values()[i];
        if (a.deadline <= time) {
            if (a.phase == .resolving) {
                resolveNext(self, a, error.ETIMEDOUT) catch |err| closeAssociation(self, a, err);
            } else closeAssociation(self, a, error.ETIMEDOUT);
        } else self.next_deadline = @min(self.next_deadline, a.deadline);
    }
}

fn remapOutbound(prev: *const Generation, next: *const Generation, slot: u32) ?u32 {
    if (!next.enabled) return null;
    if (slot == 0 or prev == next) return slot;
    const old = prev.cfg.settings.outbounds.values()[slot - 1];
    const name = prev.cfg.settings.outbounds.keys()[slot - 1];
    var fallback: ?u32 = null;
    for (next.cfg.settings.outbounds.keys(), next.cfg.settings.outbounds.values(), next.nodes, 1..) |key, out, peer, i| {
        if (!prev.nodes[slot - 1].eql(&peer) or !old.sameUdpPeer(&out)) continue;
        if (std.mem.eql(u8, name, key)) return @intCast(i);
        fallback = @intCast(i);
    }
    return fallback;
}

fn openAssociation(self: *Proxy, key: Association.Key) !*Association {
    const a = try self.gpa.create(Association);
    a.* = .{ .id = self.next_id, .key = key };
    self.next_id += 2;
    errdefer a.close(self.gpa);
    if (key.outbound == 0) {
        a.relay.fd = try network.bindUdp(key.version);
        try a.relay.interest(self, a.id, EP.IN);
        a.phase = .relay;
    } else {
        a.control.fd = try network.connect(self.current.nodes[key.outbound - 1], linux.SOCK.STREAM);
        try a.control.interest(self, a.id + 1, EP.OUT);
        a.deadline = self.now() + dial_ms;
        self.next_deadline = @min(self.next_deadline, a.deadline);
    }
    try self.assoc_ids.putNoClobber(self.gpa, a.id, a);
    errdefer _ = self.assoc_ids.swapRemove(a.id);
    try self.associations.putNoClobber(self.gpa, key, a);
    return a;
}

pub fn attach(self: *Proxy, s: *Session, slot: u32) !void {
    const key: Association.Key = .{
        .src = s.flow.src,
        .sport = s.flow.sport,
        .version = s.flow.version,
        .ifindex = s.index,
        .outbound = remapOutbound(s.gen.?, self.current, slot) orelse return error.GenerationChanged,
    };
    if (s.transport.udp.link.assoc) |old| {
        if (!std.meta.eql(key, old.key)) detach(self, s);
    }
    const a = self.associations.get(key) orelse try openAssociation(self, key);
    if (s.transport.udp.link.assoc == null) a.attach(s) else s.outbound = key.outbound;
    s.releaseGeneration();
    s.phase = .waiting;
    s.deadline = never;
    if (a.phase == .relay) try flushDatagrams(self, s);
}

pub fn block(self: *Proxy, s: *Session) void {
    detach(self, s);
    s.transport.udp.queue.clear(self);
    s.releaseGeneration();
    s.phase = .blocked;
    self.schedule(s, self.now() + s.udpIdle());
}

pub fn detach(self: *Proxy, s: *Session) void {
    const udp = &s.transport.udp;
    const a = udp.link.assoc orelse return;
    if (udp.inbound) {
        self.current.controller.forgetInbound(s.flow) catch |err| self.release_warning.log(self.now(), "release inbound UDP", err);
        udp.inbound = false;
    }
    if (udp.link.prev) |prev| {
        const link = &prev.transport.udp.link;
        std.debug.assert(link.assoc == a and link.next == s);
        link.next = udp.link.next;
    } else {
        std.debug.assert(a.head == s);
        a.head = udp.link.next;
    }
    if (udp.link.next) |next| {
        const link = &next.transport.udp.link;
        std.debug.assert(link.assoc == a and link.prev == s);
        link.prev = udp.link.prev;
    }
    udp.link = .{};
    udp.replied = false;
    udp.resolved_origin = null;
    if (a.head != null) return;
    if (self.associations.get(a.key) == a) _ = self.associations.swapRemove(a.key);
    _ = self.assoc_ids.swapRemove(a.id);
    a.close(self.gpa);
}

pub fn closeAssociation(self: *Proxy, a: *Association, err: anyerror) void {
    if (err != error.GenerationChanged and err != error.EndOfStream) {
        switch (a.phase) {
            .connecting => self.dial_warning.log(self.now(), "SOCKS5 dial", err),
            .handshake, .resolving => self.handshake_warning.log(self.now(), "SOCKS5 handshake", err),
            .relay => self.relay_warning.log(self.now(), "UDP relay", err),
        }
    }
    var member = a.head;
    while (member) |s| {
        member = s.transport.udp.link.next;
        self.closeSession(s, @tagName(a.phase), err);
    }
}

pub fn assocReady(self: *Proxy, a: *Association, control: bool, packet: *Datagram) !void {
    switch (a.phase) {
        .connecting => {
            try network.checkConnect(a.control.fd);
            const out = try self.current.cfg.settings.outbound(a.key.outbound);
            const target: outbound.Target = .{ .ip = switch (self.current.nodes[a.key.outbound - 1]) {
                .ip4 => .{ .ip4 = .unspecified(0) },
                .ip6 => .{ .ip6 = .unspecified(0) },
            } };
            const pending = try outbound.Handshake.create(self.gpa, out, .associate, target);
            a.phase = .{ .handshake = pending };
        },
        .handshake => {},
        .resolving => |lookup| {
            if (control) return error.EndOfStream;
            const result = lookup.finish(self.gpa, a.relay.fd, packet) catch |err| switch (err) {
                error.NoAddressReturned, error.NameNotFound, error.OutOfMemory => return err,
                else => return resolveNext(self, a, err),
            };
            const address = result orelse return;
            _ = linux.close(a.relay.fd);
            a.relay = .{};
            return startRelay(self, a, address);
        },
        .relay => {
            if (control) return error.EndOfStream;
            return assocReply(self, a, packet);
        },
    }
    const handshake = a.phase.handshake;
    const bound = try handshake.advance(a.control.fd) orelse
        return a.control.interest(self, a.id + 1, if (handshake.events() == linux.POLL.IN) EP.IN else EP.OUT);
    const index = a.key.outbound - 1;
    const out = &self.current.cfg.settings.outbounds.values()[index];
    if (try relayAddress(bound, self.current.nodes[index], out.server())) |peer|
        return startRelay(self, a, peer);

    // A distinct relay hostname needs marked DNS. Copy it before releasing the handshake.
    const value = try resolver.Lookup.init(bound.domain.?, bound.ip.getPort(), a.deadline);
    const lookup = try self.gpa.create(resolver.Lookup);
    lookup.* = value;
    a.releaseSetup(self.gpa);
    a.phase = .{ .resolving = lookup };
    try a.control.interest(self, a.id + 1, EP.IN);
    return resolveNext(self, a, error.NoNameServer);
}

fn normalize(ip: IpAddress) IpAddress {
    return switch (ip) {
        .ip4 => ip,
        .ip6 => |v6| IpAddress.fromIp6(v6),
    };
}

fn relayAddress(bound: outbound.Target, node: IpAddress, server: []const u8) !?IpAddress {
    const port = bound.ip.getPort();
    if (port == 0) return error.InvalidRelay;
    var fallback = node;
    fallback.setPort(port);
    const addr = if (bound.domain) |host| IpAddress.parse(host, port) catch {
        return if (std.ascii.eqlIgnoreCase(host, server)) fallback else null;
    } else bound.ip;
    const peer = normalize(addr);
    switch (peer) {
        inline else => |ip| return if (std.mem.allEqual(u8, &ip.bytes, 0)) fallback else peer,
    }
}

// Try nameservers in system order, sharing the original handshake deadline.
fn resolveNext(self: *Proxy, a: *Association, reason: anyerror) !void {
    const lookup = a.phase.resolving;
    const servers = if (self.current.resolver) |*conf| conf.nameservers() else |err| return err;
    var failure = reason;
    if (a.relay.fd >= 0) {
        _ = linux.close(a.relay.fd);
        a.relay = .{};
    }
    while (lookup.next < servers.len) {
        const time = self.now();
        if (time >= lookup.deadline) return error.ETIMEDOUT;
        const remaining: i64 = @intCast(servers.len - lookup.next);
        const server = servers[lookup.next];
        lookup.next += 1;
        const fd = network.connect(server, linux.SOCK.DGRAM) catch |err| {
            failure = err;
            continue;
        };
        lookup.start(self.io, fd) catch |err| {
            _ = linux.close(fd);
            failure = err;
            continue;
        };
        a.relay.fd = fd;
        a.deadline = time + @divTrunc(lookup.deadline - time, remaining);
        self.next_deadline = @min(self.next_deadline, a.deadline);
        return a.relay.interest(self, a.id, EP.IN);
    }
    return failure;
}

pub fn receive(self: *Proxy, packet: *Datagram, active: *?*Session) !void {
    const incoming = try transparent.receive(self.net.udp, packet);
    const s = try datagramSession(self, self.current.controller, incoming.flow, active);
    try handleDatagram(self, s, incoming.data);
}

fn datagramSession(self: *Proxy, controller: anytype, flow: abi.Flow, active: *?*Session) !*Session {
    // Sample before the route lookup so a concurrent change cannot stamp an old route with a new epoch.
    const epoch = self.current.domainEpoch();
    const old = self.datagrams.get(flow);
    if (old) |s| {
        // A WAN hook can deliver a local process's packet under the same LAN tuple.
        if (!controller.guard and self.current.cfg.settings.gateway.wan.len == 0 and
            s.index != 0 and s.generation == self.current.id and
            (s.phase == .relay or s.phase == .blocked) and
            (self.current.table == null or s.transport.udp.domain_epoch == epoch))
        {
            active.* = s;
            return s;
        }
    }

    const cached = try controller.interceptedRoute(flow);
    const process = if (cached.ifindex == 0) try controller.process(flow) else null;
    const s = old orelse try self.create(flow, -1, cached.route);
    active.* = s;
    if (old == null) {
        try self.begin(s, cached.ifindex, process);
    } else if (!s.reusable(self.current, cached, process)) {
        try reclassify(self, s, cached, process);
    }
    if (self.current.table) |table| {
        // A queued datagram may carry a TCX decision made before this epoch.
        if (cached.seen_ns > table.published_ns.load(.monotonic)) s.transport.udp.domain_epoch = epoch;
    }
    return s;
}

// Preserve ordinary outbound mappings through a slot reorder. An inbound
// mapping must release its kernel pin before the session changes identity.
fn reclassify(self: *Proxy, s: *Session, cached: abi.CachedRoute, process: ?abi.ProcessName) !void {
    self.logClose(s, @tagName(s.phase), if (s.generation != self.current.id) error.GenerationChanged else error.RouteChanged);
    s.stopSniff(self);
    s.transport.udp.queue.clear(self);
    s.releaseGeneration();
    if (s.index != cached.ifindex and s.claimed) {
        self.release(s.flow);
        s.claimed = false;
    }
    if (s.index != cached.ifindex or s.transport.udp.inbound) detach(self, s);
    const fresh: Session = .{
        .id = s.id,
        .opened_ms = self.now(),
        .flow = s.flow,
        .intercepted = cached.route,
        .transport = .{ .udp = .{ .link = s.transport.udp.link, .replied = s.transport.udp.replied } },
        .claimed = s.claimed,
    };
    s.clearIdentity(self.gpa);
    s.* = fresh;
    try self.begin(s, cached.ifindex, process);
}

fn handleDatagram(self: *Proxy, s: *Session, data: []const u8) !void {
    defer self.updatePressure();
    // The datagram completing reassembly still belongs to the sniffing window.
    const sniffing = s.sniffer != null;
    if (s.sniffer) |state| {
        const sniffer = &state.session;
        const time = self.now();
        const before = sniffer.engine.bufferedBytes();
        const result = try sniffer.feedLimited(self.gpa, time, data, self.room());
        const after = sniffer.engine.bufferedBytes();
        std.debug.assert(before == 0 or before == after);
        self.charge(after - before);
        if (result != .need_more) try self.route(s, result, time);
    }
    switch (s.phase) {
        .relay => {
            try sendDatagram(self, s, data);
            self.schedule(s, self.now() + s.udpIdle());
        },
        .blocked => self.schedule(s, self.now() + s.udpIdle()),
        else => {
            const queued = try s.transport.udp.queue.append(self, data, sniffing);
            if (!queued) self.drop(error.PendingQueueFull);
            if (s.phase == .sniffing and (!queued or s.transport.udp.queue.full(true)))
                try self.route(s, .not_applicable, self.now());
        },
    }
}

fn startRelay(self: *Proxy, a: *Association, peer: IpAddress) !void {
    a.relay.fd = try network.connect(peer, linux.SOCK.DGRAM);
    try a.relay.interest(self, a.id, EP.IN);
    try a.control.interest(self, a.id + 1, EP.IN);
    if (log.enabled(.debug)) {
        const first = a.head.?;
        log.debug("[{d} {f}] associate relay={f}", .{ first.id, duration(self.now() - first.opened_ms), peer });
    }
    a.releaseSetup(self.gpa);
    a.phase = .relay;
    a.deadline = never;
    var member = a.head;
    while (member) |s| {
        member = s.transport.udp.link.next;
        if (s.phase == .waiting) flushDatagrams(self, s) catch |err| self.fail(s, err);
    }
}

fn flushDatagrams(self: *Proxy, s: *Session) !void {
    std.debug.assert(s.sniffer == null and s.transport.udp.link.assoc.?.phase == .relay);
    s.phase = .relay;
    self.schedule(s, self.now() + s.udpIdle());
    for (s.transport.udp.queue.packets.items) |data| try sendDatagram(self, s, data);
    s.transport.udp.queue.clear(self);
    self.updatePressure();
}

fn sendDatagram(self: *Proxy, s: *Session, data: []const u8) !void {
    var header: [outbound.max_udp_header]u8 = undefined;
    const target = s.target();
    const size = if (s.outbound == 0) 0 else blk: {
        const out = try self.current.cfg.settings.outbound(s.outbound);
        break :blk try out.encodeUdp(&header, target);
    };
    const vec = [_]std.posix.iovec_const{ .{ .base = &header, .len = size }, .{ .base = data.ptr, .len = data.len } };
    // Avoid passing an unmapped zero-length slice pointer (e.g. from gpa.dupe(u8, "")) to sendmsg.
    var addr: Io.Threaded.PosixAddress = undefined;
    const msg: linux.msghdr_const = .{
        .name = if (s.outbound == 0) &addr.any else null,
        .namelen = if (s.outbound == 0) Io.Threaded.addressToPosix(&target.ip, &addr) else 0,
        .iov = &vec,
        .iovlen = if (data.len == 0) 1 else 2,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    network.sendDatagram(s.transport.udp.link.assoc.?.relay.fd, &msg, size + data.len) catch |err| return datagramError(self, err);
    s.tx_bytes += data.len;
}

// Backpressure and MTU errors affect only the current datagram.
fn datagramError(self: *Proxy, err: anyerror) !void {
    switch (err) {
        error.EAGAIN, error.ENOBUFS, error.EMSGSIZE => self.drop(err),
        else => return err,
    }
}

fn assocReply(self: *Proxy, a: *Association, packet: *Datagram) !void {
    var addr: Io.Threaded.PosixAddress = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(addr));
    const n = linux.recvfrom(a.relay.fd, packet, packet.len, linux.MSG.TRUNC, &addr.any, &len);
    if (retry(n)) return;
    errors.check(n) catch |err| return datagramError(self, err);
    if (n > packet.len) return self.drop(error.TruncatedDatagram);
    var data: []const u8 = packet[0..n];
    const target: outbound.Target = if (a.key.outbound == 0) .{ .ip = Io.Threaded.addressFromPosix(&addr) } else blk: {
        const out = try self.current.cfg.settings.outbound(a.key.outbound);
        const response = out.decodeUdp(data) catch |err| return self.drop(err);
        data = response.data;
        break :blk response.target;
    };
    const s = replySession(self, a, target) catch |err| return self.drop(err);
    const time = self.now();
    const first_inbound = s.transport.udp.inbound and !s.transport.udp.replied;
    self.pool.send(s.flow, data, time) catch |err| {
        if (first_inbound) self.remove(s);
        return self.drop(err);
    };
    if (first_inbound and log.enabled(.info)) log.info("[{d} {f}] {f}", .{
        s.id, duration(time - s.opened_ms), Session.FullConeLog{ .session = s, .gen = self.current },
    });
    s.rx_bytes += data.len;
    s.transport.udp.replied = true;
    self.schedule(s, time + s.udpIdle());
}

fn replySession(self: *Proxy, a: *Association, target: outbound.Target) !*Session {
    const port = target.ip.getPort();
    if (port == 0) return error.UnexpectedSource;
    if (target.domain) |actual| {
        var match: ?*Session = null;
        var member = a.head;
        while (member) |s| : (member = s.transport.udp.link.next) {
            if (s.phase != .relay or s.targetPort() != port) continue;
            const expected = s.target().domain orelse continue;
            if (!std.ascii.eqlIgnoreCase(expected, actual)) continue;
            if (match != null) return error.UnexpectedSource;
            match = s;
        }
        return match orelse error.UnexpectedSource;
    }
    const origin = normalize(target.ip);
    const dst = abi.Address.fromIp(origin);
    const flow: abi.Flow = .{
        .src = a.key.src,
        .sport = a.key.sport,
        .version = a.key.version,
        .protocol = linux.IPPROTO.UDP,
        .dst = dst.ip,
        .dport = std.mem.nativeToBig(u16, port),
    };
    if (dst.version == flow.version) {
        if (self.datagrams.get(flow)) |s| {
            if (s.transport.udp.link.assoc != a or s.phase != .relay) return error.UnexpectedSource;
            return s;
        }
    }
    if (a.key.outbound != 0) {
        var member = a.head;
        var candidate: ?*Session = null;
        var multiple = false;
        while (member) |s| : (member = s.transport.udp.link.next) {
            if (s.phase != .relay or s.target().domain == null or s.targetPort() != port) continue;
            if (s.transport.udp.resolved_origin) |ip| if (ip.eql(&origin)) return s;
            if (candidate != null) multiple = true;
            candidate = s;
        }
        if (!multiple) {
            if (candidate) |s| {
                s.transport.udp.resolved_origin = origin;
                return s;
            }
        }
    }
    if (dst.version != flow.version or special(dst)) return error.UnexpectedSource;
    return admit(self, a, flow);
}

// Keep in sync with engwiz_special in gateway.bpf.c.
fn special(dst: abi.Address) bool {
    const ip = dst.ip.bytes;
    if (dst.version == 4) return ip[0] == 0 or ip[0] == 127 or ip[0] >= 224 or (ip[0] == 169 and ip[1] == 254);
    return ip[0] == 0xff or (ip[0] == 0xfe and ip[1] & 0xc0 == 0x80) or std.mem.allEqual(u8, ip[0..15], 0);
}

pub fn checkInbound(self: *Proxy, a: *Association, flow: abi.Flow) !?abi.ProcessName {
    const ctrl = self.current.controller;
    var process: ?abi.ProcessName = null;
    if (a.key.ifindex == 0 and ctrl.processes != null) {
        const live = try ctrl.socketProcess(flow) orelse return error.UnexpectedSource;
        var member = a.head;
        while (member) |s| : (member = s.transport.udp.link.next) {
            if (s.process_name) |name| if (!std.meta.eql(name.*, live)) return error.UnexpectedSource;
        }
        process = live;
    }
    const dst: abi.Address = .{ .ip = flow.dst, .version = flow.version };
    var name: [Io.net.HostName.max_len]u8 = undefined;
    const snapshot: DomainTable.Snapshot = if (self.current.table) |table| table.lookup(&name, dst) else .{};
    const decision = try self.current.cfg.policy.matchFlow(snapshot.host, snapshot.projection, dst, flow.protocol, std.mem.bigToNative(u16, flow.dport), null, process);
    if (decision.action == .block) return error.Blocked;
    return process;
}

fn admit(self: *Proxy, a: *Association, flow: abi.Flow) !*Session {
    if (self.sessions.count() >= self.limit) return error.SessionLimit;
    const epoch = self.current.domainEpoch();
    const process = try checkInbound(self, a, flow);
    const ctrl = self.current.controller;
    const s = try self.create(flow, -1, .{ .action = .proxy });
    errdefer self.remove(s);
    try s.setProcess(self.gpa, process);
    s.index = a.key.ifindex;
    if (ctrl.guard and s.index != 0) {
        try self.claim(ctrl, flow, s.index);
        s.claimed = true;
    }
    try ctrl.prepareInbound(flow, s.index, @intCast(Io.Clock.awake.now(self.io).toNanoseconds()));
    s.transport.udp.inbound = true;
    s.transport.udp.domain_epoch = epoch;
    s.phase = .relay;
    s.generation = self.current.id;
    a.attach(s);
    return s;
}

test "UDP ASSOCIATE validates the port and normalizes binary and textual relay addresses" {
    const t = std.testing;
    const node = try IpAddress.parse("192.0.2.1", 1080);
    const server = "proxy.test";
    try t.expectError(error.InvalidRelay, relayAddress(.{ .ip = .{ .ip4 = .loopback(0) } }, node, server));

    const fallback = try IpAddress.parse("192.0.2.1", 5300);
    const literal: IpAddress = .{ .ip4 = .unspecified(5300) };
    for ([_]struct { []const u8, IpAddress }{
        .{ "0.0.0.0", fallback },
        .{ "::", fallback },
        .{ "::ffff:0.0.0.0", fallback },
        .{ "::ffff:127.0.0.1", .{ .ip4 = .loopback(5300) } },
        .{ "::1", .{ .ip6 = .loopback(5300) } },
    }) |case| {
        const ip = try IpAddress.parse(case[0], 5300);
        try t.expectEqualDeep(case[1], (try relayAddress(.{ .ip = ip }, node, server)).?);
        try t.expectEqualDeep(case[1], (try relayAddress(.{ .ip = literal, .domain = case[0] }, node, server)).?);
    }
    try t.expectEqualDeep(fallback, (try relayAddress(.{ .ip = literal, .domain = "PROXY.test" }, node, server)).?);
    try t.expect(try relayAddress(.{ .ip = literal, .domain = "relay.test" }, node, server) == null);
}

fn testAssociation(proxy: *Proxy, first: *Session) !*Association {
    const flow = first.flow;
    const a = try proxy.gpa.create(Association);
    a.* = .{ .id = 100, .key = .{ .src = flow.src, .sport = flow.sport, .version = flow.version, .ifindex = first.index, .outbound = 1 } };
    a.attach(first);
    try proxy.assoc_ids.putNoClobber(proxy.gpa, a.id, a);
    try proxy.associations.putNoClobber(proxy.gpa, a.key, a);
    return a;
}

test "UDP ASSOCIATE control EOF during relay resolution releases the association and queued data" {
    const t = std.testing;
    const fixtures = @import("proxy_test.zig");
    var proxy = Proxy.init(t.io, t.allocator, undefined, undefined);
    proxy.limit = 1;
    defer Proxy.testing.clearSessions(&proxy, error.Stopped);
    const s = try proxy.create(fixtures.testSession(linux.IPPROTO.UDP, 443, 1).flow, -1, .{});
    const a = try testAssociation(&proxy, s);
    s.phase = .waiting;
    try handleDatagram(&proxy, s, "queued");
    try t.expect(proxy.buffered_bytes > 0);
    const pair = try fixtures.streamPair();
    defer _ = linux.close(pair[1]);
    a.control.fd = pair[0];
    a.phase = .{ .resolving = try t.allocator.create(resolver.Lookup) };
    a.phase.resolving.* = try resolver.Lookup.init("relay.test", 5300, never);
    try errors.check(linux.shutdown(pair[1], linux.SHUT.WR));
    var packet: Datagram = undefined;
    try t.expectError(error.EndOfStream, assocReady(&proxy, a, true, &packet));
    closeAssociation(&proxy, a, error.EndOfStream);
    try t.expectEqual(0, linux.read(pair[1], &packet, packet.len));
    try t.expectEqual(0, proxy.assoc_ids.count());
    try t.expectEqual(0, proxy.associations.count());
    try t.expectEqual(0, proxy.datagrams.count());
    try t.expectEqual(0, proxy.sessions.count());
    try t.expectEqual(0, proxy.buffered_bytes);
}

test "UDP association isolates five-tuples, pins resolved domain origins and expires each member independently" {
    const t = std.testing;
    var proxy = Proxy.init(t.io, t.allocator, undefined, undefined);
    proxy.limit = 3;
    defer Proxy.testing.clearSessions(&proxy, error.Stopped);
    var key = @import("proxy_test.zig").testSession(linux.IPPROTO.UDP, 443, 1).flow;
    const first = try proxy.create(key, -1, .{});
    first.index = 1;
    const a = try testAssociation(&proxy, first);
    a.phase = .relay;
    try first.setHost(t.allocator, "a.test");
    try flushDatagrams(&proxy, first);
    const cdn: outbound.Target = .{ .ip = try IpAddress.parse("2001:db8::1", 443) };
    try t.expect(try replySession(&proxy, a, cdn) == first);
    try t.expect(try replySession(&proxy, a, .{ .ip = cdn.ip, .domain = "A.test" }) == first);
    try t.expectError(error.UnexpectedSource, replySession(&proxy, a, .{ .ip = cdn.ip, .domain = "forged.test" }));
    key.dst.bytes[3] = 2;
    const second = try proxy.create(key, -1, .{});
    a.attach(second);
    try second.setHost(t.allocator, "A.test");
    try flushDatagrams(&proxy, second);
    try t.expectError(error.UnexpectedSource, replySession(&proxy, a, .{ .ip = cdn.ip, .domain = "a.test" }));
    try second.setHost(t.allocator, "b.test");
    try t.expect(try replySession(&proxy, a, cdn) == first);
    try t.expect(try replySession(&proxy, a, second.target()) == second);
    try t.expectError(error.UnexpectedSource, replySession(&proxy, a, .{ .ip = try IpAddress.parse("2001:db8::2", 443) }));

    key.dst.bytes[3] = 3;
    const denied = try proxy.create(key, -1, .{});
    denied.phase = .relay;
    try t.expectError(error.UnexpectedSource, replySession(&proxy, a, denied.target()));
    block(&proxy, denied);
    try t.expectError(error.UnexpectedSource, replySession(&proxy, a, denied.target()));
    try t.expectError(error.SessionLimit, replySession(&proxy, a, .{ .ip = try IpAddress.parse("203.0.113.4", 9000) }));
    try t.expectError(error.UnexpectedSource, replySession(&proxy, a, .{ .ip = try IpAddress.parse("203.0.113.4", 0) }));
    try t.expectError(error.UnexpectedSource, replySession(&proxy, a, .{ .ip = try IpAddress.parse("169.254.1.1", 9000) }));

    first.transport.udp.replied = true;
    try flushDatagrams(&proxy, first);
    try t.expectEqual(120_000, first.udpIdle());
    try t.expectEqual(30_000, second.udpIdle());
    try t.expectEqual(30_000, denied.udpIdle());
    Proxy.testing.expire(&proxy, @max(second.deadline, denied.deadline));
    try t.expectEqual(1, proxy.sessions.count());
    try t.expect(a.head == first and first.transport.udp.link.next == null and first.transport.udp.link.prev == null);
    Proxy.testing.expire(&proxy, first.deadline - 1);
    try t.expectEqual(1, proxy.assoc_ids.count());
    Proxy.testing.expire(&proxy, first.deadline);
    try t.expectEqual(0, proxy.assoc_ids.count());
    try t.expectEqual(0, proxy.associations.count());
    try t.expectEqual(0, proxy.datagrams.count());
}

test "stalled ASSOCIATE after greeting expires all queued flows (honk #209)" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 1, "associate",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"127.0.0.1","port":1080}},"route":{"rules":["MATCH,p"]}}
    );
    defer gen.release();
    try gen.resolve(t.io, gen.resolver, -1);
    try t.checkAllAllocationFailures(t.allocator, checkStalledAssociate, .{gen});
}

fn checkStalledAssociate(gpa: Allocator, gen: *Generation) !void {
    const t = std.testing;
    const fixtures = @import("proxy_test.zig");
    var proxy = Proxy.init(t.io, gpa, undefined, gen);
    proxy.limit = 2;
    proxy.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
    defer _ = linux.close(proxy.epoll);
    defer Proxy.testing.clearSessions(&proxy, error.Stopped);
    var flow = fixtures.testSession(linux.IPPROTO.UDP, 443, 1).flow;
    const first = try proxy.create(flow, -1, .{});
    const a = try testAssociation(&proxy, first);
    const deadline = proxy.now() + dial_ms / 2; // Connecting already consumed part of the budget.
    a.deadline = deadline;
    const pair = try fixtures.streamPair();
    defer _ = linux.close(pair[1]);
    a.control.fd = pair[0];
    first.phase = .waiting;
    try handleDatagram(&proxy, first, "first");
    var packet: Datagram = undefined;
    try assocReady(&proxy, a, true, &packet);
    try t.expectEqual(3, linux.read(pair[1], &packet, packet.len));
    const partial = "\x05\x00\x05\x00\x00\x03\x08rel";
    try t.expectEqual(partial.len, linux.write(pair[1], partial, partial.len));
    try assocReady(&proxy, a, true, &packet);
    try t.expectEqual(10, linux.read(pair[1], &packet, packet.len));
    flow.dst.bytes[3] = 2;
    const second = try proxy.create(flow, -1, .{});
    second.gen = gen.retain();
    try attach(&proxy, second, 1);
    try handleDatagram(&proxy, second, "second");
    Proxy.testing.expire(&proxy, deadline - 1);
    try t.expectEqual(2, proxy.sessions.count());
    try t.expectEqual(deadline, proxy.next_deadline);
    Proxy.testing.expire(&proxy, deadline);
    try t.expectEqual(0, linux.read(pair[1], &packet, packet.len));
    try t.expectEqual(0, proxy.assoc_ids.count());
    try t.expectEqual(0, proxy.sessions.count());
    try t.expectEqual(0, proxy.buffered_bytes);
}

test "UDP pressure accounts for reassembly and queued packets through OOM, rejection and teardown" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 1, "pressure",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,block"]}}
    );
    defer gen.release();
    gen.enabled = true;
    try t.checkAllAllocationFailures(t.allocator, checkDatagramPressure, .{gen});
}

fn checkDatagramPressure(gpa: Allocator, gen: *Generation) !void {
    const t = std.testing;
    const Quic = @import("../sniff/quic.zig");
    const key = @import("proxy_test.zig").testSession(linux.IPPROTO.UDP, 443, 0).flow;
    var buf: [1200]u8 = undefined;
    const chunk = Quic.testing.packet(&buf, 1, 1, 60, "tail");
    const queued = std.ArrayList([]u8).growCapacity(1) * @sizeOf([]u8) + chunk.len;
    const total = @sizeOf(Quic) + queued;
    var net: network.Network = undefined;
    net.tcp = -1;
    for ([_]usize{ @sizeOf(Quic) - 1, total - 1, total }) |high| {
        var tracked = t.FailingAllocator.init(gpa, .{});
        var proxy = Proxy.init(t.io, tracked.allocator(), &net, gen);
        proxy.limit = 1;
        proxy.high = high;
        proxy.low = high / 2;
        errdefer Proxy.testing.clearSessions(&proxy, error.Stopped);
        const s = try proxy.create(key, -1, .{});
        s.gen = gen.retain();
        s.sniffer = try proxy.gpa.create(session.Sniffing);
        s.sniffer.?.* = .{ .session = .{ .entries = &.{.{ .protocol = .quic }}, .l4 = linux.IPPROTO.UDP, .port = 443, .deadline_ms = never } };
        const before = tracked.allocated_bytes;
        try handleDatagram(&proxy, s, chunk);
        if (high == total) {
            try t.expect(proxy.overloaded);
            try t.expectEqual(high, proxy.buffered_bytes);
            try t.expectEqual(@sizeOf(Quic), s.sniffer.?.session.engine.bufferedBytes());
            try t.expectEqualStrings(chunk, s.transport.udp.queue.packets.items[0]);
        } else {
            const queue_rejected = high == total - 1;
            try t.expectEqual(if (queue_rejected) @sizeOf(Quic) else @as(usize, 0), tracked.allocated_bytes - before);
            try t.expectEqual(queue_rejected, proxy.drop_warning.next.load(.monotonic) != 0);
            try t.expect(s.phase == .blocked and s.sniffer == null);
            try t.expectEqual(0, s.transport.udp.queue.packets.capacity);
        }
        Proxy.testing.clearSessions(&proxy, error.Stopped);
        try t.expect(!proxy.overloaded);
        try t.expectEqual(0, proxy.buffered_bytes);
        try t.expectEqual(tracked.allocated_bytes, tracked.freed_bytes);
    }
}

test "UDP fast path invalidates on domain updates, including updates during route lookup" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 1, "epoch",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,block"]}}
    );
    defer gen.release();
    gen.enabled = true;
    var controller: Controller = undefined;
    controller.guard = false;
    gen.controller = &controller;
    var table: DomainTable = .{ .io = t.io, .gpa = t.allocator, .controller = &controller, .policy = &gen.cfg.policy };
    gen.table = &table;
    const Routes = struct {
        guard: bool = false,
        lookups: usize = 0,
        change: ?*DomainTable = null,
        cached: abi.CachedRoute = .{ .ifindex = 1, .route = .{ .action = .proxy }, .seen_ns = 1 },

        fn interceptedRoute(self: *@This(), _: abi.Flow) !abi.CachedRoute {
            self.lookups += 1;
            if (self.change) |domains| _ = domains.epoch.fetchAdd(1, .release);
            return self.cached;
        }

        fn process(_: *@This(), _: abi.Flow) !?abi.ProcessName {
            return null;
        }
    };
    var routes: Routes = .{};
    var proxy = Proxy.init(t.io, t.allocator, undefined, gen);
    proxy.limit = 1;
    defer Proxy.testing.clearSessions(&proxy, error.Stopped);
    const flow = @import("proxy_test.zig").testSession(linux.IPPROTO.UDP, 443, 0).flow;
    var active: ?*Session = null;
    const s = try datagramSession(&proxy, &routes, flow, &active);
    try t.expect(s.phase == .blocked);
    active = null;
    try t.expect(try datagramSession(&proxy, &routes, flow, &active) == s and active == s);
    s.phase = .relay;
    _ = try datagramSession(&proxy, &routes, flow, &active);
    try t.expectEqual(1, routes.lookups);

    _ = table.epoch.fetchAdd(1, .release);
    routes.change = &table;
    _ = try datagramSession(&proxy, &routes, flow, &active);
    try t.expectEqual(1, s.transport.udp.domain_epoch);
    try t.expect(s.phase == .relay);
    routes.change = null;
    routes.cached.route.outbound = 2;
    _ = try datagramSession(&proxy, &routes, flow, &active);
    try t.expect(s.phase == .blocked);
    try t.expectEqual(2, s.intercepted.outbound);
    _ = try datagramSession(&proxy, &routes, flow, &active);
    try t.expectEqual(3, routes.lookups);

    // A queued route from before publication (or the same clock tick) cannot validate this epoch.
    table.published_ns.store(2, .monotonic);
    _ = table.epoch.fetchAdd(1, .release);
    _ = try datagramSession(&proxy, &routes, flow, &active);
    routes.cached.seen_ns = 2;
    _ = try datagramSession(&proxy, &routes, flow, &active);
    routes.cached.seen_ns = 3;
    routes.cached.route.outbound = 1;
    _ = try datagramSession(&proxy, &routes, flow, &active);
    try t.expectEqual(1, s.intercepted.outbound);
    _ = try datagramSession(&proxy, &routes, flow, &active);
    try t.expectEqual(6, routes.lookups);

    routes.guard = true;
    _ = try datagramSession(&proxy, &routes, flow, &active);
    routes.guard = false;
    s.phase = .waiting;
    _ = try datagramSession(&proxy, &routes, flow, &active);
    s.phase = .relay;
    s.generation = 0;
    routes.cached.ifindex = 0;
    _ = try datagramSession(&proxy, &routes, flow, &active);
    _ = try datagramSession(&proxy, &routes, flow, &active);
    try t.expectEqual(10, routes.lookups);
}

test "session identity survives failed replacement and is released on reclassification and teardown" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 1, "identity",
        \\{"gateway":{"wan":["wan"]},"route":{"rules":["MATCH,block"]}}
    );
    defer gen.release();
    gen.enabled = true;
    var controller: Controller = undefined;
    controller.guard = false;
    gen.controller = &controller;
    try t.checkAllAllocationFailures(t.allocator, checkIdentity, .{gen});
}

fn checkIdentity(gpa: Allocator, gen: *Generation) !void {
    const t = std.testing;
    var proxy = Proxy.init(t.io, gpa, undefined, gen);
    proxy.limit = 1;
    defer Proxy.testing.clearSessions(&proxy, error.Stopped);
    const flow = @import("proxy_test.zig").testSession(linux.IPPROTO.UDP, 443, 0).flow;
    const s = try proxy.create(flow, -1, .{});
    try proxy.begin(s, 1, null);
    try t.expect(s.process_name == null and s.target().domain == null);
    try s.setHost(gpa, "www.first.test");
    s.name_source = .sniff;
    try t.expectError(error.OutOfMemory, s.setHost(t.failing_allocator, "failed.test"));
    try t.expectEqualStrings("www.first.test", s.name.?);
    try t.expect(s.name_source == .sniff);
    try s.setHost(gpa, s.name.?[4..]);
    try t.expectEqualStrings("first.test", s.target().domain.?);
    try t.expect(s.name_source == .dns);
    s.name_source = .route_only;
    const local: abi.CachedRoute = .{ .ifindex = 0, .route = .{ .action = .proxy }, .seen_ns = 0 };
    var name: abi.ProcessName = .{ .bytes = @splat(1) };
    try reclassify(&proxy, s, local, name);
    try t.expect(s.name == null);
    name.bytes[0] = 2;
    try t.expect(!s.reusable(gen, local, name));
    try s.setProcess(gpa, name);
    try t.expect(s.reusable(gen, local, name));
    try s.setProcess(gpa, null);
    try t.expect(s.process_name == null);
    try s.setProcess(gpa, name);
    try reclassify(&proxy, s, local, name);
    try s.setHost(gpa, "last.test");
    s.name_source = .sniff;
}
