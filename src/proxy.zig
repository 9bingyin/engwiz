const std = @import("std");
const linux = std.os.linux;
const EP = linux.EPOLL;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Allocator = std.mem.Allocator;
const Map = std.array_hash_map;
const abi = @import("abi.zig");
const config = @import("config.zig");
const Controller = @import("controller.zig");
const DomainTable = @import("dns.zig").DomainTable;
const wire = @import("dns_wire.zig");
const errors = @import("errors.zig");
const network = @import("network.zig");
const descriptor = network.descriptor;
const retry = network.retry;
const sniff = @import("sniff.zig");
const socks = @import("socks5.zig");
const transparent = @import("transparent.zig");
const Proxy = @This();
const flags = linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
const idle_ms = transparent.udp_idle_ms;
const dial_ms = 10 * std.time.ms_per_s; // One deadline for connect and all SOCKS exchanges.
const half_close_idle_ms = std.time.ms_per_min;
const never = std.math.maxInt(i64);
const Datagram = [std.math.maxInt(u16)]u8;

io: Io,
gpa: Allocator,
cfg: *const config.Config,
nodes: []IpAddress,
// Startup snapshot: never read resolv.conf on the relay event loop.
resolver: anyerror!Io.net.HostName.ResolvConf,
controller: *const Controller = undefined,
table: ?*DomainTable = null,
net: *const network.Network = undefined,
pool: transparent.Pool = .{},
thread: ?std.Thread = null,
wake: i32 = -1,
epoll: i32 = -1,
limit: usize = 0,
// IDs, unlike fds and pointers, cannot be reused within an epoll batch.
next_id: u64 = 4,
sessions: Map.Auto(u64, *Session) = .empty,
datagrams: Map.Auto(abi.Flow, *Session) = .empty,
next_deadline: i64 = never,
warning: errors.Warning = .{},
udp_warning: errors.Warning = .{},

pub fn init(io: Io, gpa: Allocator, cfg: *const config.Config) !Proxy {
    const nodes = try gpa.alloc(IpAddress, cfg.settings.outbounds.count());
    errdefer gpa.free(nodes);
    for (cfg.settings.outbounds.values(), nodes) |out, *node| node.* = try network.resolve(io, out.address);
    return .{ .io = io, .gpa = gpa, .cfg = cfg, .nodes = nodes, .resolver = Io.net.HostName.ResolvConf.init(io) };
}

pub fn deinit(self: *Proxy) void {
    self.stop();
    self.gpa.free(self.nodes);
}

pub fn start(self: *Proxy, net: *const network.Network, controller: *const Controller, table: ?*DomainTable) !void {
    if (self.thread != null) return error.AlreadyStarted;
    if (!self.cfg.policy.usesProxy()) return;
    self.net = net;
    self.controller = controller;
    self.table = table;
    // Reserve half the fd budget for DNS and the control plane. At most two
    // sockets per session plus a cached reply socket; bound live storage to 128 MiB.
    const budget = (try std.posix.getrlimit(.NOFILE)).cur / 2;
    const per_flow = @sizeOf(Session) + @sizeOf(sniff.Session) + 2 * @sizeOf(Datagram);
    self.limit = @min((budget -| 4) / 3, 128 * 1024 * 1024 / per_flow);
    if (self.limit == 0) return error.EMFILE;
    self.wake = try descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    errdefer self.closePoller();
    self.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
    for ([_]i32{ self.wake, net.tcp, net.udp }, 0..) |fd, id| try self.watch(fd, EP.CTL_ADD, EP.IN, id);
    try self.pool.start(self.io, self.gpa, net.ns, self.limit);
    errdefer self.pool.stop();
    self.thread = try std.Thread.spawn(.{}, run, .{self});
}

pub fn failureFd(self: *const Proxy) i32 {
    return self.wake;
}

pub fn stop(self: *Proxy) void {
    const thread = self.thread orelse return;
    network.signal(self.wake);
    thread.join();
    self.thread = null;
    self.pool.stop();
    self.closePoller();
}

fn closePoller(self: *Proxy) void {
    if (self.epoll >= 0) _ = linux.close(self.epoll);
    _ = linux.close(self.wake);
    self.epoll = -1;
    self.wake = -1;
    self.next_deadline = never;
}

fn now(self: *const Proxy) i64 {
    return Io.Clock.boot.now(self.io).toMilliseconds();
}

fn watch(self: *Proxy, fd: i32, op: u32, events: u32, id: u64) !void {
    var ev: linux.epoll_event = .{ .events = events, .data = .{ .u64 = id } };
    try errors.check(linux.epoll_ctl(self.epoll, op, fd, &ev));
}

fn run(self: *Proxy) void {
    defer {
        for (self.sessions.values()) |s| s.destroy(self.gpa);
        self.sessions.deinit(self.gpa);
        self.datagrams.deinit(self.gpa);
        self.sessions = .empty;
        self.datagrams = .empty;
    }
    self.serve() catch |err| {
        std.log.err("proxy event loop: {t}", .{err});
        network.signal(self.wake);
    };
}

fn waitTimeout(self: *Proxy) i32 {
    const time = self.now();
    if (time >= self.next_deadline) self.expire(time);
    const deadline = @min(self.next_deadline, self.pool.expire(time) orelse never);
    if (deadline == never) return -1;
    return @intCast(std.math.clamp(deadline - self.now(), 0, std.math.maxInt(i32)));
}

fn serve(self: *Proxy) !void {
    var events: [64]linux.epoll_event = undefined;
    var packet: Datagram = undefined;
    while (true) {
        const n = linux.epoll_wait(self.epoll, &events, events.len, self.waitTimeout());
        if (linux.errno(n) == .INTR) continue;
        try errors.check(n);
        for (events[0..n]) |ev| {
            const id = ev.data.u64;
            switch (id) {
                0 => return,
                1, 2 => {
                    if (ev.events & (EP.ERR | EP.HUP) != 0) return error.ListenerFailed;
                    // Bound each listener to one epoll batch so established flows get a turn.
                    for (0..events.len) |_| {
                        const result = if (id == 1) self.accept() else self.receive(&packet);
                        result catch |err| {
                            if (err == error.EINTR) continue;
                            self.report(err);
                            break;
                        };
                    }
                },
                else => {
                    const s = self.sessions.get(id & ~@as(u64, 1)) orelse continue;
                    self.ready(s, id & 1 != 0, &packet) catch |err| {
                        self.remove(s);
                        self.report(err);
                    };
                },
            }
        }
    }
}

fn report(self: *Proxy, err: anyerror) void {
    switch (err) {
        error.EAGAIN, error.EINTR, error.ECONNRESET, error.EPIPE, error.EndOfStream, error.Blocked => {},
        else => self.warning.log(self.now(), "proxy", err),
    }
}

fn schedule(self: *Proxy, s: *Session, deadline: i64) void {
    s.deadline = deadline;
    self.next_deadline = @min(self.next_deadline, deadline);
}

fn expire(self: *Proxy, time: i64) void {
    self.next_deadline = never;
    var i = self.sessions.count();
    while (i > 0) {
        i -= 1;
        const s = self.sessions.values()[i];
        if (s.deadline > time) {
            self.next_deadline = @min(self.next_deadline, s.deadline);
            continue;
        }
        const result = switch (s.phase) {
            .sniffing => self.route(s, .not_applicable),
            .resolving => self.resolveNext(s, error.ETIMEDOUT),
            else => {
                self.remove(s);
                continue;
            },
        };
        result catch |err| {
            self.remove(s);
            self.report(err);
        };
    }
}

const Socket = struct {
    fd: i32 = -1,
    events: u32 = 0,

    fn interest(self: *Socket, proxy: *Proxy, id: u64, events: u32) !void {
        if (events == self.events) return;
        const op: u32 = if (events == 0) EP.CTL_DEL else if (self.events == 0) EP.CTL_ADD else EP.CTL_MOD;
        try proxy.watch(self.fd, op, events, id);
        self.events = events;
    }
};

const Session = struct {
    id: u64,
    flow: abi.Flow,
    phase: union(enum) { sniffing, connecting, handshake, resolving: RelayLookup, relay, blocked } = .sniffing,
    deadline: i64 = never,
    // Front is the accepted TCP or connected UDP socket. Back is always TCP:
    // upstream transport for streams, association control for proxied datagrams.
    front: Socket = .{},
    back: Socket = .{},
    target: socks.Target,
    name: [std.Io.net.HostName.max_len]u8 = undefined,
    intercepted: abi.Route,
    projection: ?abi.Projection = null,
    outbound: u32 = 0,
    handshake: socks.Handshake = undefined,
    sniffer: ?*sniff.Session = null,
    stream: ?*Duplex = null,
    queue: Queue = .{},

    fn address(self: *const Session) abi.Address {
        return .{ .ip = self.flow.dst, .version = self.flow.version };
    }

    fn setHost(self: *Session, name: []const u8) void {
        const dest = self.name[0..name.len];
        @memcpy(dest, name);
        self.target.domain = dest;
    }

    fn destroy(self: *Session, gpa: Allocator) void {
        if (self.front.fd >= 0) _ = linux.close(self.front.fd);
        if (self.back.fd >= 0) _ = linux.close(self.back.fd);
        if (self.sniffer) |state| gpa.destroy(state);
        if (self.stream) |stream| gpa.destroy(stream);
        self.queue.clear(gpa);
        gpa.destroy(self);
    }
};

fn remove(self: *Proxy, s: *Session) void {
    if (s.stream == null) _ = self.datagrams.swapRemove(s.flow);
    _ = self.sessions.swapRemove(s.id);
    if (self.sessions.count() == 0) self.next_deadline = never;
    s.destroy(self.gpa);
}

fn create(self: *Proxy, flow: abi.Flow, client: i32, intercepted: abi.Route) !*Session {
    if (self.sessions.count() >= self.limit) return error.SessionLimit;
    const s = try self.gpa.create(Session);
    errdefer self.gpa.destroy(s);
    s.* = .{
        .id = self.next_id,
        .flow = flow,
        .intercepted = intercepted,
        .front = .{ .fd = client },
        .target = .{ .ip = transparent.endpoint(flow.dst, flow.version, flow.dport) },
    };
    self.next_id += 2;
    try self.sessions.putNoClobber(self.gpa, s.id, s);
    errdefer _ = self.sessions.swapRemove(s.id);
    if (client >= 0) {
        s.stream = try self.gpa.create(Duplex);
        s.stream.?.* = .{};
    } else try self.datagrams.putNoClobber(self.gpa, flow, s);
    return s;
}

// Use the keepalive policy of each socket's network namespace.
fn keepAlive(fd: i32) !void {
    try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.KEEPALIVE, std.mem.asBytes(&@as(i32, 1)));
}

fn accept(self: *Proxy) !void {
    const fd = try descriptor(linux.accept4(self.net.tcp, null, null, flags));
    const s = blk: {
        errdefer _ = linux.close(fd);
        try keepAlive(fd);
        const flow = try transparent.tcpFlow(fd);
        break :blk try self.create(flow, fd, try self.controller.interceptedRoute(flow));
    };
    errdefer self.remove(s);
    try self.begin(s);
}

fn begin(self: *Proxy, s: *Session) !void {
    if (self.table) |table| {
        const snapshot = table.lookup(&s.name, s.address());
        s.target.domain = snapshot.host;
        s.projection = snapshot.projection;
    }
    const state = try self.cfg.beginSniff(s.target.domain, s.projection, s.address(), s.flow.protocol, s.target.ip.getPort(), self.now());
    if (state) |value| {
        const sniffer = try self.gpa.create(sniff.Session);
        s.sniffer = sniffer;
        sniffer.* = value;
        self.schedule(s, value.deadline_ms);
        if (s.stream != null) try s.front.interest(self, s.id, EP.IN);
    } else if (s.intercepted.outbound != 0) {
        try self.dial(s, s.intercepted);
    } else try self.route(s, .not_applicable);
}

fn route(self: *Proxy, s: *Session, result: sniff.Result) !void {
    var protocol: ?sniff.Protocol = null;
    if (result == .found) {
        protocol = result.found.protocol;
        if (result.found.domain) |name| s.setHost(name);
    }
    if (s.sniffer) |state| self.gpa.destroy(state);
    s.sniffer = null;
    const action = try self.cfg.policy.matchProjected(s.target.domain, s.projection, s.address(), s.flow.protocol, s.target.ip.getPort(), protocol);
    try self.dial(s, action);
}

fn connect(address: IpAddress, kind: u32) !i32 {
    var addr: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&address, &addr);
    const fd = try descriptor(linux.socket(addr.any.family, kind | flags, 0));
    errdefer _ = linux.close(fd);
    try network.markBypass(fd);
    if (kind == linux.SOCK.STREAM) try keepAlive(fd);
    const rc = linux.connect(fd, &addr.any, len);
    if (kind != linux.SOCK.STREAM or linux.errno(rc) != .INPROGRESS) try errors.check(rc);
    return fd;
}

fn dial(self: *Proxy, s: *Session, action: abi.Route) !void {
    const udp = s.stream == null;
    var peer = s.target.ip;
    switch (action.action) {
        .block => {
            if (!udp) return error.Blocked;
            return self.block(s);
        },
        .direct => if (udp) return self.associate(s, peer),
        .proxy => {
            if (action.outbound == 0 or action.outbound > self.nodes.len) return error.InvalidOutbound;
            s.outbound = action.outbound;
            const out = &self.cfg.settings.outbounds.values()[s.outbound - 1];
            if (udp and !out.udp) {
                self.udp_warning.log(self.now(), "SOCKS5 UDP denied", error.UdpDisabled);
                return self.block(s);
            }
            peer = self.nodes[s.outbound - 1];
            const target: socks.Target = if (udp) .{ .ip = switch (peer) {
                .ip4 => .{ .ip4 = .unspecified(0) },
                .ip6 => .{ .ip6 = .unspecified(0) },
            } } else s.target;
            s.handshake = try .init(out, if (udp) .associate else .connect, target);
        },
    }
    try s.front.interest(self, s.id, 0);
    s.phase = .connecting;
    self.schedule(s, self.now() + dial_ms);
    s.back.fd = try connect(peer, linux.SOCK.STREAM);
    try s.back.interest(self, s.id + 1, EP.OUT);
}

fn block(self: *Proxy, s: *Session) void {
    s.queue.clear(self.gpa);
    s.phase = .blocked;
    self.schedule(s, self.now() + idle_ms);
}

fn ready(self: *Proxy, s: *Session, back: bool, packet: *Datagram) !void {
    switch (s.phase) {
        .sniffing => {
            const pipe = &s.stream.?.up;
            const rest = pipe.bytes[pipe.end..];
            const n = linux.read(s.front.fd, rest.ptr, rest.len);
            if (retry(n)) return;
            try errors.check(n);
            pipe.end += n;
            const result = s.sniffer.?.feed(self.now(), pipe.bytes[0..pipe.end]);
            if (result == .need_more and n != 0 and pipe.end < pipe.bytes.len) return;
            return self.route(s, result);
        },
        .connecting => {
            try network.checkConnect(s.back.fd);
            if (s.outbound == 0) return self.streamReady(s);
            s.phase = .handshake;
        },
        .handshake => {},
        .resolving => |*lookup| {
            if (back) return error.EndOfStream;
            const result = lookup.finish(self.gpa, s.front.fd, packet) catch |err| switch (err) {
                error.NoAddressReturned, error.NameNotFound, error.OutOfMemory => return err,
                else => return self.resolveNext(s, err),
            };
            const address = result orelse return;
            _ = linux.close(s.front.fd);
            s.front = .{};
            return self.associate(s, address);
        },
        .relay => {
            if (s.stream != null) return self.pump(s);
            if (back) return error.EndOfStream;
            return self.reply(s, packet);
        },
        .blocked => unreachable,
    }
    const bound = try s.handshake.advance(s.back.fd) orelse
        return s.back.interest(self, s.id + 1, if (s.handshake.events() == linux.POLL.IN) EP.IN else EP.OUT);
    if (s.stream != null) return self.streamReady(s);
    const port = bound.ip.getPort();
    if (port == 0) return error.InvalidRelay;
    if (bound.domain) |host| {
        if (IpAddress.parse(host, port)) |ip| return self.associate(s, ip) else |_| {}
        const out = self.cfg.settings.outbounds.values()[s.outbound - 1];
        const name = std.mem.cutScalarLast(u8, out.address, ':').?[0];
        if (!std.ascii.eqlIgnoreCase(host, name)) {
            // A distinct relay hostname is only known after ASSOCIATE. Never
            // call the unmarked system resolver after TCX is attached.
            try Io.net.HostName.validate(host);
            s.phase = .{ .resolving = .{ .host = host, .port = port, .deadline = s.deadline } };
            try s.back.interest(self, s.id + 1, EP.IN);
            return self.resolveNext(s, error.NoNameServer);
        }
    } else switch (bound.ip) {
        inline else => |ip| if (!std.mem.allEqual(u8, &ip.bytes, 0)) return self.associate(s, bound.ip),
    }
    var relay = self.nodes[s.outbound - 1];
    relay.setPort(port);
    try self.associate(s, relay);
}

// Try nameservers in system order, sharing the original handshake deadline.
fn resolveNext(self: *Proxy, s: *Session, reason: anyerror) !void {
    const lookup = &s.phase.resolving;
    const servers = if (self.resolver) |*conf| conf.nameservers() else |err| return err;
    var failure = reason;
    if (s.front.fd >= 0) {
        _ = linux.close(s.front.fd);
        s.front = .{};
    }
    while (lookup.next < servers.len) {
        const time = self.now();
        if (time >= lookup.deadline) return error.ETIMEDOUT;
        const remaining: i64 = @intCast(servers.len - lookup.next);
        const server = servers[lookup.next];
        lookup.next += 1;
        const fd = connect(server, linux.SOCK.DGRAM) catch |err| {
            failure = err;
            continue;
        };
        lookup.start(self.io, fd) catch |err| {
            _ = linux.close(fd);
            failure = err;
            continue;
        };
        s.front.fd = fd;
        self.schedule(s, time + @divTrunc(lookup.deadline - time, remaining));
        return s.front.interest(self, s.id, EP.IN);
    }
    return failure;
}

const RelayLookup = struct {
    const DnsRecord = Io.net.HostName.DnsRecord;

    host: []const u8, // Borrowed from the completed SOCKS handshake.
    port: u16,
    deadline: i64,
    next: usize = 0,
    question: wire.Question = undefined,
    pending: [2]bool = .{ true, true },
    failure: ?anyerror = null,

    fn start(self: *RelayLookup, io: Io, fd: i32) !void {
        var buf: [12 + 255 + 4]u8 = @splat(0);
        io.random(buf[0..2]);
        buf[2] = 1;
        buf[5] = 1;
        var pos: usize = 12;
        var labels = std.mem.splitScalar(u8, std.mem.cutSuffix(u8, self.host, ".") orelse self.host, '.');
        while (labels.next()) |label| {
            buf[pos] = @intCast(label.len);
            pos += 1;
            @memcpy(buf[pos..][0..label.len], label);
            pos += label.len;
        }
        const msg = buf[0 .. pos + 5];
        buf[pos + 2] = @backingInt(DnsRecord.A);
        buf[pos + 4] = 1;
        self.question = try wire.query(msg);
        const vec = [_]std.posix.iovec_const{.{ .base = msg.ptr, .len = msg.len }};
        const header: linux.msghdr_const = .{
            .name = null,
            .namelen = 0,
            .iov = &vec,
            .iovlen = vec.len,
            .control = null,
            .controllen = 0,
            .flags = 0,
        };
        try network.sendDatagram(fd, &header, msg.len);
        buf[1] ^= 1;
        buf[pos + 2] = @backingInt(DnsRecord.AAAA);
        try network.sendDatagram(fd, &header, msg.len);
        self.pending = .{ true, true };
        self.failure = null;
    }

    fn finish(self: *RelayLookup, gpa: Allocator, fd: i32, packet: *Datagram) !?IpAddress {
        const n = linux.read(fd, packet, packet.len);
        if (retry(n)) return null;
        try errors.check(n);
        if (n < 12) return null;
        var q = self.question;
        const family = std.mem.readInt(u16, packet[0..2], .big) ^ q.id;
        if (family > 1 or !self.pending[family]) return null;
        if (family == 1) {
            q.id ^= 1;
            q.qtype = @backingInt(DnsRecord.AAAA);
        }
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        for (try wire.response(arena.allocator(), &q, packet[0..n])) |record| {
            const a = record.address;
            if ((a.version == 4) == (q.qtype == @backingInt(DnsRecord.A)))
                return transparent.endpoint(a.ip, a.version, std.mem.nativeToBig(u16, self.port));
        }
        self.pending[family] = false;
        if (packet[2] & 2 != 0) {
            self.failure = error.TruncatedDnsReply;
        } else switch (packet[3] & 15) {
            0 => {},
            3 => self.failure = error.NameNotFound,
            else => self.failure = error.DnsQueryFailed,
        }
        if (self.pending[0] or self.pending[1]) return null;
        return self.failure orelse error.NoAddressReturned;
    }
};

test "UDP relay name resolves from matching A or AAAA reply without blocking for the other family" {
    const t = std.testing;
    for ([_]IpAddress{ .{ .ip4 = .loopback(1081) }, .{ .ip6 = .loopback(1081) } }) |relay| {
        var fds: [2]i32 = undefined;
        try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | flags, 0, &fds));
        defer for (fds) |fd| {
            _ = linux.close(fd);
        };
        var lookup: RelayLookup = .{ .host = "Relay.test.", .port = 1081, .deadline = never };
        try lookup.start(t.io, fds[0]);
        var buf: Datagram = undefined;
        try t.expect(try lookup.finish(t.allocator, fds[0], &buf) == null);
        for ([_]u8{ 1, 28 }) |kind| {
            const n = linux.read(fds[1], &buf, buf.len);
            try errors.check(n);
            const q = try wire.query(buf[0..n]);
            try t.expectEqualStrings("relay.test", q.name());
            try t.expectEqual(kind, q.qtype);
            if ((kind == 1) != (relay == .ip4)) continue;
            const ip: []const u8 = switch (relay) {
                inline else => |*addr| &addr.bytes,
            };
            buf[2] = 0x81;
            buf[7] = 1;
            buf[n..][0..12].* = .{ 0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 60, 0, @intCast(ip.len) };
            @memcpy(buf[n + 12 ..][0..ip.len], ip);
            try errors.check(linux.write(fds[1], &buf, n + 12 + ip.len));
        }
        try t.expectEqualDeep(relay, (try lookup.finish(t.allocator, fds[0], &buf)).?);
    }
}

test "UDP relay waits for distinct replies and stops immediately on two negative answers" {
    const t = std.testing;
    var fds: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | flags, 0, &fds));
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    var buf: Datagram = undefined;
    var packet: [512]u8 = undefined;
    var lookup: RelayLookup = .{ .host = "relay.test", .port = 1081, .deadline = never };
    for ([_]u16{ 0x8180, 0x8183, 0x8380, 0x8182 }, [_]anyerror{ error.NoAddressReturned, error.NameNotFound, error.TruncatedDnsReply, error.DnsQueryFailed }) |status, failure| {
        try lookup.start(t.io, fds[0]);
        for (0..2) |i| {
            const n = linux.read(fds[1], &packet, packet.len);
            try errors.check(n);
            std.mem.writeInt(u16, packet[2..4], status, .big);
            try errors.check(linux.write(fds[1], &packet, n));
            if (i == 0) {
                try t.expect(try lookup.finish(t.allocator, fds[0], &buf) == null);
                try errors.check(linux.write(fds[1], &packet, n));
                try t.expect(try lookup.finish(t.allocator, fds[0], &buf) == null);
            } else try t.expectError(failure, lookup.finish(t.allocator, fds[0], &buf));
        }
    }
}

const Pipe = struct {
    bytes: [16 * 1024]u8 = undefined,
    start: usize = 0,
    end: usize = 0,
    eof: bool = false,

    fn move(self: *Pipe, src: i32, dst: i32) !bool {
        if (self.eof) return false;
        const reading = self.end == 0;
        if (reading) {
            const n = linux.read(src, &self.bytes, self.bytes.len);
            if (retry(n)) return false;
            try errors.check(n);
            if (n == 0) {
                self.eof = true;
                const rc = linux.shutdown(dst, linux.SHUT.WR);
                if (linux.errno(rc) != .NOTCONN) try errors.check(rc);
                return true;
            }
            self.end = n;
        }
        const data = self.bytes[self.start..self.end];
        const n = linux.sendto(dst, data.ptr, data.len, linux.MSG.NOSIGNAL, null, 0);
        if (retry(n)) return reading;
        try errors.check(n);
        if (n == 0) return error.ShortWrite;
        self.start += n;
        if (self.start == self.end) {
            self.start = 0;
            self.end = 0;
        }
        return true;
    }

    fn events(read: *const Pipe, write: *const Pipe) u32 {
        var mask: u32 = if (!read.eof and read.end == 0) EP.IN else 0;
        if (write.end != 0) mask |= EP.OUT;
        return mask;
    }
};

const Duplex = struct { up: Pipe = .{}, down: Pipe = .{} };

fn streamReady(self: *Proxy, s: *Session) !void {
    s.phase = .relay;
    s.deadline = never;
    try self.pump(s);
}

fn pump(self: *Proxy, s: *Session) !void {
    const d = s.stream.?;
    const up = try d.up.move(s.front.fd, s.back.fd);
    const down = try d.down.move(s.back.fd, s.front.fd);
    if (d.up.eof and d.down.eof) return error.EndOfStream;
    if ((d.up.eof or d.down.eof) and (up or down))
        self.schedule(s, self.now() + half_close_idle_ms);
    try s.front.interest(self, s.id, d.up.events(&d.down));
    try s.back.interest(self, s.id + 1, d.down.events(&d.up));
}

test "half-closed relay refreshes on progress only and releases the session at idle expiry" {
    const t = std.testing;
    var proxy: Proxy = .{
        .io = t.io,
        .gpa = t.allocator,
        .cfg = undefined,
        .nodes = &.{},
        .resolver = error.NoNameServer,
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
    try proxy.streamReady(s);
    try t.expectEqual(never, s.deadline);
    try errors.check(linux.shutdown(front[1], linux.SHUT.WR));
    try proxy.pump(s);
    try t.expect(s.deadline != never);
    const near = proxy.now() + 1;
    proxy.schedule(s, near);
    try proxy.pump(s);
    try t.expectEqual(near, s.deadline);
    try errors.check(linux.write(back[1], "x", 1));
    try proxy.pump(s);
    var buf: [1]u8 = undefined;
    try t.expectEqual(1, linux.read(front[1], &buf, 1));
    proxy.expire(near);
    try t.expectEqual(1, proxy.sessions.count());
    proxy.expire(s.deadline);
    try t.expectEqual(0, proxy.sessions.count());
    try t.expectEqual(-1, proxy.waitTimeout());
    try t.expectEqual(0, linux.read(front[1], &buf, 1));
}

const Queue = struct {
    packets: [8][]u8 = undefined,
    count: usize = 0,
    bytes: usize = 0,

    fn clear(self: *Queue, gpa: Allocator) void {
        for (self.packets[0..self.count]) |data| gpa.free(data);
        self.count = 0;
        self.bytes = 0;
    }

    fn full(self: *const Queue) bool {
        return self.count == self.packets.len or self.bytes >= @sizeOf(Datagram);
    }

    fn append(self: *Queue, gpa: Allocator, data: []const u8) !bool {
        // Admit the complete datagram that reaches the byte budget, then stop.
        if (self.full()) return false;
        self.packets[self.count] = try gpa.dupe(u8, data);
        self.count += 1;
        self.bytes += data.len;
        return true;
    }
};

test "pending UDP preserves the last packet across byte and count thresholds" {
    const t = std.testing;
    var q: Queue = .{};
    defer q.clear(t.allocator);
    const payload: Datagram = @splat(7);
    try t.expect(try q.append(t.allocator, payload[0 .. payload.len - 1]));
    try t.expect(try q.append(t.allocator, "last"));
    try t.expect(!try q.append(t.allocator, "overflow"));
    try t.expectEqualStrings("last", q.packets[1]);
    q.clear(t.allocator);
    for (0..q.packets.len) |i| try t.expect(try q.append(t.allocator, payload[0..i]));
    try t.expect(!try q.append(t.allocator, ""));
    for (q.packets, 0..) |packet, i| try t.expectEqual(i, packet.len);
}

fn receive(self: *Proxy, packet: *Datagram) !void {
    const incoming = try transparent.receive(self.net.udp, packet);
    // TCX classifies every UDP datagram. Compare its decision, not the sniffed outbound.
    const intercepted = try self.controller.interceptedRoute(incoming.flow);
    const s = blk: {
        if (self.datagrams.get(incoming.flow)) |current| {
            if (std.meta.eql(current.intercepted, intercepted)) break :blk current;
            self.remove(current);
        }
        const new = try self.create(incoming.flow, -1, intercepted);
        errdefer self.remove(new);
        try self.begin(new);
        break :blk new;
    };
    errdefer self.remove(s);
    const data = incoming.data;
    if (s.sniffer) |state| {
        const result = state.feed(self.now(), data);
        if (result != .need_more) try self.route(s, result);
    }
    switch (s.phase) {
        .relay => {
            try self.sendDatagram(s, data);
            self.schedule(s, self.now() + idle_ms);
        },
        .blocked => self.schedule(s, self.now() + idle_ms),
        else => {
            if (!try s.queue.append(self.gpa, data))
                self.warning.log(self.now(), "UDP packet dropped", error.PendingQueueFull);
            if (s.phase == .sniffing and s.queue.full()) try self.route(s, .not_applicable);
        },
    }
}

fn associate(self: *Proxy, s: *Session, peer: IpAddress) !void {
    s.front.fd = try connect(peer, linux.SOCK.DGRAM);
    try s.front.interest(self, s.id, EP.IN);
    if (s.back.fd >= 0) try s.back.interest(self, s.id + 1, EP.IN);
    s.phase = .relay;
    self.schedule(s, self.now() + idle_ms);
    for (s.queue.packets[0..s.queue.count]) |data| try self.sendDatagram(s, data);
    s.queue.clear(self.gpa);
}

fn sendDatagram(self: *Proxy, s: *const Session, data: []const u8) !void {
    var header: [socks.max_udp_header]u8 = undefined;
    const size = if (s.outbound == 0) 0 else try socks.udpHeader(&header, s.target);
    const vec = [_]std.posix.iovec_const{ .{ .base = &header, .len = size }, .{ .base = data.ptr, .len = data.len } };
    const msg: linux.msghdr_const = .{ .name = null, .namelen = 0, .iov = &vec, .iovlen = vec.len, .control = null, .controllen = 0, .flags = 0 };
    network.sendDatagram(s.front.fd, &msg, size + data.len) catch |err| try self.datagramError(err);
}

// Backpressure and MTU errors affect only the current datagram.
fn datagramError(self: *Proxy, err: anyerror) !void {
    switch (err) {
        error.EAGAIN, error.ENOBUFS, error.EMSGSIZE => self.warning.log(self.now(), "UDP packet dropped", err),
        else => return err,
    }
}

fn reply(self: *Proxy, s: *Session, packet: *Datagram) !void {
    const n = linux.recvfrom(s.front.fd, packet, packet.len, linux.MSG.TRUNC, null, null);
    if (retry(n)) return;
    try errors.check(n);
    if (n > packet.len) return;
    var data: []const u8 = packet[0..n];
    if (s.outbound != 0) {
        const response = socks.parseUdp(data) catch return;
        if (response.target.ip.getPort() != s.target.ip.getPort()) return;
        if (s.target.domain) |expected| {
            if (response.target.domain) |actual| {
                if (!std.ascii.eqlIgnoreCase(expected, actual)) return;
            }
        } else {
            if (response.target.domain != null) return;
            const origin = switch (response.target.ip) {
                .ip4 => response.target.ip,
                .ip6 => |ip| IpAddress.fromIp6(ip),
            };
            if (!s.target.ip.eql(&origin)) return;
        }
        data = response.data;
    }
    const time = self.now();
    self.pool.send(s.flow, data, time) catch |err| try self.datagramError(err);
    self.schedule(s, time + idle_ms);
}
