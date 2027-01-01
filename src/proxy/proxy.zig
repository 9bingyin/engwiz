const std = @import("std");
const linux = std.os.linux;
const EP = linux.EPOLL;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Allocator = std.mem.Allocator;
const Map = std.array_hash_map;
const abi = @import("../net/abi.zig");
const Controller = @import("../net/controller.zig");
const log = @import("../log.zig").scoped(.proxy);
const duration = @import("../log.zig").duration;
const errors = @import("../errors.zig");
const network = @import("../net/network.zig");
const descriptor = network.descriptor;
const retry = network.retry;
const sniff = @import("../sniff/sniff.zig");
const socks = @import("socks5.zig");
const resolver = @import("../dns/resolver.zig");
const transparent = @import("../net/transparent.zig");
const Proxy = @This();
const flags = linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
const idle_ms = transparent.udp_idle_ms;
const dial_ms = 10 * std.time.ms_per_s; // One deadline for connect and all SOCKS exchanges.
const half_close_idle_ms = std.time.ms_per_min;
const session = @import("session.zig");
const Session = session.Session;
const sniff_prefix_limit = 16 * 1024;
const Datagram = session.Datagram;
const never = session.never;
pub const Generation = session.Generation;

io: Io,
gpa: Allocator,
current: *Generation,
net: *const network.Network,
reload: i32 = -1,
pending: ?*Generation = null,
kept: usize = 0,
closed: usize = 0,
paused: Io.Event = .unset,
proceed: Io.Event = .unset,
ack: Io.Event = .unset,
exited: bool = false,
drained: bool = false,
cancelled: bool = false,
pool: transparent.Pool = .{},
thread: ?std.Thread = null,
wake: i32 = -1,
epoll: i32 = -1,
limit: usize = 0,
// IDs, unlike fds and pointers, cannot be reused within an epoll batch.
next_id: u64 = 4,
sessions: Map.Auto(u64, *Session) = .empty,
datagrams: Map.Auto(abi.Flow, *Session) = .empty,
owners: Map.Auto(abi.Flow, struct { ifindex: u32, count: u32 }) = .empty,
next_deadline: i64 = never,
warning: log.Warning = .{},
limit_warning: log.Warning = .{},
dial_warning: log.Warning = .{},
handshake_warning: log.Warning = .{},
relay_warning: log.Warning = .{},
udp_warning: log.Warning = .{},
drop_warning: log.Warning = .{},
release_warning: log.Warning = .{},

pub fn init(io: Io, gpa: Allocator, net: *const network.Network, gen: *Generation) Proxy {
    return .{ .io = io, .gpa = gpa, .net = net, .current = gen };
}

pub fn start(self: *Proxy) !void {
    if (self.thread != null) return error.AlreadyStarted;
    try self.launch();
    self.publish(self.current);
}

fn launch(self: *Proxy) !void {
    const net = self.net;
    // Reserve half the fd budget for DNS and the control plane. At most two
    // sockets per session plus a cached reply socket; bound live storage to 128 MiB.
    const budget = (try std.posix.getrlimit(.NOFILE)).cur / 2;
    // Two TCP tails (including any sniff prefix) or a UDP queue plus its last datagram.
    const per_flow = @sizeOf(Session) + @sizeOf(sniff.Session) + 2 * @sizeOf(Datagram) + session.Queue.max_metadata;
    // Only the current flow can cross the queue byte limit before releasing reassembly.
    const storage = 128 * 1024 * 1024 - sniff.Engine.reassembly_size;
    self.limit = @min((budget -| 4) / 3, storage / per_flow);
    if (self.limit == 0) return error.EMFILE;
    self.wake = try descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    errdefer self.closePoller();
    self.reload = try descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    self.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
    for ([_]i32{ self.wake, net.tcp, net.udp, self.reload }, 0..) |fd, id| try self.watch(fd, EP.CTL_ADD, EP.IN, id);
    try self.pool.start(self.io, self.gpa, net.ns, self.limit);
    errdefer self.pool.stop();
    self.paused.reset();
    self.exited = false;
    self.drained = false;
    self.thread = try std.Thread.spawn(.{}, run, .{self});
    self.paused.waitUncancelable(self.io);
}

// The event loop parks at a batch boundary. No session or old DNS lookup can
// race the final projection snapshot and link replacement.
pub fn stage(self: *Proxy, next: *Generation) !void {
    if (self.thread != null) {
        network.signal(self.reload);
        self.paused.waitUncancelable(self.io);
        if (self.exited and !self.reap()) return error.ProxyFailed;
    }
    if (self.thread == null) {
        if (!next.enabled) return;
        try self.launch();
    }
    errdefer self.publish(null);
    if (next.controller.guard and !self.current.controller.guard) {
        for (self.sessions.values()) |s| {
            if (s.index != 0) try self.claim(next.controller, s.flow, s.index);
        }
    }
}

pub fn publish(self: *Proxy, next: ?*Generation) void {
    if (self.thread == null) {
        self.kept = 0;
        self.closed = 0;
        if (next) |gen| self.current = gen;
        return;
    }
    self.pending = next;
    self.paused.reset();
    self.proceed.set(self.io);
    self.ack.waitUncancelable(self.io);
    self.ack.reset();
    if (self.cancelled) self.stop();
}

fn handoff(self: *Proxy, starting: bool) bool {
    self.paused.set(self.io);
    self.proceed.waitUncancelable(self.io);
    self.proceed.reset();
    if (self.pending) |next| {
        self.apply(next);
    } else {
        self.kept = self.sessions.count();
        self.closed = 0;
        if (!self.current.controller.guard) self.owners.clearRetainingCapacity();
    }
    self.cancelled = starting and self.pending == null;
    self.ack.set(self.io);
    return !self.cancelled;
}

fn apply(self: *Proxy, next: *Generation) void {
    self.current = next;
    if (!next.controller.guard) self.owners.clearRetainingCapacity();
    const before = self.sessions.count();
    var i = before;
    while (i != 0) {
        i -= 1;
        const s = self.sessions.values()[i];
        s.claimed = next.controller.guard and s.index != 0;
        if (!next.enabled and s.phase == .blocked) {
            self.closeSession(s, "reload", error.Disabled);
        } else if (s.transport == .tcp and s.phase == .relay) {
            s.revalidate(next) catch |err| {
                if (err != error.Blocked) self.warning.log(self.now(), "revalidate", err);
                self.closeSession(s, "reload", err);
            };
        }
    }
    self.kept = self.sessions.count();
    self.closed = before - self.kept;
}

pub fn failureFd(self: *const Proxy) i32 {
    return self.wake;
}

pub fn reap(self: *Proxy) bool {
    self.stop();
    return self.drained;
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
    if (self.reload >= 0) _ = linux.close(self.reload);
    self.reload = -1;
    self.epoll = -1;
    self.wake = -1;
    self.next_deadline = never;
}

fn now(self: *const Proxy) i64 {
    return Io.Clock.boot.now(self.io).toMilliseconds();
}

pub fn watch(self: *Proxy, fd: i32, op: u32, events: u32, id: u64) !void {
    var ev: linux.epoll_event = .{ .events = events, .data = .{ .u64 = id } };
    try errors.check(linux.epoll_ctl(self.epoll, op, fd, &ev));
}

fn clearSessions(self: *Proxy, reason: anyerror) void {
    for (self.sessions.values()) |s| {
        self.logClose(s, @tagName(s.phase), reason);
        s.destroy(self);
    }
    self.sessions.clearAndFree(self.gpa);
    self.datagrams.clearAndFree(self.gpa);
    self.owners.clearAndFree(self.gpa);
}

fn run(self: *Proxy) void {
    var reason: anyerror = error.Stopped;
    defer {
        self.clearSessions(reason);
        self.exited = true;
        network.signal(self.wake);
        self.paused.set(self.io);
    }
    if (!self.handoff(true)) return;
    self.serve() catch |err| {
        reason = err;
        log.err("event loop: {t}", .{err});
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
        const timeout = self.waitTimeout();
        // Old programs can still enqueue packets while the loop is parked.
        const draining = !self.current.enabled and self.sessions.count() == 0;
        const n = linux.epoll_wait(self.epoll, &events, events.len, if (draining) 0 else timeout);
        if (linux.errno(n) == .INTR) continue;
        try errors.check(n);
        if (draining and n == 0) {
            self.drained = true;
            return;
        }
        for (events[0..n]) |ev| {
            const id = ev.data.u64;
            switch (id) {
                0 => return,
                3 => {
                    var count: u64 = undefined;
                    const rc = linux.read(self.reload, std.mem.asBytes(&count), @sizeOf(u64));
                    if (retry(rc)) continue;
                    try errors.check(rc);
                    _ = self.handoff(false);
                },
                1, 2 => {
                    if (ev.events & (EP.ERR | EP.HUP) != 0) return error.ListenerFailed;
                    // Bound each listener to one epoll batch so established flows get a turn.
                    for (0..events.len) |_| {
                        var active: ?*Session = null;
                        const result = if (id == 1) self.accept(&active) else self.receive(&packet, &active);
                        result catch |err| {
                            if (active) |s| self.fail(s, err) else self.listenerError(err, id == 2);
                            if (err == error.EINTR) continue;
                            break;
                        };
                    }
                },
                else => {
                    const s = self.sessions.get(id & ~@as(u64, 1)) orelse continue;
                    self.ready(s, id & 1 != 0, &packet) catch |err| self.fail(s, err);
                },
            }
        }
    }
}

fn listenerError(self: *Proxy, err: anyerror, udp: bool) void {
    switch (err) {
        error.EAGAIN, error.EINTR, error.ECONNRESET, error.EPIPE => {},
        error.SessionLimit => self.limit_warning.log(self.now(), "session rejected", err),
        else => if (udp) self.drop(err) else self.warning.log(self.now(), "accept", err),
    }
}

fn fail(self: *Proxy, s: *Session, err: anyerror) void {
    if (err == error.Blocked and s.phase != .blocked) return self.closeSession(s, "reload", err);
    defer self.closeSession(s, @tagName(s.phase), err);
    if (err == error.Blocked or err == error.EINTR or err == error.EAGAIN) return;
    if (s.transport == .udp and err == error.EMSGSIZE) return self.drop(err);
    if (s.outbound != 0) {
        switch (s.phase) {
            .connecting => return self.dial_warning.log(self.now(), "SOCKS5 dial", err),
            .handshake, .resolving => return self.handshake_warning.log(self.now(), "SOCKS5 handshake", err),
            .relay => if (err != error.EndOfStream) self.relay_warning.log(self.now(), "SOCKS5 relay", err),
            else => {},
        }
        return;
    }
    switch (err) {
        error.ECONNRESET, error.EPIPE, error.EndOfStream => {},
        else => if (s.transport == .udp) self.drop(err) else self.warning.log(self.now(), "session", err),
    }
}

fn logClose(self: *Proxy, s: *const Session, phase: []const u8, reason: anyerror) void {
    if (!log.enabled(.debug)) return;
    log.debug("[{d} {f}] close {s} {t} tx={d} rx={d}", .{
        s.id, duration(self.now() - s.opened_ms), phase, reason, s.tx_bytes, s.rx_bytes,
    });
}

fn closeSession(self: *Proxy, s: *Session, phase: []const u8, reason: anyerror) void {
    self.logClose(s, phase, reason);
    self.remove(s);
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
            .sniffing => self.route(s, .not_applicable, time),
            .resolving => self.resolveNext(s, error.ETIMEDOUT),
            .connecting, .handshake => error.ETIMEDOUT,
            .blocked, .relay => {
                self.closeSession(s, @tagName(s.phase), if (s.transport == .udp) error.IdleTimeout else error.HalfCloseTimeout);
                continue;
            },
        };
        result catch |err| self.fail(s, err);
    }
}

fn remove(self: *Proxy, s: *Session) void {
    if (s.transport == .udp) _ = self.datagrams.swapRemove(s.flow);
    _ = self.sessions.swapRemove(s.id);
    if (self.sessions.count() == 0) self.next_deadline = never;
    s.destroy(self);
}

fn create(self: *Proxy, flow: abi.Flow, client: i32, intercepted: abi.Route) !*Session {
    if (self.sessions.count() >= self.limit) return error.SessionLimit;
    const s = try self.gpa.create(Session);
    errdefer self.gpa.destroy(s);
    s.* = .{
        .id = self.next_id,
        .opened_ms = self.now(),
        .flow = flow,
        .intercepted = intercepted,
        .front = .{ .fd = client },
        .transport = if (client >= 0) .{ .tcp = .{} } else .{ .udp = .{} },
        .target = .{ .ip = transparent.endpoint(flow.dst, flow.version, flow.dport) },
    };
    self.next_id += 2;
    try self.sessions.putNoClobber(self.gpa, s.id, s);
    errdefer _ = self.sessions.swapRemove(s.id);
    if (client < 0) try self.datagrams.putNoClobber(self.gpa, flow, s);
    return s;
}

fn accept(self: *Proxy, active: *?*Session) !void {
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

// A reused TCP tuple can be accepted before the previous session is removed.
fn claim(self: *Proxy, controller: *const Controller, flow: abi.Flow, index: u32) !void {
    const entry = try self.owners.getOrPutValue(self.gpa, flow, .{ .ifindex = index, .count = 0 });
    if (entry.found_existing) {
        if (entry.value_ptr.ifindex != index) return error.EEXIST;
    } else {
        errdefer _ = self.owners.swapRemove(flow);
        try controller.claim(flow, index);
    }
    entry.value_ptr.count += 1;
}

pub fn release(self: *Proxy, flow: abi.Flow) void {
    const owner = self.owners.getPtr(flow).?;
    owner.count -= 1;
    if (owner.count != 0) return;
    _ = self.owners.swapRemove(flow);
    self.current.controller.release(flow) catch |err| self.release_warning.log(self.now(), "release LAN flow", err);
}

fn begin(self: *Proxy, s: *Session, index: u32, process: ?abi.ProcessName) !void {
    const gen = self.current;
    s.gen = gen.retain();
    s.generation = gen.id;
    s.index = index;
    s.process_name = process;
    if (gen.controller.guard and index != 0) {
        try self.claim(gen.controller, s.flow, index);
        s.claimed = true;
    }
    if (gen.table) |table| {
        const snapshot = table.lookup(&s.name, s.address());
        s.target.domain = snapshot.host;
        s.projection = snapshot.projection;
    }
    if (try s.prepare(&gen.cfg, self.gpa, self.now())) |action| return self.dial(s, action);
    self.schedule(s, s.sniffer.?.deadline_ms);
    if (s.transport == .tcp) try s.front.interest(self, s.id, EP.IN);
}

fn route(self: *Proxy, s: *Session, result: sniff.Result, time: i64) !void {
    if (result != .found and log.enabled(.debug)) {
        log.debug("[{d} {f}] sniff {s}", .{
            s.id, duration(time - s.opened_ms), if (time >= s.sniffer.?.deadline_ms) "timeout" else "none",
        });
    }
    const action = try s.finishSniff(&s.gen.?.cfg, result);
    s.stopSniff(self.gpa);
    try self.dial(s, action);
}

pub const testing = if (@hasDecl(@import("root"), "engwiz_integration")) struct {
    pub const close = remove;

    pub fn open(proxy: *Proxy, key: abi.Flow, index: u32) !*Session {
        const s = blk: {
            const fd = try descriptor(linux.socket(linux.AF.INET, linux.SOCK.STREAM | flags, 0));
            errdefer _ = linux.close(fd);
            break :blk try proxy.create(key, fd, .{ .action = .proxy, .outbound = 1 });
        };
        errdefer proxy.remove(s);
        try proxy.begin(s, index, null);
        return s;
    }
} else void;

fn dial(self: *Proxy, s: *Session, action: abi.Route) !void {
    const outbound = if (action.action == .proxy) try s.gen.?.cfg.settings.outbound(action.outbound) else null;
    if (log.enabled(.info)) log.info("[{d} {f}] {f}", .{
        s.id, duration(self.now() - s.opened_ms), Session.RouteLog{ .session = s, .route = action },
    });
    const udp = s.transport == .udp;
    var peer = s.target.ip;
    switch (action.action) {
        .dns => unreachable,
        .block => {
            s.phase = .blocked;
            if (!udp or !self.current.enabled) return error.Blocked;
            return self.block(s);
        },
        .direct => if (udp) {
            s.phase = .connecting;
            return self.associate(s, peer);
        },
        .proxy => {
            const out = outbound.?;
            s.outbound = action.outbound;
            if (udp and !out.udp) {
                self.udp_warning.log(self.now(), "SOCKS5 UDP denied", error.UdpDisabled);
                return self.block(s);
            }
            peer = s.gen.?.nodes[s.outbound - 1];
        },
    }
    s.phase = .connecting;
    try s.front.interest(self, s.id, 0);
    self.schedule(s, self.now() + dial_ms);
    s.back.fd = try network.connect(peer, linux.SOCK.STREAM);
    try s.back.interest(self, s.id + 1, EP.OUT);
}

fn block(self: *Proxy, s: *Session) void {
    s.transport.udp.clear(self.gpa);
    s.releaseGeneration();
    s.phase = .blocked;
    self.schedule(s, self.now() + idle_ms);
}

fn ready(self: *Proxy, s: *Session, back: bool, packet: *Datagram) !void {
    switch (s.phase) {
        .sniffing => {
            const up = &s.transport.tcp.up;
            const n = linux.read(s.front.fd, packet, sniff_prefix_limit - up.end);
            if (retry(n)) return;
            try errors.check(n);
            const end = up.end + n;
            if (end > up.pending.len) {
                const capacity = @min(sniff_prefix_limit, @max(end, 2 * up.pending.len));
                up.pending = try self.gpa.realloc(up.pending, capacity);
            }
            @memcpy(up.pending[up.end..end], packet[0..n]);
            up.end = @intCast(end);
            const time = self.now();
            const result = try s.sniffer.?.feed(self.gpa, time, up.pending[0..end]);
            if (result == .need_more and n != 0 and end < sniff_prefix_limit) return;
            return self.route(s, result, time);
        },
        .connecting => {
            try network.checkConnect(s.back.fd);
            if (s.outbound == 0) return self.streamReady(s, packet);
            const gen = s.gen.?;
            const out = try gen.cfg.settings.outbound(s.outbound);
            const udp = s.transport == .udp;
            const target: socks.Target = if (udp) .{ .ip = switch (gen.nodes[s.outbound - 1]) {
                .ip4 => .{ .ip4 = .unspecified(0) },
                .ip6 => .{ .ip6 = .unspecified(0) },
            } } else s.target;
            s.phase = .{ .handshake = try .init(out, if (udp) .associate else .connect, target) };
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
            if (s.transport == .tcp) return self.pump(s, packet);
            if (back) return error.EndOfStream;
            return self.reply(s, packet);
        },
        .blocked => unreachable,
    }
    const handshake = &s.phase.handshake;
    const bound = try handshake.advance(s.back.fd) orelse
        return s.back.interest(self, s.id + 1, if (handshake.events() == linux.POLL.IN) EP.IN else EP.OUT);
    if (s.transport == .tcp) return self.streamReady(s, packet);
    const port = bound.ip.getPort();
    if (port == 0) return error.InvalidRelay;
    if (bound.domain) |host| {
        if (IpAddress.parse(host, port)) |ip| return self.associate(s, ip) else |_| {}
        const out = s.gen.?.cfg.settings.outbounds.values()[s.outbound - 1];
        const name = std.mem.cutScalarLast(u8, out.address, ':').?[0];
        if (!std.ascii.eqlIgnoreCase(host, name)) {
            // A distinct relay hostname is only known after ASSOCIATE. Never
            // call the unmarked system resolver after TCX is attached.
            // The relay name borrows handshake storage until the phase changes.
            const lookup = try resolver.Lookup.init(host, port, s.deadline);
            s.phase = .{ .resolving = lookup };
            try s.back.interest(self, s.id + 1, EP.IN);
            return self.resolveNext(s, error.NoNameServer);
        }
    } else switch (bound.ip) {
        inline else => |ip| if (!std.mem.allEqual(u8, &ip.bytes, 0)) return self.associate(s, bound.ip),
    }
    var relay = s.gen.?.nodes[s.outbound - 1];
    relay.setPort(port);
    try self.associate(s, relay);
}

// Try nameservers in system order, sharing the original handshake deadline.
fn resolveNext(self: *Proxy, s: *Session, reason: anyerror) !void {
    const lookup = &s.phase.resolving;
    const servers = if (s.gen.?.resolver) |*conf| conf.nameservers() else |err| return err;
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
        const fd = network.connect(server, linux.SOCK.DGRAM) catch |err| {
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

fn streamReady(self: *Proxy, s: *Session, packet: *Datagram) !void {
    try s.revalidate(self.current);
    s.phase = .relay;
    s.deadline = never;
    try self.pump(s, packet);
}

fn pump(self: *Proxy, s: *Session, packet: *Datagram) !void {
    const d = &s.transport.tcp;
    const up = try d.up.move(self.gpa, s.front.fd, s.back.fd, packet, &s.tx_bytes);
    const down = try d.down.move(self.gpa, s.back.fd, s.front.fd, packet, &s.rx_bytes);
    if (d.up.eof and d.down.eof) return error.EndOfStream;
    if ((d.up.eof or d.down.eof) and (up or down))
        self.schedule(s, self.now() + half_close_idle_ms);
    try s.front.interest(self, s.id, d.up.events(&d.down));
    try s.back.interest(self, s.id + 1, d.down.events(&d.up));
}

fn receive(self: *Proxy, packet: *Datagram, active: *?*Session) !void {
    const incoming = try transparent.receive(self.net.udp, packet);
    // TCX classifies every UDP datagram. Compare its decision, not the sniffed outbound.
    const cached = try self.current.controller.interceptedRoute(incoming.flow);
    const process = if (cached.ifindex == 0) try self.current.controller.process(incoming.flow) else null;
    const s = blk: {
        if (self.datagrams.get(incoming.flow)) |current| {
            if (current.reusable(self.current, cached, process)) {
                active.* = current;
                break :blk current;
            }
            if (current.generation != self.current.id)
                self.closeSession(current, "reload", error.GenerationChanged)
            else
                self.closeSession(current, @tagName(current.phase), error.RouteChanged);
        }
        const new = try self.create(incoming.flow, -1, cached.route);
        active.* = new;
        try self.begin(new, cached.ifindex, process);
        break :blk new;
    };
    const data = incoming.data;
    // The datagram completing reassembly still belongs to the sniffing window.
    const sniffing = s.sniffer != null;
    if (s.sniffer) |state| {
        const time = self.now();
        const result = try state.feed(self.gpa, time, data);
        if (result != .need_more) try self.route(s, result, time);
    }
    switch (s.phase) {
        .relay => {
            try self.sendDatagram(s, data);
            self.schedule(s, self.now() + idle_ms);
        },
        .blocked => self.schedule(s, self.now() + idle_ms),
        else => {
            if (!try s.transport.udp.append(self.gpa, data, sniffing))
                self.drop(error.PendingQueueFull);
            if (s.phase == .sniffing and s.transport.udp.full(true)) try self.route(s, .not_applicable, self.now());
        },
    }
}

fn associate(self: *Proxy, s: *Session, peer: IpAddress) !void {
    s.front.fd = try network.connect(peer, linux.SOCK.DGRAM);
    try s.front.interest(self, s.id, EP.IN);
    if (s.back.fd >= 0) {
        try s.back.interest(self, s.id + 1, EP.IN);
        if (log.enabled(.debug)) log.debug("[{d} {f}] associate relay={f}", .{ s.id, duration(self.now() - s.opened_ms), peer });
    }
    s.releaseGeneration();
    s.phase = .relay;
    self.schedule(s, self.now() + idle_ms);
    for (s.transport.udp.packets.items) |data| try self.sendDatagram(s, data);
    s.transport.udp.clear(self.gpa);
}

fn sendDatagram(self: *Proxy, s: *Session, data: []const u8) !void {
    var header: [socks.max_udp_header]u8 = undefined;
    const size = if (s.outbound == 0) 0 else try socks.udpHeader(&header, s.target);
    const vec = [_]std.posix.iovec_const{ .{ .base = &header, .len = size }, .{ .base = data.ptr, .len = data.len } };
    // Avoid passing an unmapped zero-length slice pointer (e.g. from gpa.dupe(u8, "")) to sendmsg.
    const msg: linux.msghdr_const = .{ .name = null, .namelen = 0, .iov = &vec, .iovlen = if (data.len == 0) 1 else 2, .control = null, .controllen = 0, .flags = 0 };
    network.sendDatagram(s.front.fd, &msg, size + data.len) catch |err| return self.datagramError(err);
    s.tx_bytes += data.len;
}

fn drop(self: *Proxy, err: anyerror) void {
    self.drop_warning.log(self.now(), "UDP packet dropped", err);
}

// Backpressure and MTU errors affect only the current datagram.
fn datagramError(self: *Proxy, err: anyerror) !void {
    switch (err) {
        error.EAGAIN, error.ENOBUFS, error.EMSGSIZE => self.drop(err),
        else => return err,
    }
}

fn reply(self: *Proxy, s: *Session, packet: *Datagram) !void {
    const n = linux.recvfrom(s.front.fd, packet, packet.len, linux.MSG.TRUNC, null, null);
    if (retry(n)) return;
    // Asynchronous ICMP Fragmentation Needed / Packet Too Big delivers EMSGSIZE on a connected UDP socket.
    errors.check(n) catch |err| return self.datagramError(err);
    if (n > packet.len) return self.drop(error.TruncatedDatagram);
    var data: []const u8 = packet[0..n];
    if (s.outbound != 0) {
        const response = socks.parseUdp(data) catch |err| return self.drop(err);
        if (response.target.ip.getPort() != s.target.ip.getPort()) return self.drop(error.UnexpectedSource);
        if (s.target.domain) |expected| {
            if (response.target.domain) |actual| {
                if (!std.ascii.eqlIgnoreCase(expected, actual)) return self.drop(error.UnexpectedSource);
            }
        } else {
            if (response.target.domain != null) return self.drop(error.UnexpectedSource);
            const origin = switch (response.target.ip) {
                .ip4 => response.target.ip,
                .ip6 => |ip| IpAddress.fromIp6(ip),
            };
            if (!s.target.ip.eql(&origin)) return self.drop(error.UnexpectedSource);
        }
        data = response.data;
    }
    const time = self.now();
    if (self.pool.send(s.flow, data, time)) {
        s.rx_bytes += data.len;
    } else |err| try self.datagramError(err);
    self.schedule(s, time + idle_ms);
}

test "reload counts retained UDP sessions and only closures made during apply" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 2, "disabled",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,direct"]}}
    );
    defer gen.release();
    var controller: Controller = undefined;
    controller.guard = false;
    gen.controller = &controller;
    var proxy = init(t.io, t.allocator, undefined, gen);
    proxy.limit = 2;
    defer proxy.clearSessions(error.Stopped);
    var flow = std.mem.zeroes(abi.Flow);
    flow.version = 4;
    flow.protocol = linux.IPPROTO.UDP;
    const blocked = try proxy.create(flow, -1, .{ .action = .block });
    blocked.phase = .blocked;
    flow.sport = 1;
    const relay = try proxy.create(flow, -1, .{});
    relay.phase = .relay;
    proxy.apply(gen);
    try t.expectEqual(1, proxy.kept);
    try t.expectEqual(1, proxy.closed);
    try t.expect(proxy.datagrams.get(flow) == relay);
    proxy.apply(gen);
    try t.expectEqual(1, proxy.kept);
    try t.expectEqual(0, proxy.closed);
}

test "TCP sniffing stops at EOF or 16 KiB without consuming later bytes" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 1, "prefix",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,block"]}}
    );
    defer gen.release();
    for ([_]bool{ true, false }) |eof|
        try t.checkAllAllocationFailures(t.allocator, checkPrefix, .{ gen, eof });
}

fn checkPrefix(gpa: Allocator, gen: *Generation, eof: bool) !void {
    const t = std.testing;
    var proxy = init(t.io, gpa, undefined, gen);
    proxy.limit = 1;
    defer proxy.clearSessions(error.Stopped);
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
    s.sniffer = try gpa.create(sniff.Session);
    s.sniffer.?.* = .{ .entries = &.{.{ .protocol = .http }}, .l4 = linux.IPPROTO.TCP, .port = 80, .deadline_ms = never };
    var scratch: Datagram = undefined;
    const data = "GET /" ++ @as([sniff_prefix_limit - 4]u8, @splat('a'));
    for ([_][]const u8{ data[0..9000], data[9000..9001] }) |chunk| {
        try t.expectEqual(chunk.len, linux.write(pair[1], chunk.ptr, chunk.len));
        try proxy.ready(s, false, &scratch);
    }
    if (eof) {
        try errors.check(linux.shutdown(pair[1], linux.SHUT.WR));
    } else {
        const rest = data[9001..];
        try t.expectEqual(rest.len, linux.write(pair[1], rest.ptr, rest.len));
    }
    try t.expectError(error.Blocked, proxy.ready(s, false, &scratch));
    const up = &s.transport.tcp.up;
    try t.expectEqual(if (eof) @as(usize, 9001) else sniff_prefix_limit, up.end);
    try t.expect(up.pending.len <= sniff_prefix_limit);
    try t.expectEqualSlices(u8, data[0..up.end], up.pending[0..up.end]);
    try t.expectEqual(@intFromBool(!eof), linux.read(pair[0], &scratch, scratch.len));
}

test "TCP pump drains simultaneous backpressure independently through epoll" {
    const t = std.testing;
    const fixtures = @import("proxy_test.zig");
    var proxy = init(t.io, t.allocator, undefined, undefined);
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
    defer d.up.clear(t.allocator);
    defer d.down.clear(t.allocator);
    var packet: Datagram = undefined;
    var upload: Datagram = undefined;
    var download: [32 * 1024]u8 = undefined;
    for (&upload, 0..) |*byte, i| byte.* = @truncate(i);
    for (&download, 0..) |*byte, i| byte.* = @truncate(~i);
    try t.expectEqual(upload.len, linux.write(front[1], &upload, upload.len));
    try t.expectEqual(download.len, linux.write(back[1], &download, download.len));
    try proxy.pump(&s, &packet);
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
            try proxy.ready(&s, to_back, &packet);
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
    s.sniffer = try t.allocator.create(sniff.Session);
    s.sniffer.?.* = .{ .entries = &.{.{ .protocol = .http }}, .l4 = linux.IPPROTO.TCP, .port = 80, .deadline_ms = never };
    const prefix = "GET / HTTP/1.1\r\nHost: exa";
    for ([_][]const u8{ prefix[0..20], prefix[20..] }) |chunk| {
        try t.expectEqual(chunk.len, linux.write(front[1], chunk.ptr, chunk.len));
        try proxy.ready(s, false, &packet);
        @memset(&packet, 0);
    }
    const up = &s.transport.tcp.up;
    try t.expect(up.pending.len > up.end);
    try t.expectEqualStrings(prefix, up.pending[0..up.end]);
    s.stopSniff(t.allocator);
    const rest = "mple.org\r\n\r\n";
    try t.expectEqual(rest.len, linux.write(front[1], rest, rest.len));
    try proxy.streamReady(s, &packet);
    try t.expectEqual(never, s.deadline);
    try t.expectEqual(prefix.len, s.tx_bytes);
    try t.expectEqual(0, s.transport.tcp.up.pending.len);
    try proxy.pump(s, &packet);
    try t.expectEqual(prefix.len + rest.len, s.tx_bytes);
    try t.expectEqual(s.tx_bytes, linux.read(back[1], &packet, packet.len));
    try t.expectEqualStrings(prefix ++ rest, packet[0..s.tx_bytes]);
    try errors.check(linux.shutdown(front[1], linux.SHUT.WR));
    try proxy.pump(s, &packet);
    try t.expect(s.deadline != never);
    try t.expectEqual(0, linux.read(back[1], &packet, packet.len));
    const near = proxy.now() + 1;
    proxy.schedule(s, near);
    try proxy.pump(s, &packet);
    try t.expectEqual(near, s.deadline);
    try errors.check(linux.write(back[1], "x", 1));
    try proxy.pump(s, &packet);
    var buf: [1]u8 = undefined;
    try t.expectEqual(1, linux.read(front[1], &buf, 1));
    try t.expectEqual(1, s.rx_bytes);
    proxy.expire(near);
    try t.expectEqual(1, proxy.sessions.count());
    proxy.expire(s.deadline);
    try t.expectEqual(0, proxy.sessions.count());
    try t.expectEqual(-1, proxy.waitTimeout());
    try t.expectEqual(0, linux.read(front[1], &buf, 1));
}
