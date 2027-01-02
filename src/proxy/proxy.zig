const std = @import("std");
const linux = std.os.linux;
const EP = linux.EPOLL;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Allocator = std.mem.Allocator;
const Map = std.array_hash_map;
const abi = @import("../net/abi.zig");
const Controller = @import("../net/controller.zig");
const DomainTable = @import("../dns/service.zig").DomainTable;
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
const Association = session.Association;
const dial_ms = 10 * std.time.ms_per_s; // One deadline for connect and all SOCKS exchanges.
const half_close_idle_ms = std.time.ms_per_min;
const session = @import("session.zig");
const Session = session.Session;
const sniff_prefix_limit = 16 * 1024;
const buffer_high = 128 * 1024 * 1024;
const buffer_low = buffer_high / 2;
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
buffered_bytes: usize = 0,
high: usize = buffer_high,
low: usize = buffer_low,
overloaded: bool = false,
pressure_dirty: bool = false,
// IDs, unlike fds and pointers, cannot be reused within an epoll batch.
next_id: u64 = 4,
sessions: Map.Auto(u64, *Session) = .empty,
datagrams: Map.Auto(abi.Flow, *Session) = .empty,
associations: Map.Auto(Association.Key, *Association) = .empty,
assoc_ids: Map.Auto(u64, *Association) = .empty,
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

fn sessionLimit(budget: usize) usize {
    // Two sockets and a cached reply fd per flow. Leave 8x headroom in engwiz_paths.
    const setup = @max(@sizeOf(socks.Handshake), @sizeOf(resolver.Lookup));
    const identity = Io.net.HostName.max_len + @sizeOf(abi.ProcessName);
    const static_limit = 128 * 1024 * 1024 / (@sizeOf(Session) + @sizeOf(session.Sniffing) + @sizeOf(Association) + setup + identity);
    return @min((budget -| 4) / 3, static_limit, 8192);
}

pub fn charge(self: *Proxy, bytes: usize) void {
    std.debug.assert(bytes <= self.room());
    self.buffered_bytes += bytes;
}

pub fn uncharge(self: *Proxy, bytes: usize) void {
    std.debug.assert(bytes <= self.buffered_bytes);
    self.buffered_bytes -= bytes;
}

pub fn room(self: *const Proxy) usize {
    std.debug.assert(self.buffered_bytes <= self.high);
    return if (self.overloaded) 0 else self.high - self.buffered_bytes;
}

fn launch(self: *Proxy) !void {
    const net = self.net;
    const budget = (try std.posix.getrlimit(.NOFILE)).cur / 2;
    self.limit = sessionLimit(budget);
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
    const prev = self.current;
    self.current = next;
    if (!next.controller.guard) self.owners.clearRetainingCapacity();
    const before = self.sessions.count();
    var i = before;
    while (i != 0) {
        i -= 1;
        const s = self.sessions.values()[i];
        s.claimed = next.controller.guard and s.index != 0;
        const inbound = s.transport == .udp and s.transport.udp.inbound;
        if (!next.enabled and (inbound or s.phase == .blocked)) {
            self.closeSession(s, "reload", error.Disabled);
        } else if (inbound) {
            const epoch = next.domainEpoch();
            const process = self.checkInbound(s.transport.udp.link.assoc.?, s.flow) catch |err| {
                self.closeSession(s, "reload", err);
                continue;
            };
            s.setProcess(self.gpa, process) catch |err| {
                self.closeSession(s, "reload", err);
                continue;
            };
            s.transport.udp.domain_epoch = epoch;
            s.generation = next.id;
        } else if (s.transport == .tcp and s.phase == .relay) {
            s.revalidate(self.gpa, next) catch |err| {
                if (err != error.Blocked) self.warning.log(self.now(), "revalidate", err);
                self.closeSession(s, "reload", err);
            };
        }
    }
    // Rebuild the endpoint index in place: outbound slots can swap on reload.
    self.associations.clearRetainingCapacity();
    i = self.assoc_ids.count();
    while (i != 0) {
        i -= 1;
        const a = self.assoc_ids.values()[i];
        a.key.outbound = remapOutbound(prev, next, a.key.outbound) orelse {
            self.closeAssociation(a, error.GenerationChanged);
            continue;
        };
        if (self.associations.contains(a.key)) {
            self.closeAssociation(a, error.GenerationChanged);
            continue;
        }
        self.associations.putAssumeCapacityNoClobber(a.key, a);
        var member = a.head;
        while (member) |s| : (member = s.transport.udp.link.next) s.outbound = a.key.outbound;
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
    std.debug.assert(self.buffered_bytes == 0);
    self.updatePressure();
    self.pressure_dirty = false;
    self.datagrams.clearAndFree(self.gpa);
    std.debug.assert(self.assoc_ids.count() == 0 and self.associations.count() == 0);
    self.assoc_ids.clearAndFree(self.gpa);
    self.associations.clearAndFree(self.gpa);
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
    self.refreshInterests();
    const time = self.now();
    if (time >= self.next_deadline) {
        self.expire(time);
        self.refreshInterests();
    }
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
                    if (id == 1 and self.overloaded) continue;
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
                    const key = id & ~@as(u64, 1);
                    if (self.assoc_ids.get(key)) |a| {
                        self.assocReady(a, id != key, &packet) catch |err| self.closeAssociation(a, err);
                    } else if (self.sessions.get(key)) |s| {
                        self.ready(s, id != key, &packet) catch |err| self.fail(s, err);
                    }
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
            .handshake, .waiting => return self.handshake_warning.log(self.now(), "SOCKS5 handshake", err),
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
    defer self.updatePressure();
    self.next_deadline = never;
    var i = self.assoc_ids.count();
    while (i != 0) {
        i -= 1;
        const a = self.assoc_ids.values()[i];
        if (a.deadline <= time) {
            if (a.phase == .resolving) {
                self.resolveNext(a, error.ETIMEDOUT) catch |err| self.closeAssociation(a, err);
            } else self.closeAssociation(a, error.ETIMEDOUT);
        } else self.next_deadline = @min(self.next_deadline, a.deadline);
    }
    i = self.sessions.count();
    while (i > 0) {
        i -= 1;
        const s = self.sessions.values()[i];
        if (s.deadline > time) {
            self.next_deadline = @min(self.next_deadline, s.deadline);
            continue;
        }
        const result = switch (s.phase) {
            .sniffing => self.route(s, .not_applicable, time),
            .waiting => unreachable,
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
    self.updatePressure();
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
    try s.setProcess(self.gpa, process);
    if (!s.claimed and gen.controller.guard and index != 0) {
        try self.claim(gen.controller, s.flow, index);
        s.claimed = true;
    }
    var buf: [Io.net.HostName.max_len]u8 = undefined;
    const snapshot: DomainTable.Snapshot = if (gen.table) |table| table.lookup(&buf, s.address()) else .{};
    if (snapshot.host) |host| try s.setHost(self.gpa, host);
    if (try s.prepare(&gen.cfg, self.gpa, self.now(), snapshot.projection)) |action| return self.dial(s, action);
    self.schedule(s, s.sniffer.?.session.deadline_ms);
    if (s.transport == .tcp) try s.front.interest(self, s.id, EP.IN);
}

fn route(self: *Proxy, s: *Session, result: sniff.Result, time: i64) !void {
    if (result != .found and log.enabled(.debug)) {
        log.debug("[{d} {f}] sniff {s}", .{
            s.id, duration(time - s.opened_ms), if (time >= s.sniffer.?.session.deadline_ms) "timeout" else "none",
        });
    }
    const action = try s.finishSniff(&s.gen.?.cfg, self.gpa, result);
    s.stopSniff(self);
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
    std.debug.assert(s.phase == .sniffing and s.sniffer == null);
    const outbound = if (action.action == .proxy) try s.gen.?.cfg.settings.outbound(action.outbound) else null;
    if (log.enabled(.info)) log.info("[{d} {f}] {f}", .{
        s.id, duration(self.now() - s.opened_ms), Session.RouteLog{ .session = s, .route = action },
    });
    const udp = s.transport == .udp;
    var peer = s.target().ip;
    switch (action.action) {
        .dns => unreachable,
        .block => {
            s.phase = .blocked;
            if (!udp or !self.current.enabled) return error.Blocked;
            return self.block(s);
        },
        .direct => {},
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
    if (udp) return self.attach(s, action.outbound);
    s.phase = .connecting;
    try s.front.interest(self, s.id, 0);
    self.schedule(s, self.now() + dial_ms);
    s.back.fd = try network.connect(peer, linux.SOCK.STREAM);
    try s.back.interest(self, s.id + 1, EP.OUT);
}

fn block(self: *Proxy, s: *Session) void {
    self.detach(s);
    s.transport.udp.queue.clear(self);
    s.releaseGeneration();
    s.phase = .blocked;
    self.schedule(s, self.now() + s.udpIdle());
}

fn ready(self: *Proxy, s: *Session, back: bool, packet: *Datagram) !void {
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
            if (s.outbound == 0) return self.streamReady(s, packet);
            const gen = s.gen.?;
            const out = try gen.cfg.settings.outbound(s.outbound);
            const pending = try socks.Handshake.create(self.gpa, out, .connect, s.target());
            s.phase = .{ .handshake = pending };
        },
        .handshake => {},
        .relay => return self.pump(s, packet, if (back) s.back.fd else s.front.fd),
        .blocked, .waiting => unreachable,
    }
    const handshake = s.phase.handshake;
    _ = try handshake.advance(s.back.fd) orelse
        return s.back.interest(self, s.id + 1, if (handshake.events() == linux.POLL.IN) EP.IN else EP.OUT);
    return self.streamReady(s, packet);
}

fn remapOutbound(prev: *const Generation, next: *const Generation, slot: u32) ?u32 {
    if (!next.enabled) return null;
    if (slot == 0 or prev == next) return slot;
    const old = prev.cfg.settings.outbounds.values()[slot - 1];
    const name = prev.cfg.settings.outbounds.keys()[slot - 1];
    var fallback: ?u32 = null;
    for (next.cfg.settings.outbounds.keys(), next.cfg.settings.outbounds.values(), next.nodes, 1..) |key, out, peer, i| {
        if (!out.udp or !prev.nodes[slot - 1].eql(&peer) or
            !std.mem.eql(u8, old.username orelse "", out.username orelse "") or
            !std.mem.eql(u8, old.password orelse "", out.password orelse "")) continue;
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

fn attach(self: *Proxy, s: *Session, slot: u32) !void {
    const key: Association.Key = .{
        .src = s.flow.src,
        .sport = s.flow.sport,
        .version = s.flow.version,
        .ifindex = s.index,
        .outbound = remapOutbound(s.gen.?, self.current, slot) orelse return error.GenerationChanged,
    };
    if (s.transport.udp.link.assoc) |old| {
        if (!std.meta.eql(key, old.key)) self.detach(s);
    }
    const a = self.associations.get(key) orelse try self.openAssociation(key);
    if (s.transport.udp.link.assoc == null) a.attach(s) else s.outbound = key.outbound;
    s.releaseGeneration();
    s.phase = .waiting;
    s.deadline = never;
    if (a.phase == .relay) try self.flushDatagrams(s);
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

fn closeAssociation(self: *Proxy, a: *Association, err: anyerror) void {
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

fn assocReady(self: *Proxy, a: *Association, control: bool, packet: *Datagram) !void {
    switch (a.phase) {
        .connecting => {
            try network.checkConnect(a.control.fd);
            const out = try self.current.cfg.settings.outbound(a.key.outbound);
            const target: socks.Target = .{ .ip = switch (self.current.nodes[a.key.outbound - 1]) {
                .ip4 => .{ .ip4 = .unspecified(0) },
                .ip6 => .{ .ip6 = .unspecified(0) },
            } };
            const pending = try socks.Handshake.create(self.gpa, out, .associate, target);
            a.phase = .{ .handshake = pending };
        },
        .handshake => {},
        .resolving => |lookup| {
            if (control) return error.EndOfStream;
            const result = lookup.finish(self.gpa, a.relay.fd, packet) catch |err| switch (err) {
                error.NoAddressReturned, error.NameNotFound, error.OutOfMemory => return err,
                else => return self.resolveNext(a, err),
            };
            const address = result orelse return;
            _ = linux.close(a.relay.fd);
            a.relay = .{};
            return self.startRelay(a, address);
        },
        .relay => {
            if (control) return error.EndOfStream;
            return self.assocReply(a, packet);
        },
    }
    const handshake = a.phase.handshake;
    const bound = try handshake.advance(a.control.fd) orelse
        return a.control.interest(self, a.id + 1, if (handshake.events() == linux.POLL.IN) EP.IN else EP.OUT);
    const port = bound.ip.getPort();
    if (port == 0) return error.InvalidRelay;
    if (bound.domain) |host| {
        if (IpAddress.parse(host, port)) |ip| return self.startRelay(a, ip) else |_| {}
        const out = self.current.cfg.settings.outbounds.values()[a.key.outbound - 1];
        const name = std.mem.cutScalarLast(u8, out.address, ':').?[0];
        if (!std.ascii.eqlIgnoreCase(host, name)) {
            // A distinct relay hostname is only known after ASSOCIATE. Never
            // call the unmarked system resolver after TCX is attached.
            // The relay name borrows handshake storage until the phase changes.
            const value = try resolver.Lookup.init(host, port, a.deadline);
            const lookup = try self.gpa.create(resolver.Lookup);
            lookup.* = value;
            a.releaseSetup(self.gpa);
            a.phase = .{ .resolving = lookup };
            try a.control.interest(self, a.id + 1, EP.IN);
            return self.resolveNext(a, error.NoNameServer);
        }
    } else switch (bound.ip) {
        inline else => |ip| if (!std.mem.allEqual(u8, &ip.bytes, 0)) return self.startRelay(a, bound.ip),
    }
    var relay = self.current.nodes[a.key.outbound - 1];
    relay.setPort(port);
    try self.startRelay(a, relay);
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

fn streamReady(self: *Proxy, s: *Session, packet: *Datagram) !void {
    std.debug.assert(s.transport == .tcp and s.sniffer == null);
    try s.revalidate(self.gpa, self.current);
    if (s.phase == .handshake) self.gpa.destroy(s.phase.handshake);
    s.phase = .relay;
    s.deadline = never;
    // Probe both directions once: a sniff prefix or server banner may already be waiting.
    try self.pump(s, packet, null);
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
    try self.relayInterest(s);
}

fn relayInterest(self: *Proxy, s: *Session) !void {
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

fn updatePressure(self: *Proxy) void {
    // Stop before the remaining budget forces short reads on every stream.
    const reserve = @min(@sizeOf(Datagram), self.high - self.low);
    const overloaded = if (self.overloaded) self.buffered_bytes > self.low else self.high - self.buffered_bytes < reserve;
    if (overloaded == self.overloaded) return;
    self.overloaded = overloaded;
    self.pressure_dirty = true;
    if (self.net.tcp >= 0) {
        self.watch(self.net.tcp, if (overloaded) EP.CTL_DEL else EP.CTL_ADD, EP.IN, 1) catch |err| {
            log.err("flow control: {t}", .{err});
            network.signal(self.wake);
        };
    }
}

// Only between batches: a failed registration can remove any session, and
// releasing its buffers can cross the low watermark during this pass.
fn refreshInterests(self: *Proxy) void {
    while (self.pressure_dirty) {
        self.pressure_dirty = false;
        var i = self.sessions.count();
        while (i != 0) {
            i -= 1;
            const s = self.sessions.values()[i];
            if (s.transport != .tcp) continue;
            switch (s.phase) {
                .relay => self.relayInterest(s) catch |err| self.fail(s, err),
                .sniffing => if (self.overloaded) self.schedule(s, 0),
                else => {},
            }
        }
    }
}

fn receive(self: *Proxy, packet: *Datagram, active: *?*Session) !void {
    const incoming = try transparent.receive(self.net.udp, packet);
    const s = try self.datagramSession(self.current.controller, incoming.flow, active);
    try self.handleDatagram(s, incoming.data);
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
        try self.reclassify(s, cached, process);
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
    if (s.index != cached.ifindex or s.transport.udp.inbound) self.detach(s);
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
            try self.sendDatagram(s, data);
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
        if (s.phase == .waiting) self.flushDatagrams(s) catch |err| self.fail(s, err);
    }
}

fn flushDatagrams(self: *Proxy, s: *Session) !void {
    std.debug.assert(s.sniffer == null and s.transport.udp.link.assoc.?.phase == .relay);
    s.phase = .relay;
    self.schedule(s, self.now() + s.udpIdle());
    for (s.transport.udp.queue.packets.items) |data| try self.sendDatagram(s, data);
    s.transport.udp.queue.clear(self);
    self.updatePressure();
}

fn sendDatagram(self: *Proxy, s: *Session, data: []const u8) !void {
    var header: [socks.max_udp_header]u8 = undefined;
    const target = s.target();
    const size = if (s.outbound == 0) 0 else try socks.udpHeader(&header, target);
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
    network.sendDatagram(s.transport.udp.link.assoc.?.relay.fd, &msg, size + data.len) catch |err| return self.datagramError(err);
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

fn assocReply(self: *Proxy, a: *Association, packet: *Datagram) !void {
    var addr: Io.Threaded.PosixAddress = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(addr));
    const n = linux.recvfrom(a.relay.fd, packet, packet.len, linux.MSG.TRUNC, &addr.any, &len);
    if (retry(n)) return;
    errors.check(n) catch |err| return self.datagramError(err);
    if (n > packet.len) return self.drop(error.TruncatedDatagram);
    var data: []const u8 = packet[0..n];
    const target: socks.Target = if (a.key.outbound == 0) .{ .ip = Io.Threaded.addressFromPosix(&addr) } else blk: {
        const response = socks.parseUdp(data) catch |err| return self.drop(err);
        data = response.data;
        break :blk response.target;
    };
    const s = self.replySession(a, target) catch |err| return self.drop(err);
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

fn replySession(self: *Proxy, a: *Association, target: socks.Target) !*Session {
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
    const origin = switch (target.ip) {
        .ip4 => target.ip,
        .ip6 => |ip| IpAddress.fromIp6(ip),
    };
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
    return self.admit(a, flow);
}

// Keep in sync with engwiz_special in gateway.bpf.c.
fn special(dst: abi.Address) bool {
    const ip = dst.ip.bytes;
    if (dst.version == 4) return ip[0] == 0 or ip[0] == 127 or ip[0] >= 224 or (ip[0] == 169 and ip[1] == 254);
    return ip[0] == 0xff or (ip[0] == 0xfe and ip[1] & 0xc0 == 0x80) or std.mem.allEqual(u8, ip[0..15], 0);
}

fn checkInbound(self: *Proxy, a: *Association, flow: abi.Flow) !?abi.ProcessName {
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
    const process = try self.checkInbound(a, flow);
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

test "UDP association isolates five-tuples, pins resolved domain origins and expires each member independently" {
    const t = std.testing;
    var proxy = init(t.io, t.allocator, undefined, undefined);
    proxy.limit = 3;
    defer proxy.clearSessions(error.Stopped);
    var key = @import("proxy_test.zig").testSession(linux.IPPROTO.UDP, 443, 1).flow;
    const a = try t.allocator.create(Association);
    a.* = .{ .id = 100, .key = .{ .src = key.src, .sport = key.sport, .version = 4, .ifindex = 1, .outbound = 1 }, .phase = .relay };
    try proxy.assoc_ids.putNoClobber(t.allocator, a.id, a);
    try proxy.associations.putNoClobber(t.allocator, a.key, a);
    const first = try proxy.create(key, -1, .{});
    a.attach(first);
    try first.setHost(t.allocator, "a.test");
    try proxy.flushDatagrams(first);
    const cdn: socks.Target = .{ .ip = try IpAddress.parse("2001:db8::1", 443) };
    try t.expect(try proxy.replySession(a, cdn) == first);
    try t.expect(try proxy.replySession(a, .{ .ip = cdn.ip, .domain = "A.test" }) == first);
    try t.expectError(error.UnexpectedSource, proxy.replySession(a, .{ .ip = cdn.ip, .domain = "forged.test" }));
    key.dst.bytes[3] = 2;
    const second = try proxy.create(key, -1, .{});
    a.attach(second);
    try second.setHost(t.allocator, "A.test");
    try proxy.flushDatagrams(second);
    try t.expectError(error.UnexpectedSource, proxy.replySession(a, .{ .ip = cdn.ip, .domain = "a.test" }));
    try second.setHost(t.allocator, "b.test");
    try t.expect(try proxy.replySession(a, cdn) == first);
    try t.expect(try proxy.replySession(a, second.target()) == second);
    try t.expectError(error.UnexpectedSource, proxy.replySession(a, .{ .ip = try IpAddress.parse("2001:db8::2", 443) }));

    key.dst.bytes[3] = 3;
    const denied = try proxy.create(key, -1, .{});
    denied.phase = .relay;
    try t.expectError(error.UnexpectedSource, proxy.replySession(a, denied.target()));
    proxy.block(denied);
    try t.expectError(error.UnexpectedSource, proxy.replySession(a, denied.target()));
    try t.expectError(error.SessionLimit, proxy.replySession(a, .{ .ip = try IpAddress.parse("203.0.113.4", 9000) }));
    try t.expectError(error.UnexpectedSource, proxy.replySession(a, .{ .ip = try IpAddress.parse("203.0.113.4", 0) }));
    try t.expectError(error.UnexpectedSource, proxy.replySession(a, .{ .ip = try IpAddress.parse("169.254.1.1", 9000) }));

    first.transport.udp.replied = true;
    try proxy.flushDatagrams(first);
    try t.expectEqual(120_000, first.udpIdle());
    try t.expectEqual(30_000, second.udpIdle());
    try t.expectEqual(30_000, denied.udpIdle());
    proxy.expire(@max(second.deadline, denied.deadline));
    try t.expectEqual(1, proxy.sessions.count());
    try t.expect(a.head == first and first.transport.udp.link.next == null and first.transport.udp.link.prev == null);
    proxy.expire(first.deadline - 1);
    try t.expectEqual(1, proxy.assoc_ids.count());
    proxy.expire(first.deadline);
    try t.expectEqual(0, proxy.assoc_ids.count());
    try t.expectEqual(0, proxy.associations.count());
    try t.expectEqual(0, proxy.datagrams.count());
}

test "stalled ASSOCIATE after greeting expires all queued flows (honk #209)" {
    const t = std.testing;
    const gen = try Generation.load(t.io, t.allocator, 1, "associate",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"address":"127.0.0.1:1080"}},"route":{"rules":["MATCH,p"]}}
    );
    defer gen.release();
    try gen.resolve(t.io, gen.resolver, -1);
    try t.checkAllAllocationFailures(t.allocator, checkStalledAssociate, .{gen});
}

fn checkStalledAssociate(gpa: Allocator, gen: *Generation) !void {
    const t = std.testing;
    const fixtures = @import("proxy_test.zig");
    var proxy = init(t.io, gpa, undefined, gen);
    proxy.limit = 2;
    proxy.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
    defer _ = linux.close(proxy.epoll);
    defer proxy.clearSessions(error.Stopped);
    var flow = fixtures.testSession(linux.IPPROTO.UDP, 443, 1).flow;
    const first = try proxy.create(flow, -1, .{});
    const a = try gpa.create(Association);
    const deadline = proxy.now() + dial_ms / 2; // Connecting already consumed part of the budget.
    a.* = .{ .id = 100, .key = .{ .src = flow.src, .sport = flow.sport, .version = 4, .ifindex = 0, .outbound = 1 }, .deadline = deadline };
    a.attach(first);
    try proxy.assoc_ids.putNoClobber(gpa, a.id, a);
    try proxy.associations.putNoClobber(gpa, a.key, a);
    const pair = try fixtures.streamPair();
    defer _ = linux.close(pair[1]);
    a.control.fd = pair[0];
    first.phase = .waiting;
    try proxy.handleDatagram(first, "first");
    var packet: Datagram = undefined;
    try proxy.assocReady(a, true, &packet);
    try t.expectEqual(3, linux.read(pair[1], &packet, packet.len));
    const partial = "\x05\x00\x05\x00\x00\x03\x08rel";
    try t.expectEqual(partial.len, linux.write(pair[1], partial, partial.len));
    try proxy.assocReady(a, true, &packet);
    try t.expectEqual(10, linux.read(pair[1], &packet, packet.len));
    flow.dst.bytes[3] = 2;
    const second = try proxy.create(flow, -1, .{});
    second.gen = gen.retain();
    try proxy.attach(second, 1);
    try proxy.handleDatagram(second, "second");
    proxy.expire(deadline - 1);
    try t.expectEqual(2, proxy.sessions.count());
    try t.expectEqual(deadline, proxy.next_deadline);
    proxy.expire(deadline);
    try t.expectEqual(0, linux.read(pair[1], &packet, packet.len));
    try t.expectEqual(0, proxy.assoc_ids.count());
    try t.expectEqual(0, proxy.sessions.count());
    try t.expectEqual(0, proxy.buffered_bytes);
}

test "session capacity reserves half NOFILE without charging unused buffers" {
    const t = std.testing;
    try t.expectEqual(0, sessionLimit(6));
    try t.expectEqual(1, sessionLimit(7));
    try t.expectEqual(2729, sessionLimit(16384 / 2));
    try t.expectEqual(8192, sessionLimit(65536 / 2));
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
    var proxy = init(t.io, t.allocator, &net, undefined);
    proxy.limit = 3;
    proxy.high = @sizeOf(Datagram) + 5;
    proxy.low = 4;
    proxy.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
    defer _ = linux.close(proxy.epoll);
    defer proxy.clearSessions(error.Stopped);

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
    try proxy.pump(reader, &packet, null);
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
    try proxy.pump(writer, &packet, null);
    try t.expectEqual(@sizeOf(Datagram), proxy.room());
    try t.expect(writer.transport.tcp.down.eof and writer.deadline != never);

    // One byte less than a full read must stop new reads before expiry runs.
    proxy.high -= 1;
    proxy.updatePressure();
    proxy.schedule(reader, 0);
    try t.expectEqual(5, linux.write(back[1], "reply", 5));
    _ = proxy.waitTimeout();
    try t.expect(proxy.overloaded);
    try t.expectEqual(2, proxy.sessions.count());
    try t.expectEqual(never, reader.deadline);
    try t.expectEqual(0, reader.back.events);
    try t.expectEqual(EP.OUT, writer.back.events);
    try proxy.pump(reader, &packet, null);
    try t.expectEqual(0, reader.rx_bytes);

    // /dev/null rejects EPOLL_CTL_ADD before the healthy reader is restored.
    const fd = try descriptor(linux.open("/dev/null", .{ .CLOEXEC = true }, 0));
    const broken = try proxy.create(key, fd, .{});
    broken.phase = .relay;
    const resumed_at = proxy.now();
    proxy.expire(writer.deadline);
    _ = proxy.waitTimeout();
    try t.expect(!proxy.overloaded);
    try t.expectEqual(1, proxy.sessions.count());
    try t.expectEqual(0, proxy.buffered_bytes);
    try t.expectEqual(EP.IN, reader.back.events);
    try t.expect(reader.deadline >= resumed_at + half_close_idle_ms and reader.deadline != never);
    try proxy.pump(reader, &packet, null);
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
        var proxy = init(t.io, t.allocator, &net, gen);
        proxy.limit = 3;
        proxy.high = 12;
        proxy.low = 4;
        proxy.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
        defer _ = linux.close(proxy.epoll);
        defer proxy.clearSessions(error.Stopped);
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
            if (i < 2) try proxy.streamReady(s, &packet);
        }
        const first, const second, const late = flows;
        try t.expectEqual(5, linux.write(fronts[2], "GET /", 5));

        // Fill the send queues before feeding the relay so the entire read stays pending.
        var filled: [2]usize = .{ 0, 0 };
        for (flows[0..2], fronts[0..2], &filled, [_][]const u8{ "1234", "abcdefgh!" }) |s, fd, *count, data| {
            count.* = try fillSendBuffer(s.back.fd, &packet);
            try t.expectEqual(data.len, linux.write(fd, data.ptr, data.len));
            try proxy.pump(s, &packet, null);
        }
        _ = proxy.waitTimeout();
        try t.expect(proxy.overloaded);
        try t.expectEqual(proxy.high, proxy.buffered_bytes);
        try t.expectEqualStrings("abcdefgh", second.transport.tcp.up.pending);
        for (flows[0..2]) |s| {
            try t.expectEqual(0, s.front.events);
            try t.expectEqual(EP.OUT, s.back.events);
        }
        try proxy.streamReady(late, &packet);
        try t.expectEqual(0, late.front.events | late.back.events);
        try t.expectEqual(0, linux.epoll_wait(proxy.epoll, &events, events.len, 0));

        if (recovery != .drain) {
            if (recovery == .reload) proxy.apply(next) else proxy.remove(second);
            try t.expectEqual(2, proxy.sessions.count());
            try t.expectEqual(proxy.low, proxy.buffered_bytes);
        } else {
            for (flows[0..2], backs[0..2], filled, [_][]const u8{ "1234", "abcdefgh" }, 0..) |s, fd, count, data, i| {
                try t.expectEqual(count, linux.read(fd, &packet, packet.len));
                try t.expectEqual(1, linux.epoll_wait(proxy.epoll, &events, events.len, 0));
                try t.expectEqual(s.id + 1, events[0].data.u64);
                try proxy.ready(s, true, &packet);
                try t.expectEqual(data.len, linux.read(fd, &packet, packet.len));
                try t.expectEqualStrings(data, packet[0..data.len]);
                if (i == 0) {
                    try t.expectEqual(8, proxy.buffered_bytes);
                    try t.expect(proxy.overloaded);
                    try t.expectEqual(0, first.front.events | first.back.events);
                }
            }
        }
        _ = proxy.waitTimeout();
        try t.expect(!proxy.overloaded);
        try t.expectEqual(EP.IN, late.front.events);
        try t.expectEqual(EP.IN, late.back.events);
        const n = linux.epoll_wait(proxy.epoll, &events, events.len, 0);
        try errors.check(n);
        var resumed = false;
        for (events[0..n]) |ev| {
            if (ev.data.u64 == 1) resumed = true;
            if (ev.data.u64 == late.id) try proxy.ready(late, false, &packet);
        }
        try t.expect(resumed);
        try t.expectEqual(5, linux.read(backs[2], &packet, packet.len));
        try t.expectEqualStrings("GET /", packet[0..5]);
        if (recovery == .drain) {
            try proxy.pump(second, &packet, null);
            try t.expectEqual(1, linux.read(backs[1], &packet, packet.len));
            try t.expectEqual('!', packet[0]);
        }
        proxy.remove(first);
        try t.expectEqual(0, proxy.buffered_bytes);
    }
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
        var proxy = init(t.io, tracked.allocator(), &net, gen);
        proxy.limit = 1;
        proxy.high = high;
        proxy.low = high / 2;
        errdefer proxy.clearSessions(error.Stopped);
        const s = try proxy.create(key, -1, .{});
        s.gen = gen.retain();
        s.sniffer = try proxy.gpa.create(session.Sniffing);
        s.sniffer.?.* = .{ .session = .{ .entries = &.{.{ .protocol = .quic }}, .l4 = linux.IPPROTO.UDP, .port = 443, .deadline_ms = never } };
        const before = tracked.allocated_bytes;
        try proxy.handleDatagram(s, chunk);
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
        proxy.clearSessions(error.Stopped);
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
    var proxy = init(t.io, t.allocator, undefined, gen);
    proxy.limit = 1;
    defer proxy.clearSessions(error.Stopped);
    const flow = @import("proxy_test.zig").testSession(linux.IPPROTO.UDP, 443, 0).flow;
    var active: ?*Session = null;
    const s = try proxy.datagramSession(&routes, flow, &active);
    try t.expect(s.phase == .blocked);
    active = null;
    try t.expect(try proxy.datagramSession(&routes, flow, &active) == s and active == s);
    s.phase = .relay;
    _ = try proxy.datagramSession(&routes, flow, &active);
    try t.expectEqual(1, routes.lookups);

    _ = table.epoch.fetchAdd(1, .release);
    routes.change = &table;
    _ = try proxy.datagramSession(&routes, flow, &active);
    try t.expectEqual(1, s.transport.udp.domain_epoch);
    try t.expect(s.phase == .relay);
    routes.change = null;
    routes.cached.route.outbound = 2;
    _ = try proxy.datagramSession(&routes, flow, &active);
    try t.expect(s.phase == .blocked);
    try t.expectEqual(2, s.intercepted.outbound);
    _ = try proxy.datagramSession(&routes, flow, &active);
    try t.expectEqual(3, routes.lookups);

    // A queued route from before publication (or the same clock tick) cannot validate this epoch.
    table.published_ns.store(2, .monotonic);
    _ = table.epoch.fetchAdd(1, .release);
    _ = try proxy.datagramSession(&routes, flow, &active);
    routes.cached.seen_ns = 2;
    _ = try proxy.datagramSession(&routes, flow, &active);
    routes.cached.seen_ns = 3;
    routes.cached.route.outbound = 1;
    _ = try proxy.datagramSession(&routes, flow, &active);
    try t.expectEqual(1, s.intercepted.outbound);
    _ = try proxy.datagramSession(&routes, flow, &active);
    try t.expectEqual(6, routes.lookups);

    routes.guard = true;
    _ = try proxy.datagramSession(&routes, flow, &active);
    routes.guard = false;
    s.phase = .waiting;
    _ = try proxy.datagramSession(&routes, flow, &active);
    s.phase = .relay;
    s.generation = 0;
    routes.cached.ifindex = 0;
    _ = try proxy.datagramSession(&routes, flow, &active);
    _ = try proxy.datagramSession(&routes, flow, &active);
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
    var proxy = init(t.io, gpa, undefined, gen);
    proxy.limit = 1;
    defer proxy.clearSessions(error.Stopped);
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
    try proxy.reclassify(s, local, name);
    try t.expect(s.name == null);
    name.bytes[0] = 2;
    try t.expect(!s.reusable(gen, local, name));
    try s.setProcess(gpa, name);
    try t.expect(s.reusable(gen, local, name));
    try s.setProcess(gpa, null);
    try t.expect(s.process_name == null);
    try s.setProcess(gpa, name);
    try proxy.reclassify(s, local, name);
    try s.setHost(gpa, "last.test");
    s.name_source = .sniff;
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
    var proxy = init(t.io, gpa, &net, gen);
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
    s.sniffer = try gpa.create(session.Sniffing);
    s.sniffer.?.* = .{ .session = .{ .entries = &.{.{ .protocol = .http }}, .l4 = linux.IPPROTO.TCP, .port = 80, .deadline_ms = never } };
    var scratch: Datagram = undefined;
    const data = "GET /" ++ @as([sniff_prefix_limit - 4]u8, @splat('a'));
    for ([_][]const u8{ data[0..9000], data[9000..9001] }) |chunk| {
        try t.expectEqual(chunk.len, linux.write(pair[1], chunk.ptr, chunk.len));
        try proxy.ready(s, false, &scratch);
    }
    if (reason == .pressure) {
        proxy.high = proxy.buffered_bytes;
        proxy.low = proxy.high / 2;
        proxy.updatePressure();
        proxy.refreshInterests();
        try t.expectEqual(0, s.deadline);
    }
    const rest = if (reason == .eof) "" else data[9001..];
    if (reason == .eof) {
        try errors.check(linux.shutdown(pair[1], linux.SHUT.WR));
    } else {
        try t.expectEqual(rest.len, linux.write(pair[1], rest.ptr, rest.len));
    }
    try t.expectError(error.Blocked, proxy.ready(s, false, &scratch));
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
    defer d.up.clear(&proxy);
    defer d.down.clear(&proxy);
    var packet: Datagram = undefined;
    var upload: Datagram = undefined;
    var download: [32 * 1024]u8 = undefined;
    for (&upload, 0..) |*byte, i| byte.* = @truncate(i);
    for (&download, 0..) |*byte, i| byte.* = @truncate(~i);
    try t.expectEqual(upload.len, linux.write(front[1], &upload, upload.len));
    try t.expectEqual(download.len, linux.write(back[1], &download, download.len));
    try proxy.ready(&s, false, &packet);
    try t.expectEqual(0, s.rx_bytes);
    try proxy.ready(&s, true, &packet);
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
    s.sniffer = try t.allocator.create(session.Sniffing);
    s.sniffer.?.* = .{ .session = .{ .entries = &.{.{ .protocol = .http }}, .l4 = linux.IPPROTO.TCP, .port = 80, .deadline_ms = never } };
    const prefix = "GET / HTTP/1.1\r\nHost: exa";
    for ([_][]const u8{ prefix[0..20], prefix[20..] }) |chunk| {
        try t.expectEqual(chunk.len, linux.write(front[1], chunk.ptr, chunk.len));
        try proxy.ready(s, false, &packet);
        @memset(&packet, 0);
    }
    const up = &s.transport.tcp.up;
    try t.expect(up.pending.len > up.end);
    try t.expectEqualStrings(prefix, up.pending[0..up.end]);
    s.stopSniff(&proxy);
    const rest = "mple.org\r\n\r\n";
    try t.expectEqual(rest.len, linux.write(front[1], rest, rest.len));
    try proxy.streamReady(s, &packet);
    try t.expectEqual(never, s.deadline);
    try t.expectEqual(prefix.len, s.tx_bytes);
    try t.expectEqual(0, s.transport.tcp.up.pending.len);
    try proxy.pump(s, &packet, null);
    try t.expectEqual(prefix.len + rest.len, s.tx_bytes);
    try t.expectEqual(s.tx_bytes, linux.read(back[1], &packet, packet.len));
    try t.expectEqualStrings(prefix ++ rest, packet[0..s.tx_bytes]);
    try errors.check(linux.shutdown(front[1], linux.SHUT.WR));
    try proxy.pump(s, &packet, null);
    try t.expect(s.deadline != never);
    try t.expectEqual(0, linux.read(back[1], &packet, packet.len));
    const near = proxy.now() + 1;
    proxy.schedule(s, near);
    try proxy.pump(s, &packet, null);
    try t.expectEqual(near, s.deadline);
    try errors.check(linux.write(back[1], "x", 1));
    try proxy.pump(s, &packet, null);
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
