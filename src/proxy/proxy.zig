const std = @import("std");
const linux = std.os.linux;
const EP = linux.EPOLL;
const Io = std.Io;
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
const outbound = @import("../outbound/outbound.zig");
const resolver = @import("../dns/resolver.zig");
const transparent = @import("../net/transparent.zig");
const Proxy = @This();
const flags = linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
const Association = session.Association;
pub const dial_ms = 10 * std.time.ms_per_s;
const session = @import("session.zig");
const Session = session.Session;
const buffer_high = 128 * 1024 * 1024;
const buffer_low = buffer_high / 2;
const Datagram = session.Datagram;
const never = session.never;
pub const Generation = session.Generation;
const Tcp = @import("tcp.zig");
const Udp = @import("udp.zig");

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
accept_retry: i64 = never,
tcp_paused: bool = false,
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
    const setup = @max(@sizeOf(outbound.Handshake), @sizeOf(resolver.Lookup));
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
            const process = Udp.checkInbound(self, s.transport.udp.link.assoc.?, s.flow) catch |err| {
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
    Udp.remapAssociations(self, prev);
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
    self.accept_retry = never;
    self.tcp_paused = false;
    self.next_deadline = never;
}

pub fn now(self: *const Proxy) i64 {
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
    const deadline = self.nextDeadline(self.now());
    if (deadline == never) return -1;
    return @intCast(std.math.clamp(deadline - self.now(), 0, std.math.maxInt(i32)));
}

fn nextDeadline(self: *Proxy, time: i64) i64 {
    if (time >= self.next_deadline) {
        self.expire(time);
        self.refreshInterests();
    }
    if (time >= self.accept_retry) {
        self.accept_retry = never;
        self.syncTcpListener();
    }
    return @min(self.next_deadline, self.accept_retry, self.pool.expire(time) orelse never);
}

const batch_size = 64;
// Limit retries on a level-triggered listener to ten per second.
const accept_backoff_ms = std.time.ms_per_s / 10;

// TODO: One epoll worker suffices for plaintext and SOCKS5. Shard flows across
// workers if AEAD, TLS or WireGuard makes a single core the bottleneck.
fn serve(self: *Proxy) !void {
    var events: [batch_size]linux.epoll_event = undefined;
    var packet: Datagram = undefined;
    while (true) {
        const timeout = self.waitTimeout();
        // Old programs can still enqueue packets while parked. A paused listener
        // must be rearmed before an empty batch can prove that we have drained.
        const draining = !self.current.enabled and self.sessions.count() == 0 and !self.tcp_paused;
        const n = linux.epoll_wait(self.epoll, &events, events.len, if (draining) 0 else timeout);
        if (linux.errno(n) == .INTR) continue;
        try errors.check(n);
        if (draining and n == 0) {
            self.drained = true;
            return;
        }
        if (!try self.dispatch(events[0..n], &packet)) return;
    }
}

fn dispatch(self: *Proxy, events: []const linux.epoll_event, packet: *Datagram) !bool {
    var reload_pending = false;
    for (events) |ev| {
        const id = ev.data.u64;
        switch (id) {
            0 => return false,
            3 => reload_pending = true,
            1, 2 => {
                if (id == 1 and self.tcp_paused) continue;
                if (ev.events & (EP.ERR | EP.HUP) != 0) return error.ListenerFailed;
                // Bound each listener to one epoll batch so established flows get a turn.
                for (0..batch_size) |_| {
                    var active: ?*Session = null;
                    const result = if (id == 1) Tcp.accept(self, &active) else Udp.receive(self, packet, &active);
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
                    Udp.assocReady(self, a, id != key, packet) catch |err| Udp.closeAssociation(self, a, err);
                } else if (self.sessions.get(key)) |s| {
                    Tcp.ready(self, s, id != key, packet) catch |err| self.fail(s, err);
                }
            },
        }
    }
    if (reload_pending) {
        var count: u64 = undefined;
        const rc = linux.read(self.reload, std.mem.asBytes(&count), @sizeOf(u64));
        if (retry(rc)) return true;
        try errors.check(rc);
        _ = self.handoff(false);
    }
    return true;
}

fn listenerError(self: *Proxy, err: anyerror, udp: bool) void {
    switch (err) {
        error.EAGAIN, error.EINTR, error.ECONNRESET, error.EPIPE => return,
        error.SessionLimit => return self.limit_warning.log(self.now(), "session rejected", err),
        else => {},
    }
    if (udp) return self.drop(err);
    const time = self.now();
    self.warning.log(time, "accept", err);
    switch (err) {
        error.EMFILE, error.ENFILE, error.ENOBUFS, error.ENOMEM => {
            self.accept_retry = time + accept_backoff_ms;
            self.syncTcpListener();
        },
        else => {},
    }
}

pub fn fail(self: *Proxy, s: *Session, err: anyerror) void {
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

pub fn logClose(self: *Proxy, s: *const Session, phase: []const u8, reason: anyerror) void {
    if (!log.enabled(.debug)) return;
    log.debug("[{d} {f}] close {s} {t} tx={d} rx={d}", .{
        s.id, duration(self.now() - s.opened_ms), phase, reason, s.tx_bytes, s.rx_bytes,
    });
}

pub fn closeSession(self: *Proxy, s: *Session, phase: []const u8, reason: anyerror) void {
    self.logClose(s, phase, reason);
    self.remove(s);
}

pub fn schedule(self: *Proxy, s: *Session, deadline: i64) void {
    s.deadline = deadline;
    self.next_deadline = @min(self.next_deadline, deadline);
}

// TODO: O(N) is fine for at most 8192 sessions. Consider a timing wheel or
// min-heap if a much higher limit coincides with frequent short timeouts.
fn expire(self: *Proxy, time: i64) void {
    defer self.updatePressure();
    self.next_deadline = never;
    Udp.expireAssociations(self, time);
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

pub fn remove(self: *Proxy, s: *Session) void {
    if (s.transport == .udp) _ = self.datagrams.swapRemove(s.flow);
    _ = self.sessions.swapRemove(s.id);
    if (self.sessions.count() == 0) self.next_deadline = never;
    s.destroy(self);
    self.updatePressure();
}

pub fn create(self: *Proxy, flow: abi.Flow, client: i32, intercepted: abi.Route) !*Session {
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

// A reused TCP tuple can be accepted before the previous session is removed.
pub fn claim(self: *Proxy, controller: *const Controller, flow: abi.Flow, index: u32) !void {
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

pub fn begin(self: *Proxy, s: *Session, index: u32, process: ?abi.ProcessName) !void {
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

pub fn route(self: *Proxy, s: *Session, result: sniff.Result, time: i64) !void {
    if (result != .found and log.enabled(.debug)) {
        log.debug("[{d} {f}] sniff {s}", .{
            s.id, duration(time - s.opened_ms), if (time >= s.sniffer.?.session.deadline_ms) "timeout" else "none",
        });
    }
    const action = try s.finishSniff(&s.gen.?.cfg, self.gpa, result);
    s.stopSniff(self);
    try self.dial(s, action);
}

pub const testing = if (@import("builtin").is_test) struct {
    pub const clearSessions = Proxy.clearSessions;
    pub const expire = Proxy.expire;
    pub const apply = Proxy.apply;
    pub const refreshInterests = Proxy.refreshInterests;
    pub const waitTimeout = Proxy.waitTimeout;
} else if (@hasDecl(@import("root"), "engwiz_integration")) struct {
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
    const selected = if (action.action == .proxy) try s.gen.?.cfg.settings.outbound(action.outbound) else null;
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
            return Udp.block(self, s);
        },
        .direct => {},
        .proxy => {
            const out = selected.?;
            s.outbound = action.outbound;
            if (udp and !out.supportsUdp()) {
                self.udp_warning.log(self.now(), "SOCKS5 UDP denied", error.UdpDisabled);
                return Udp.block(self, s);
            }
            peer = s.gen.?.nodes[s.outbound - 1];
        },
    }
    if (udp) return Udp.attach(self, s, action.outbound);
    return Tcp.connect(self, s, peer);
}

pub fn updatePressure(self: *Proxy) void {
    // Stop before the remaining budget forces short reads on every stream.
    const reserve = @min(@sizeOf(Datagram), self.high - self.low);
    const overloaded = if (self.overloaded) self.buffered_bytes > self.low else self.high - self.buffered_bytes < reserve;
    if (overloaded == self.overloaded) return;
    self.overloaded = overloaded;
    self.pressure_dirty = true;
    self.syncTcpListener();
}

fn syncTcpListener(self: *Proxy) void {
    const paused = self.overloaded or self.accept_retry != never;
    if (paused == self.tcp_paused or self.net.tcp < 0) return;
    const op: u32 = if (paused) EP.CTL_DEL else EP.CTL_ADD;
    self.watch(self.net.tcp, op, EP.IN, 1) catch |err| return self.listenerWatchError(op, err);
    self.tcp_paused = paused;
}

fn listenerWatchError(self: *Proxy, op: u32, err: anyerror) void {
    if (op == EP.CTL_ADD and (err == error.ENOMEM or err == error.ENOSPC)) {
        const time = self.now();
        self.accept_retry = time + accept_backoff_ms;
        return self.warning.log(time, "resume TCP listener", err);
    }
    log.err("TCP listener: {t}", .{err});
    network.signal(self.wake);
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
                .relay => Tcp.relayInterest(self, s) catch |err| self.fail(s, err),
                .sniffing => if (self.overloaded) self.schedule(s, 0),
                else => {},
            }
        }
    }
}

pub fn drop(self: *Proxy, err: anyerror) void {
    self.drop_warning.log(self.now(), "UDP packet dropped", err);
}

test "proxy epoll defers reload until the batch completes and gives stop priority" {
    const t = std.testing;
    var gen: Generation = undefined;
    var ctrl: Controller = undefined;
    ctrl.guard = false;
    gen.controller = &ctrl;
    var proxy = init(t.io, t.allocator, undefined, &gen);
    proxy.reload = try descriptor(linux.eventfd(1, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    defer _ = linux.close(proxy.reload);
    proxy.proceed.set(t.io);
    var packet: Datagram = undefined;
    const reload_event: linux.epoll_event = .{ .events = EP.IN, .data = .{ .u64 = 3 } };
    const stop_event: linux.epoll_event = .{ .events = EP.IN, .data = .{ .u64 = 0 } };
    try t.expect(!try proxy.dispatch(&.{ reload_event, stop_event }, &packet));
    try t.expect(!proxy.paused.isSet());

    const failed: linux.epoll_event = .{ .events = EP.ERR, .data = .{ .u64 = 2 } };
    try t.expectError(error.ListenerFailed, proxy.dispatch(&.{ reload_event, failed }, &packet));
    try t.expect(!proxy.paused.isSet());
    try t.expect(try proxy.dispatch(&.{reload_event}, &packet));
    try t.expect(proxy.ack.isSet());
}

test "proxy epoll pauses a ready TCP listener after accept resource exhaustion" {
    const t = std.testing;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(t.io, .{});
    defer listener.deinit(t.io);
    const client = try listener.socket.address.connect(t.io, .{ .mode = .stream });
    defer client.close(t.io);
    var net: network.Network = undefined;
    net.tcp = listener.socket.handle;
    var proxy = init(t.io, t.allocator, &net, undefined);
    proxy.epoll = try descriptor(linux.epoll_create1(EP.CLOEXEC));
    defer _ = linux.close(proxy.epoll);
    proxy.wake = try descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    defer _ = linux.close(proxy.wake);
    try proxy.watch(proxy.wake, EP.CTL_ADD, EP.IN, 0);
    try proxy.watch(net.tcp, EP.CTL_ADD, EP.IN, 1);
    var events: [2]linux.epoll_event = undefined;
    try t.expectEqual(1, linux.epoll_wait(proxy.epoll, &events, events.len, 0));

    proxy.listenerError(error.ENOBUFS, true);
    try t.expectEqual(never, proxy.accept_retry);
    for ([_]anyerror{ error.EMFILE, error.ENFILE, error.ENOBUFS, error.ENOMEM }, 0..) |err, i| {
        proxy.listenerError(err, false);
        try t.expectEqual(0, linux.epoll_wait(proxy.epoll, &events, events.len, 0));
        const at = proxy.accept_retry;
        try t.expect(at != never);
        try t.expectEqual(at, proxy.nextDeadline(at - 1));

        proxy.charge(proxy.high);
        proxy.updatePressure();
        // Alternate which pause ends first. A duplicate ADD/DEL signals wake.
        const retry_first = i % 2 == 0;
        if (retry_first) {
            try t.expectEqual(never, proxy.nextDeadline(at));
        } else {
            proxy.uncharge(proxy.high);
            proxy.updatePressure();
        }
        try t.expectEqual(0, linux.epoll_wait(proxy.epoll, &events, events.len, 0));
        if (retry_first) {
            proxy.uncharge(proxy.high);
            proxy.updatePressure();
        } else try t.expectEqual(never, proxy.nextDeadline(at));
        try t.expectEqual(1, linux.epoll_wait(proxy.epoll, &events, events.len, 0));
        try t.expectEqual(1, events[0].data.u64);
    }

    // Inject a failed ADD at the end of a backoff, then let epoll rearm normally.
    for ([_]anyerror{ error.ENOMEM, error.ENOSPC }) |err| {
        proxy.listenerError(error.EMFILE, false);
        proxy.accept_retry = never;
        proxy.listenerWatchError(EP.CTL_ADD, err);
        try t.expectEqual(0, linux.epoll_wait(proxy.epoll, &events, events.len, 0));
        const at = proxy.accept_retry;
        try t.expect(proxy.tcp_paused and at != never);
        try t.expectEqual(at, proxy.nextDeadline(at - 1));
        try t.expectEqual(never, proxy.nextDeadline(at));
        try t.expectEqual(1, linux.epoll_wait(proxy.epoll, &events, events.len, 0));
        try t.expectEqual(1, events[0].data.u64);
    }
}

test "session capacity reserves half NOFILE without charging unused buffers" {
    const t = std.testing;
    try t.expectEqual(0, sessionLimit(6));
    try t.expectEqual(1, sessionLimit(7));
    try t.expectEqual(2729, sessionLimit(16384 / 2));
    try t.expectEqual(8192, sessionLimit(65536 / 2));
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
