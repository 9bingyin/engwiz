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
const resolver = @import("resolver.zig");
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

pub const Generation = struct {
    gpa: Allocator,
    id: u64,
    refs: std.atomic.Value(usize) = .init(1),
    arena: std.heap.ArenaAllocator,
    cfg: config.Config,
    enabled: bool = false,
    nodes: []IpAddress = &.{},
    resolver: anyerror!Io.net.HostName.ResolvConf = error.NoNameServer,
    // Only the current generation may access these live services.
    table: ?*DomainTable = null,
    controller: *const Controller = undefined,

    pub fn create(gpa: Allocator, id: u64) !*Generation {
        const gen = try gpa.create(Generation);
        gen.* = .{ .gpa = gpa, .id = id, .arena = .init(gpa), .cfg = undefined };
        return gen;
    }

    pub fn load(io: Io, gpa: Allocator, id: u64, path: []const u8, data: ?[]const u8) !*Generation {
        const gen = try Generation.create(gpa, id);
        errdefer gpa.destroy(gen);
        errdefer gen.arena.deinit();
        gen.cfg = if (data) |json| try config.parse(&gen.arena, io, path, json) else try config.load(&gen.arena, io, path);
        gen.enabled = gen.cfg.policy.usesProxy();
        return gen;
    }

    pub fn resolve(self: *Generation, io: Io, bootstrap: anyerror!Io.net.HostName.ResolvConf, stop_fd: i32) !void {
        self.nodes = try self.arena.allocator().alloc(IpAddress, self.cfg.settings.outbounds.count());
        for (self.cfg.settings.outbounds.values(), self.nodes) |out, *node|
            node.* = try resolver.resolveUntil(io, self.gpa, out.address, bootstrap, std.math.maxInt(i64), stop_fd);
    }

    fn retain(self: *Generation) *Generation {
        _ = self.refs.fetchAdd(1, .monotonic);
        return self;
    }

    pub fn release(self: *Generation) void {
        if (self.refs.fetchSub(1, .acq_rel) != 1) return;
        self.cfg.deinit();
        self.arena.deinit();
        self.gpa.destroy(self);
    }
};

io: Io,
gpa: Allocator,
current: *Generation,
net: *const network.Network,
reload: i32 = -1,
pending: ?*Generation = null,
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
warning: errors.Warning = .{},
udp_warning: errors.Warning = .{},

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
    const per_flow = @sizeOf(Session) + @sizeOf(sniff.Session) + 2 * @sizeOf(Datagram);
    self.limit = @min((budget -| 4) / 3, 128 * 1024 * 1024 / per_flow);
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
    } else if (!self.current.controller.guard) self.owners.clearRetainingCapacity();
    self.cancelled = starting and self.pending == null;
    self.ack.set(self.io);
    return !self.cancelled;
}

fn apply(self: *Proxy, next: *Generation) void {
    self.current = next;
    if (!next.controller.guard) self.owners.clearRetainingCapacity();
    var i = self.sessions.count();
    while (i != 0) {
        i -= 1;
        const s = self.sessions.values()[i];
        s.claimed = next.controller.guard and s.index != 0;
        if (!next.enabled and s.phase == .blocked) {
            self.remove(s);
        } else if (s.stream != null and s.phase == .relay) {
            s.revalidate(next) catch |err| {
                self.report(err);
                self.remove(s);
            };
        }
    }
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

fn watch(self: *Proxy, fd: i32, op: u32, events: u32, id: u64) !void {
    var ev: linux.epoll_event = .{ .events = events, .data = .{ .u64 = id } };
    try errors.check(linux.epoll_ctl(self.epoll, op, fd, &ev));
}

fn clearSessions(self: *Proxy) void {
    for (self.sessions.values()) |s| s.destroy(self);
    self.sessions.clearAndFree(self.gpa);
    self.datagrams.clearAndFree(self.gpa);
    self.owners.clearAndFree(self.gpa);
}

fn run(self: *Proxy) void {
    defer {
        self.clearSessions();
        self.exited = true;
        network.signal(self.wake);
        self.paused.set(self.io);
    }
    if (!self.handoff(true)) return;
    self.serve() catch |err| std.log.err("proxy event loop: {t}", .{err});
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
    phase: union(enum) { sniffing: ?abi.Route, connecting, handshake, resolving: resolver.Lookup, relay, blocked } = .{ .sniffing = null },
    deadline: i64 = never,
    // Front is the accepted TCP or connected UDP socket. Back is always TCP:
    // upstream transport for streams, association control for proxied datagrams.
    front: Socket = .{},
    back: Socket = .{},
    target: socks.Target,
    name: [std.Io.net.HostName.max_len]u8 = undefined,
    intercepted: abi.Route,
    claimed: bool = false,
    index: u32 = 0,
    gen: ?*Generation = null,
    generation: u64 = 0,
    process_name: ?abi.ProcessName = null,
    detected_protocol: ?sniff.Protocol = null,
    route_host: ?[]const u8 = null,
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

    fn prepare(self: *Session, cfg: *const config.Config, gpa: Allocator, now_ms: i64) !?abi.Route {
        const host = self.target.domain;
        const ip = self.address();
        const l4 = self.flow.protocol;
        const port = self.target.ip.getPort();
        self.sniffer = try cfg.beginFlowSniff(gpa, host, self.projection, ip, l4, port, now_ms, self.process_name);
        if (self.sniffer == null) {
            // A queued first packet can carry an outbound index from the previous object.
            const action = try cfg.policy.matchFlow(host, self.projection, ip, l4, port, null, self.process_name);
            if (action.action != .proxy or host != null or cfg.policy.matchProcess(self.process_name).skip) return action;
            if (l4 == linux.IPPROTO.UDP and !(try cfg.settings.outbound(action.outbound)).udp) return action;
            self.sniffer = try cfg.beginDestinationSniff(gpa, self.projection, ip, l4, port, now_ms) orelse return action;
            self.phase = .{ .sniffing = action };
        }
        return null;
    }

    fn finishSniff(self: *Session, cfg: *const config.Config, result: sniff.Result) !abi.Route {
        const protocol = if (result == .found) result.found.protocol else null;
        const detected = if (result == .found) result.found.domain else null;
        self.detected_protocol = protocol;
        if (self.target.domain == null) {
            if (detected) |name| {
                self.setHost(name);
                self.route_host = self.target.domain;
                if (!cfg.settings.sniffing.override_destination) self.target.domain = null;
            }
        }
        if (self.phase.sniffing) |fixed_route| return fixed_route;
        return cfg.policy.matchFlow(self.target.domain orelse self.route_host, self.projection, self.address(), self.flow.protocol, self.target.ip.getPort(), protocol, self.process_name);
    }

    fn releaseGeneration(self: *Session) void {
        if (self.gen) |gen| gen.release();
        self.gen = null;
    }

    fn revalidate(self: *Session, next: *Generation) !void {
        const prev = self.gen.?;
        if (prev == next) return;
        if (self.index == 0 and self.process_name == null) self.process_name = try next.controller.process(self.flow);
        var buf: [Io.net.HostName.max_len]u8 = undefined;
        const snapshot: DomainTable.Snapshot = if (next.table) |table| table.lookup(&buf, self.address()) else .{};
        // A missing or ambiguous reverse mapping does not invalidate the original DNS binding.
        const dns_host = snapshot.host orelse if (self.route_host == null) self.target.domain else null;
        const policy = &next.cfg.policy;
        const port = self.target.ip.getPort();
        const sniffed = for (policy.sniffers) |entry| {
            if (entry.protocol == self.detected_protocol and entry.accepts(self.flow.protocol, port))
                break try policy.shouldSniffFlow(dns_host, snapshot.projection, self.address(), self.flow.protocol, port, self.process_name);
        } else false;
        const host = dns_host orelse if (sniffed) self.route_host else null;
        const action = try policy.matchFlow(host, snapshot.projection, self.address(), self.flow.protocol, port, if (sniffed) self.detected_protocol else null, self.process_name);
        switch (action.action) {
            .block => return error.Blocked,
            .direct => if (self.outbound != 0) return error.Blocked,
            .proxy => {
                if (self.outbound == 0) return error.Blocked;
                const old = try prev.cfg.settings.outbound(self.outbound);
                const out = try next.cfg.settings.outbound(action.outbound);
                if (!prev.nodes[self.outbound - 1].eql(&next.nodes[action.outbound - 1]) or
                    !std.mem.eql(u8, old.username orelse "", out.username orelse "") or
                    !std.mem.eql(u8, old.password orelse "", out.password orelse "")) return error.Blocked;
            },
        }
        self.outbound = action.outbound;
        self.gen = next.retain();
        prev.release();
    }

    fn reusable(self: *Session, current: *Generation, cached: abi.CachedRoute, process: ?abi.ProcessName) bool {
        return self.generation == current.id and self.index == cached.ifindex and
            std.meta.eql(self.intercepted, cached.route) and std.meta.eql(self.process_name, process);
    }

    fn destroy(self: *Session, proxy: *Proxy) void {
        const gpa = proxy.gpa;
        if (self.front.fd >= 0) _ = linux.close(self.front.fd);
        if (self.back.fd >= 0) _ = linux.close(self.back.fd);
        if (self.claimed) proxy.release(self.flow);
        if (self.sniffer) |state| gpa.destroy(state);
        if (self.stream) |stream| gpa.destroy(stream);
        self.queue.clear(gpa);
        self.releaseGeneration();
        gpa.destroy(self);
    }
};

fn remove(self: *Proxy, s: *Session) void {
    if (s.stream == null) _ = self.datagrams.swapRemove(s.flow);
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

fn accept(self: *Proxy) !void {
    const fd = try descriptor(linux.accept4(self.net.tcp, null, null, flags));
    const s, const index = blk: {
        errdefer _ = linux.close(fd);
        try network.keepAlive(fd);
        const flow = try transparent.tcpFlow(fd);
        const cached = try self.current.controller.interceptedRoute(flow);
        break :blk .{ try self.create(flow, fd, cached.route), cached.ifindex };
    };
    errdefer self.remove(s);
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

fn release(self: *Proxy, flow: abi.Flow) void {
    const owner = self.owners.getPtr(flow).?;
    owner.count -= 1;
    if (owner.count != 0) return;
    _ = self.owners.swapRemove(flow);
    self.current.controller.release(flow) catch |err| std.log.warn("release LAN flow: {t}", .{err});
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
    if (s.stream != null) try s.front.interest(self, s.id, EP.IN);
}

fn route(self: *Proxy, s: *Session, result: sniff.Result) !void {
    const action = try s.finishSniff(&s.gen.?.cfg, result);
    self.gpa.destroy(s.sniffer.?);
    s.sniffer = null;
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

fn testSession(l4: u8, port: u16, outbound: u32) Session {
    var flow = std.mem.zeroes(abi.Flow);
    flow.version = 4;
    flow.dst.bytes[0..4].* = .{ 203, 0, 113, 1 };
    flow.dport = std.mem.nativeToBig(u16, port);
    flow.protocol = l4;
    return .{
        .id = 4,
        .flow = flow,
        .target = .{ .ip = transparent.endpoint(flow.dst, flow.version, flow.dport) },
        .intercepted = .{ .action = .proxy, .outbound = outbound },
    };
}

fn testGeneration(id: u64, text: []const u8) !*Generation {
    const gen = try Generation.load(std.testing.io, std.testing.allocator, id, "reload", text);
    errdefer gen.release();
    try gen.resolve(std.testing.io, gen.resolver, -1);
    return gen;
}

test "reloading without a DNS entry retains only the original DNS identity" {
    const policy =
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"address":"127.0.0.1:1080"}},
        \\ "sniffing":{"enable":true,"protocols":["tls"],"skip":["DOMAIN,a.test"]},
        \\ "route":{"rules":["PROTOCOL,tls,block","DOMAIN,a.test,p","MATCH,direct"]}}
    ;
    const old = try testGeneration(1, policy);
    defer old.release();
    const next = try testGeneration(2, policy);
    defer next.release();
    var s = testSession(linux.IPPROTO.TCP, 443, 1);
    s.index = 1;
    s.setHost("a.test");
    s.detected_protocol = .tls;
    s.outbound = 1;
    s.gen = old.retain();
    defer s.releaseGeneration();
    try s.revalidate(next);
    try std.testing.expect(s.gen == next);

    // A destination override from a sniffer is not a DNS binding.
    s.route_host = s.target.domain;
    const last = try testGeneration(3,
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"address":"127.0.0.1:1080"}},
        \\ "route":{"rules":["DOMAIN,a.test,p","MATCH,direct"]}}
    );
    defer last.release();
    try std.testing.expectError(error.Blocked, s.revalidate(last));
}

test "TCP reload compares resolved endpoints and both credentials, not outbound slots" {
    const t = std.testing;
    const prefix =
        \\{"gateway":{"wan":["eth"]},"outbounds":{
    ;
    const original =
        \\"p":{"address":"127.0.0.1:1080","username":"a","password":"b"}
    ;
    const end =
        \\},"route":{"rules":["MATCH,p"]}}
    ;
    const old = try testGeneration(1, prefix ++ original ++ end);
    defer old.release();
    const same = try testGeneration(2, prefix ++ "\"other\":{\"address\":\"[::1]:1080\"}," ++ original ++ end);
    defer same.release();
    var s = testSession(linux.IPPROTO.TCP, 443, 1);
    s.index = 1;
    s.gen = old.retain();
    s.outbound = 1;
    defer s.releaseGeneration();
    try s.revalidate(same);
    try t.expectEqual(2, s.outbound);
    try t.expectEqual(1, old.refs.load(.monotonic));
    try t.expectEqual(2, same.refs.load(.monotonic));
    for ([_][]const u8{
        prefix ++ "\"p\":{\"address\":\"127.0.0.1:1081\",\"username\":\"a\",\"password\":\"b\"}" ++ end,
        prefix ++ "\"p\":{\"address\":\"127.0.0.1:1080\",\"username\":\"x\",\"password\":\"b\"}" ++ end,
        prefix ++ "\"p\":{\"address\":\"127.0.0.1:1080\",\"username\":\"a\",\"password\":\"x\"}" ++ end,
        prefix ++ "\"p\":{\"address\":\"127.0.0.1:1080\"}" ++ end,
        prefix ++ "},\"route\":{\"rules\":[\"MATCH,direct\"]}}",
        prefix ++ "},\"route\":{\"rules\":[\"MATCH,block\"]}}",
    }) |text| {
        const changed = try testGeneration(3, text);
        defer changed.release();
        try t.expectError(error.Blocked, s.revalidate(changed));
        try t.expectEqual(1, changed.refs.load(.monotonic));
    }
    for ([_]u8{ linux.IPPROTO.TCP, linux.IPPROTO.UDP }) |l4| {
        var queued = testSession(l4, 443, 1);
        try t.expectEqual(2, (try queued.prepare(&same.cfg, t.allocator, 1)).?.outbound);
    }
    var udp = testSession(linux.IPPROTO.UDP, 53, 1);
    udp.generation = old.id;
    for ([_]@TypeOf(udp.phase){ .relay, .blocked, .handshake }) |phase| {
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
        \\"outbounds":{"p":{"address":"127.0.0.1:1080"}},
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
        try t.expect(try s.prepare(&old.cfg, t.allocator, 0) == null);
        s.gen = old.retain();
    }
    defer s.releaseGeneration();
    defer t.allocator.destroy(s.sniffer.?);
    const result = s.sniffer.?.feed(1, "GET / HTTP/1.1\r\nHost: old.test\r\n\r\n");
    try t.expectEqual(.direct, (try s.finishSniff(&s.gen.?.cfg, result)).action);
    try t.expect(s.target.domain == null);
    try s.revalidate(next);
    try t.expect(s.gen == next);
    const restricted = try testGeneration(3,
        \\{"gateway":{"wan":["eth"]},"sniffing":{"enable":true,"protocols":["http,81","tls,80"]},
        \\"route":{"rules":["PROTOCOL,http,block","PROTOCOL,tls,block","DOMAIN,old.test,block","MATCH,direct"]}}
    );
    defer restricted.release();
    try s.revalidate(restricted);
    const changed = try testGeneration(4, base ++
        \\"route":{"rules":["DOMAIN,old.test,p","MATCH,direct"]}}
    );
    defer changed.release();
    try t.expectError(error.Blocked, s.revalidate(changed));
}

test "unique DNS rechecks a cached proxy route before dialing" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(&arena, t.io, "snapshot",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"address":"p:1080"},"q":{"address":"q:1080"}},
        \\ "route":{"rules":["DOMAIN,a.test,p","DOMAIN,b.test,q","MATCH,block"]}}
    );
    defer cfg.deinit();
    for ([_][]const u8{ "b.test", "blocked.test" }, [_]abi.Route{ .{ .action = .proxy, .outbound = 2 }, .{ .action = .block } }) |name, expected| {
        var s = testSession(linux.IPPROTO.TCP, 443, 1);
        s.setHost(name);
        s.projection = .{ .bits = try cfg.policy.matchDomain(name) };
        try t.expectEqual(expected, (try s.prepare(&cfg, arena.allocator(), 0)).?);
        try t.expectEqualStrings(name, s.target.domain.?);
    }
}

test "UDP-disabled proxy skips destination sniff but still allows protocol routing" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(&arena, t.io, "udp",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"address":"p:1080","udp":false}},
        \\ "sniffing":{"enable":true,"protocols":["quic","stun,3478"]},
        \\ "route":{"rules":["PROTOCOL,stun,direct","MATCH,p"]}}
    );
    defer cfg.deinit();
    var fixed = testSession(linux.IPPROTO.UDP, 443, 1);
    try t.expectEqual(cfg.policy.fallback, try fixed.prepare(&cfg, t.failing_allocator, 0));
    var pending = testSession(linux.IPPROTO.UDP, 3478, 0);
    try t.expect(try pending.prepare(&cfg, arena.allocator(), 0) == null);
    try t.expectEqual(.direct, (try pending.finishSniff(&cfg, .{ .found = .{ .protocol = .stun, .domain = null } })).action);
}

test "unique DNS wins over SNI; disabling destination override still routes by SNI without DNS" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(&arena, t.io, "routing",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"address":"p:1080"},"q":{"address":"q:1080"}},
        \\ "sniffing":{"enable":true,"override_destination":false,"protocols":["http","tls"]},
        \\ "route":{"rules":["PROTOCOL,http,block","DOMAIN,dns.test,p","DOMAIN,sni.test,q","MATCH,block"]}}
    );
    defer cfg.deinit();
    try t.expect(!cfg.settings.sniffing.override_destination);
    const tls: sniff.Result = .{ .found = .{ .protocol = .tls, .domain = "sni.test" } };
    var dns = testSession(linux.IPPROTO.TCP, 443, 0);
    dns.setHost("dns.test");
    try t.expect(try dns.prepare(&cfg, arena.allocator(), 0) == null);
    try t.expectEqual(1, (try dns.finishSniff(&cfg, tls)).outbound);
    try t.expectEqualStrings("dns.test", dns.target.domain.?);

    var unknown = testSession(linux.IPPROTO.TCP, 443, 0);
    const original = unknown.target.ip;
    try t.expect(try unknown.prepare(&cfg, arena.allocator(), 0) == null);
    try t.expectEqual(2, (try unknown.finishSniff(&cfg, tls)).outbound);
    try t.expect(unknown.target.domain == null);
    try t.expectEqual(original, unknown.target.ip);
}

test "only eligible proxy flows sniff for the destination, never for a second route" {
    const t = std.testing;
    const tcp = linux.IPPROTO.TCP;
    const udp = linux.IPPROTO.UDP;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cfg = try config.parse(&arena, t.io, "destination",
        \\{"gateway":{"wan":["wan"]},"outbounds":{"p":{"address":"p:1080"}},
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
        try t.expect(try s.prepare(&cfg, a, 10) == null);
        try t.expectEqual(cfg.policy.fallback, s.phase.sniffing.?);
        const state = s.sniffer.?;
        try t.expectEqual(3, state.entries.len);
        for (state.entries) |entry| {
            if (entry.accepts(case[0], case[1])) try t.expectEqual(case[3], entry.protocol);
        }
        const result = state.feed(40, "");
        try t.expect(result == .not_applicable);
        try t.expectEqual(cfg.policy.fallback, try s.finishSniff(&cfg, result));
        try t.expect(s.target.domain == null);
    }
    for ([_]struct { u8, u16, abi.Action }{
        .{ udp, 80, .proxy },    .{ tcp, 3478, .proxy }, .{ udp, 123, .proxy },
        .{ tcp, 8080, .direct }, .{ tcp, 8888, .block },
    }) |case| {
        var s = testSession(case[0], case[1], 0);
        try t.expectEqual(case[2], (try s.prepare(&cfg, a, 0)).?.action);
        try t.expect(s.sniffer == null);
    }
    var skipped = testSession(tcp, 443, 1);
    skipped.projection = .{ .skip = 1 };
    try t.expectEqual(cfg.policy.fallback, (try skipped.prepare(&cfg, a, 0)).?);
    skipped.projection = null;
    skipped.flow.dst.bytes[3] = 2;
    try t.expectEqual(cfg.policy.fallback, (try skipped.prepare(&cfg, a, 0)).?);
    var known = testSession(tcp, 443, 1);
    known.setHost("dns.test");
    try t.expectEqual(cfg.policy.fallback, (try known.prepare(&cfg, a, 0)).?);
}

test "multiple DNS names with one proxy action allow a new target but not a new route" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(&arena, t.io, "projection",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"address":"p:1080"}},
        \\ "sniffing":{"enable":true,"protocols":["http"]},
        \\ "route":{"rules":["DOMAIN,a.test,p","DOMAIN,b.test,p","MATCH,block"]}}
    );
    defer cfg.deinit();
    var names: @import("routing.zig").DomainSet = .{};
    for ([_][]const u8{ "a.test", "b.test" }) |name| names.add(&cfg.policy, try cfg.policy.domainHits(name));
    var s = testSession(linux.IPPROTO.TCP, 80, 0);
    s.projection = names.projection(&cfg.policy);
    try t.expect(!s.projection.?.pending());
    try t.expect(try s.prepare(&cfg, arena.allocator(), 0) == null);
    const result = s.sniffer.?.feed(1, "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
    try t.expectEqual(1, (try s.finishSniff(&cfg, result)).outbound);
    try t.expectEqualStrings("other.test", s.target.domain.?);
}

test "destination sniff requires both enable and override_destination" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    inline for (.{ "\"enable\":false,\"override_destination\":true", "\"enable\":true,\"override_destination\":false" }) |options| {
        var cfg = try config.parse(&arena, t.io, "disabled", "{\"gateway\":{\"lan\":[\"lan\"]},\"outbounds\":{\"p\":{\"address\":\"p:1080\"}}," ++
            "\"sniffing\":{" ++ options ++ ",\"protocols\":[\"tls\"]},\"route\":{\"rules\":[\"MATCH,p\"]}}");
        defer cfg.deinit();
        var s = testSession(linux.IPPROTO.TCP, 443, 1);
        try t.expectEqual(cfg.policy.fallback, (try s.prepare(&cfg, arena.allocator(), 0)).?);
        try t.expect(s.sniffer == null);
    }
}

fn dial(self: *Proxy, s: *Session, action: abi.Route) !void {
    const udp = s.stream == null;
    var peer = s.target.ip;
    switch (action.action) {
        .block => {
            if (!udp or !self.current.enabled) return error.Blocked;
            return self.block(s);
        },
        .direct => if (udp) return self.associate(s, peer),
        .proxy => {
            const out = try s.gen.?.cfg.settings.outbound(action.outbound);
            s.outbound = action.outbound;
            if (udp and !out.udp) {
                self.udp_warning.log(self.now(), "SOCKS5 UDP denied", error.UdpDisabled);
                return self.block(s);
            }
            peer = s.gen.?.nodes[s.outbound - 1];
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
    s.back.fd = try network.connect(peer, linux.SOCK.STREAM);
    try s.back.interest(self, s.id + 1, EP.OUT);
}

fn block(self: *Proxy, s: *Session) void {
    s.queue.clear(self.gpa);
    s.releaseGeneration();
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
        const out = s.gen.?.cfg.settings.outbounds.values()[s.outbound - 1];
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
    try s.revalidate(self.current);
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
    const cached = try self.current.controller.interceptedRoute(incoming.flow);
    const process = if (cached.ifindex == 0) try self.current.controller.process(incoming.flow) else null;
    const s = blk: {
        if (self.datagrams.get(incoming.flow)) |current| {
            if (current.reusable(self.current, cached, process)) break :blk current;
            self.remove(current);
        }
        const new = try self.create(incoming.flow, -1, cached.route);
        errdefer self.remove(new);
        try self.begin(new, cached.ifindex, process);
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
    s.front.fd = try network.connect(peer, linux.SOCK.DGRAM);
    try s.front.interest(self, s.id, EP.IN);
    if (s.back.fd >= 0) try s.back.interest(self, s.id + 1, EP.IN);
    s.releaseGeneration();
    s.phase = .relay;
    self.schedule(s, self.now() + idle_ms);
    for (s.queue.packets[0..s.queue.count]) |data| try self.sendDatagram(s, data);
    s.queue.clear(self.gpa);
}

fn sendDatagram(self: *Proxy, s: *const Session, data: []const u8) !void {
    var header: [socks.max_udp_header]u8 = undefined;
    const size = if (s.outbound == 0) 0 else try socks.udpHeader(&header, s.target);
    const vec = [_]std.posix.iovec_const{ .{ .base = &header, .len = size }, .{ .base = data.ptr, .len = data.len } };
    // Avoid passing an unmapped zero-length slice pointer (e.g. from gpa.dupe(u8, "")) to sendmsg.
    const msg: linux.msghdr_const = .{ .name = null, .namelen = 0, .iov = &vec, .iovlen = if (data.len == 0) 1 else 2, .control = null, .controllen = 0, .flags = 0 };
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
    // Asynchronous ICMP Fragmentation Needed / Packet Too Big delivers EMSGSIZE on a connected UDP socket.
    errors.check(n) catch |err| return self.datagramError(err);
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
