const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const EP = linux.EPOLL;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Allocator = std.mem.Allocator;
const abi = @import("../net/abi.zig");
const config = @import("../config/compile.zig");
const Controller = @import("../net/controller.zig");
const DomainTable = @import("../dns/service.zig").DomainTable;
const resolver = @import("../dns/resolver.zig");
const errors = @import("../errors.zig");
const network = @import("../net/network.zig");
const transparent = @import("../net/transparent.zig");
const retry = network.retry;
const sniff = @import("../sniff/sniff.zig");
const logging = @import("../log.zig");
const outbound = @import("../outbound/outbound.zig");
const Proxy = @import("proxy.zig");
pub const never = std.math.maxInt(i64);
pub const Datagram = [std.math.maxInt(u16)]u8;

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
        const backing = if (builtin.is_test or builtin.mode == .debug) gpa else std.heap.page_allocator;
        gen.* = .{ .gpa = gpa, .id = id, .arena = .init(backing), .cfg = undefined };
        return gen;
    }

    pub fn load(io: Io, gpa: Allocator, id: u64, path: []const u8, data: ?[]const u8) !*Generation {
        const gen = try Generation.create(gpa, id);
        errdefer gpa.destroy(gen);
        errdefer gen.arena.deinit();
        gen.cfg = if (data) |json| try config.parse(gpa, &gen.arena, io, path, json) else try config.load(gpa, &gen.arena, io, path);
        gen.enabled = gen.cfg.policy.usesProxy();
        return gen;
    }

    pub fn resolve(self: *Generation, io: Io, bootstrap: anyerror!Io.net.HostName.ResolvConf, stop_fd: i32) !void {
        self.nodes = try self.arena.allocator().alloc(IpAddress, self.cfg.settings.outbounds.count());
        for (self.cfg.settings.outbounds.values(), self.nodes) |out, *node|
            node.* = try resolver.resolveUntil(io, self.gpa, out.server(), out.port(), bootstrap, std.math.maxInt(i64), stop_fd);
    }

    pub fn domainEpoch(self: *const Generation) u64 {
        return if (self.table) |table| table.epoch.load(.acquire) else 0;
    }

    pub fn retain(self: *Generation) *Generation {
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

const Socket = struct {
    fd: i32 = -1,
    events: u32 = 0,

    pub fn interest(self: *Socket, proxy: *Proxy, id: u64, events: u32) !void {
        if (events == self.events) return;
        const op: u32 = if (events == 0) EP.CTL_DEL else if (self.events == 0) EP.CTL_ADD else EP.CTL_MOD;
        try proxy.watch(self.fd, op, events, id);
        self.events = events;
    }
};

pub const Association = struct {
    pub const Key = struct {
        src: abi.Ip,
        sport: u16,
        version: u8,
        ifindex: u32,
        outbound: u32,
    };

    id: u64,
    key: Key,
    // The relay fd doubles as the DNS socket while resolving a named relay.
    relay: Socket = .{},
    control: Socket = .{},
    phase: union(enum) { connecting, handshake: *outbound.Handshake, resolving: *resolver.Lookup, relay } = .connecting,
    deadline: i64 = never,
    head: ?*Session = null,

    pub fn attach(self: *Association, s: *Session) void {
        const link = &s.transport.udp.link;
        std.debug.assert(link.assoc == null and link.prev == null and link.next == null);
        if (self.head) |first| {
            const head = &first.transport.udp.link;
            std.debug.assert(head.assoc == self and head.prev == null);
            head.prev = s;
        }
        link.* = .{ .assoc = self, .next = self.head };
        self.head = s;
        s.outbound = self.key.outbound;
    }

    pub fn releaseSetup(self: *Association, gpa: Allocator) void {
        switch (self.phase) {
            .handshake => |h| gpa.destroy(h),
            .resolving => |lookup| gpa.destroy(lookup),
            else => {},
        }
    }

    pub fn close(self: *Association, gpa: Allocator) void {
        std.debug.assert(self.head == null);
        self.releaseSetup(gpa);
        if (self.control.fd >= 0) _ = linux.close(self.control.fd);
        if (self.relay.fd >= 0) _ = linux.close(self.relay.fd);
        gpa.destroy(self);
    }
};

const Udp = struct {
    queue: Queue = .{},
    link: struct {
        assoc: ?*Association = null,
        prev: ?*Session = null,
        next: ?*Session = null,
    } = .{},
    resolved_origin: ?IpAddress = null,
    inbound: bool = false,
    replied: bool = false,
    domain_epoch: u64 = 0,
};

pub const Sniffing = struct {
    session: sniff.Session,
    projection: ?abi.Projection = null,
};

test "session memory budget" {
    const budget = comptime if (builtin.mode.runtimeSafety()) 312 else 304;
    try std.testing.expectEqual(budget, @sizeOf(Session));
    try std.testing.expectEqual(352, @sizeOf(Sniffing));
    try std.testing.expectEqual(88, @sizeOf(Association));
}

pub const Session = struct {
    id: u64,
    opened_ms: i64,
    tx_bytes: u64 = 0,
    rx_bytes: u64 = 0,
    flow: abi.Flow,
    phase: union(enum) { sniffing: ?abi.Route, connecting, handshake: *outbound.Handshake, waiting, relay, blocked } = .{ .sniffing = null },
    deadline: i64 = never,
    front: Socket = .{},
    back: Socket = .{},
    name: ?[]const u8 = null,
    name_source: enum { dns, sniff, route_only } = .dns,
    intercepted: abi.Route,
    claimed: bool = false,
    index: u32 = 0,
    gen: ?*Generation = null,
    generation: u64 = 0,
    process_name: ?*abi.ProcessName = null,
    detected_protocol: ?sniff.Protocol = null,
    outbound: u32 = 0,
    sniffer: ?*Sniffing = null,
    transport: union(enum) { tcp: Duplex, udp: Udp },

    pub const RouteLog = struct {
        session: *const Session,
        route: abi.Route,

        pub fn format(self: RouteLog, w: *Io.Writer) Io.Writer.Error!void {
            const s = self.session;
            try w.print("{f}", .{s.flow});
            if (s.process_name) |name| try name.format(w);
            if (s.name) |host| {
                if (host.len != 0) try w.print(" host={f} via={s}", .{
                    std.zig.fmtString(host), if (s.name_source == .dns) "dns" else "sniff",
                });
            }
            if (s.detected_protocol) |protocol| try w.print(" proto={t}", .{protocol});
            if (self.route.action != .proxy) return w.print(" {t}", .{self.route.action});
            if (s.target().domain) |host| {
                try w.print(" target={f}:{d}", .{ std.zig.fmtString(host), s.targetPort() });
            } else {
                try w.print(" target={f}", .{s.target().ip});
            }
            try writeOutbound(w, s.gen.?, self.route.outbound);
        }
    };

    pub const FullConeLog = struct {
        session: *const Session,
        gen: *const Generation,

        pub fn format(self: FullConeLog, w: *Io.Writer) Io.Writer.Error!void {
            const s = self.session;
            const client = transparent.endpoint(s.flow.src, s.flow.version, s.flow.sport);
            try w.print("udp {f} <- {f}", .{ client, s.target().ip });
            if (s.process_name) |name| try name.format(w);
            try w.writeAll(" via=fullcone");
            if (s.outbound == 0) return w.writeAll(" direct");
            try writeOutbound(w, self.gen, s.outbound);
        }
    };

    fn writeOutbound(w: *Io.Writer, gen: *const Generation, slot: u32) Io.Writer.Error!void {
        const index = slot - 1;
        try w.print(" out={f} peer={f}", .{ std.zig.fmtString(gen.cfg.settings.outbounds.keys()[index]), gen.nodes[index] });
    }

    pub fn address(self: *const Session) abi.Address {
        return .{ .ip = self.flow.dst, .version = self.flow.version };
    }

    pub fn target(self: *const Session) outbound.Target {
        return .{
            .ip = transparent.endpoint(self.flow.dst, self.flow.version, self.flow.dport),
            .domain = if (self.name_source == .route_only) null else self.name,
        };
    }

    pub fn targetPort(self: *const Session) u16 {
        return std.mem.bigToNative(u16, self.flow.dport);
    }

    pub fn setHost(self: *Session, gpa: Allocator, name: []const u8) !void {
        const copy = try gpa.dupe(u8, name);
        if (self.name) |old| gpa.free(old);
        self.name = copy;
        self.name_source = .dns;
    }

    pub fn setProcess(self: *Session, gpa: Allocator, name: ?abi.ProcessName) !void {
        if (name) |value| {
            const ptr = self.process_name orelse try gpa.create(abi.ProcessName);
            ptr.* = value;
            self.process_name = ptr;
        } else if (self.process_name) |ptr| {
            gpa.destroy(ptr);
            self.process_name = null;
        }
    }

    fn process(self: *const Session) ?abi.ProcessName {
        return if (self.process_name) |ptr| ptr.* else null;
    }

    pub fn clearIdentity(self: *Session, gpa: Allocator) void {
        if (self.name) |host| gpa.free(host);
        self.name = null;
        self.name_source = .dns;
        if (self.process_name) |ptr| gpa.destroy(ptr);
        self.process_name = null;
    }

    pub fn prepare(self: *Session, cfg: *const config.Config, gpa: Allocator, now_ms: i64, projection: ?abi.Projection) !?abi.Route {
        std.debug.assert(self.phase == .sniffing and self.phase.sniffing == null and self.sniffer == null);
        const host = self.name;
        const ip = self.address();
        const l4 = self.flow.protocol;
        const port = self.targetPort();
        var decision = try cfg.policy.sniffDecision(host, projection, ip, l4, port, self.process());
        var fixed_route: ?abi.Route = null;
        if (decision != .start) {
            // A queued first packet can carry an outbound index from the previous object.
            const action = try cfg.policy.matchFlow(host, projection, ip, l4, port, null, self.process());
            if (decision == .none and action.action == .proxy and host == null and
                (l4 != linux.IPPROTO.UDP or (try cfg.settings.outbound(action.outbound)).supportsUdp()))
            {
                decision = cfg.destinationSniffDecision(projection, ip, l4, port, self.process());
            }
            if (decision == .skip) logging.scoped(.proxy).debug("[{d} {f}] sniff skip", .{ self.id, logging.duration(now_ms - self.opened_ms) });
            if (decision != .start) return action;
            fixed_route = action;
        }

        const entries = if (fixed_route != null) cfg.destination_sniffers else cfg.policy.sniffers;
        const state = try gpa.create(Sniffing);
        state.* = .{
            .session = cfg.sniffSession(entries, l4, port, now_ms),
            .projection = if (fixed_route != null) null else projection,
        };
        self.sniffer = state;
        self.phase = .{ .sniffing = fixed_route };
        return null;
    }

    pub fn finishSniff(self: *Session, cfg: *const config.Config, gpa: Allocator, result: sniff.Result) !abi.Route {
        std.debug.assert(self.phase == .sniffing and self.sniffer != null);
        const protocol = if (result == .found) result.found.protocol else null;
        const detected = if (result == .found) result.found.domain else null;
        self.detected_protocol = protocol;
        if (self.name == null) {
            if (detected) |name| {
                try self.setHost(gpa, name);
                self.name_source = if (cfg.settings.sniffing.override_destination) .sniff else .route_only;
            }
        }
        if (self.phase.sniffing) |fixed_route| return fixed_route;
        return cfg.policy.matchFlow(self.name, self.sniffer.?.projection, self.address(), self.flow.protocol, self.targetPort(), protocol, self.process());
    }

    pub fn stopSniff(self: *Session, proxy: *Proxy) void {
        const state = self.sniffer orelse return;
        proxy.uncharge(state.session.engine.bufferedBytes());
        state.session.deinit(proxy.gpa);
        proxy.gpa.destroy(state);
        self.sniffer = null;
    }

    pub fn releaseGeneration(self: *Session) void {
        if (self.gen) |gen| gen.release();
        self.gen = null;
    }

    pub fn revalidate(self: *Session, gpa: Allocator, next: *Generation) !void {
        const prev = self.gen.?;
        if (prev == next) return;
        if (self.index == 0 and self.process_name == null) try self.setProcess(gpa, try next.controller.process(self.flow));
        var buf: [Io.net.HostName.max_len]u8 = undefined;
        const snapshot: DomainTable.Snapshot = if (next.table) |table| table.lookup(&buf, self.address()) else .{};
        // A missing or ambiguous reverse mapping does not invalidate the original DNS binding.
        const dns_host = snapshot.host orelse if (self.name_source == .dns) self.name else null;
        const policy = &next.cfg.policy;
        const port = self.targetPort();
        const sniffed = for (policy.sniffers) |entry| {
            if (entry.protocol == self.detected_protocol and entry.accepts(self.flow.protocol, port))
                break try policy.shouldSniffFlow(dns_host, snapshot.projection, self.address(), self.flow.protocol, port, self.process());
        } else false;
        const host = dns_host orelse if (sniffed) self.name else null;
        const action = try policy.matchFlow(host, snapshot.projection, self.address(), self.flow.protocol, port, if (sniffed) self.detected_protocol else null, self.process());
        switch (action.action) {
            .dns => unreachable,
            .block => return error.Blocked,
            .direct => if (self.outbound != 0) return error.Blocked,
            .proxy => {
                if (self.outbound == 0) return error.Blocked;
                const old = try prev.cfg.settings.outbound(self.outbound);
                const out = try next.cfg.settings.outbound(action.outbound);
                if (!prev.nodes[self.outbound - 1].eql(&next.nodes[action.outbound - 1]) or
                    !old.sameCredentials(out)) return error.Blocked;
            },
        }
        self.outbound = action.outbound;
        self.gen = next.retain();
        prev.release();
    }

    pub fn udpIdle(self: *const Session) i64 {
        return if (self.transport.udp.replied and self.phase != .blocked) transparent.udp_stream_idle_ms else transparent.udp_idle_ms;
    }

    pub fn reusable(self: *Session, current: *Generation, cached: abi.CachedRoute, current_process: ?abi.ProcessName) bool {
        return self.generation == current.id and self.index == cached.ifindex and
            std.meta.eql(self.intercepted, cached.route) and std.meta.eql(self.process(), current_process);
    }

    pub fn destroy(self: *Session, proxy: *Proxy) void {
        const gpa = proxy.gpa;
        if (self.transport == .udp) @import("udp.zig").detach(proxy, self);
        self.clearIdentity(gpa);
        if (self.phase == .handshake) gpa.destroy(self.phase.handshake);
        if (self.front.fd >= 0) _ = linux.close(self.front.fd);
        if (self.back.fd >= 0) _ = linux.close(self.back.fd);
        if (self.claimed) proxy.release(self.flow);
        self.stopSniff(proxy);
        switch (self.transport) {
            .tcp => |*stream| {
                stream.up.clear(proxy);
                stream.down.clear(proxy);
            },
            .udp => |*udp| udp.queue.clear(proxy),
        }
        self.releaseGeneration();
        gpa.destroy(self);
    }
};

const Pipe = struct {
    pending: []u8 = &.{},
    start: u16 = 0,
    end: u16 = 0,
    eof: bool = false,

    pub fn clear(self: *Pipe, proxy: *Proxy) void {
        proxy.uncharge(self.pending.len);
        proxy.gpa.free(self.pending);
        self.* = .{};
    }

    pub fn move(self: *Pipe, proxy: *Proxy, src: i32, dst: i32, scratch: *Datagram, transferred: *u64, ready_fd: ?i32) !bool {
        if (self.eof) return false;
        const reading = self.pending.len == 0;
        if (ready_fd) |fd| {
            const waiting_on = if (reading) src else dst;
            if (fd != waiting_on) return false;
        }
        const data = if (reading) blk: {
            // Reserve enough room to keep the entire read if send returns EAGAIN.
            const limit = @min(scratch.len, proxy.room());
            if (limit == 0) return false;
            const n = linux.read(src, scratch, limit);
            if (retry(n)) return false;
            try errors.check(n);
            if (n == 0) {
                self.eof = true;
                const rc = linux.shutdown(dst, linux.SHUT.WR);
                if (linux.errno(rc) != .NOTCONN) try errors.check(rc);
                return true;
            }
            break :blk scratch[0..n];
        } else self.pending[self.start..self.end];

        const rc = linux.sendto(dst, data.ptr, data.len, linux.MSG.NOSIGNAL, null, 0);
        const sent = if (retry(rc)) 0 else blk: {
            try errors.check(rc);
            if (rc == 0) return error.ShortWrite;
            break :blk rc;
        };
        transferred.* += sent;
        if (reading) {
            if (sent < data.len) {
                self.pending = try proxy.gpa.dupe(u8, data[sent..]);
                proxy.charge(self.pending.len);
                self.end = @intCast(self.pending.len);
            }
        } else if (sent == data.len) {
            self.clear(proxy);
        } else {
            self.start += @intCast(sent);
        }
        return reading or sent != 0;
    }

    pub fn events(read: *const Pipe, write: *const Pipe) u32 {
        var mask: u32 = if (!read.eof and read.pending.len == 0) EP.IN else 0;
        if (write.pending.len != 0) mask |= EP.OUT;
        return mask;
    }
};

pub const Duplex = struct { up: Pipe = .{}, down: Pipe = .{} };

pub const Queue = struct {
    const max_packets = @import("../sniff/fragments.zig").max_ranges;

    packets: std.ArrayList([]u8) = .empty,
    bytes: usize = 0,

    pub fn clear(self: *Queue, proxy: *Proxy) void {
        proxy.uncharge(self.bytes + self.packets.capacity * @sizeOf([]u8));
        for (self.packets.items) |data| proxy.gpa.free(data);
        self.packets.deinit(proxy.gpa);
        self.* = .{};
    }

    pub fn full(self: *const Queue, sniffing: bool) bool {
        const limit: usize = if (sniffing) max_packets else 8;
        return self.packets.items.len >= limit or self.bytes >= @sizeOf(Datagram);
    }

    pub fn append(self: *Queue, proxy: *Proxy, data: []const u8, sniffing: bool) !bool {
        // Admit the complete datagram that reaches the byte budget, then stop.
        if (self.full(sniffing) or proxy.room() == 0) return false;
        const old = self.packets.capacity;
        const capacity = if (self.packets.items.len == old)
            @min(max_packets, std.ArrayList([]u8).growCapacity(old + 1))
        else
            old;
        const growth = (capacity - old) * @sizeOf([]u8);
        if (growth + data.len > proxy.room()) return false;
        try self.packets.ensureTotalCapacityPrecise(proxy.gpa, capacity);
        proxy.charge(growth);
        self.packets.appendAssumeCapacity(try proxy.gpa.dupe(u8, data));
        proxy.charge(data.len);
        self.bytes += data.len;
        return true;
    }
};
