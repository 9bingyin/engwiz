const std = @import("std");
const log = @import("../log.zig").scoped(.dns);
const abi = @import("../net/abi.zig");
const Controller = @import("../net/controller.zig");
const Config = @import("../config/compile.zig").Config;
const routing = @import("../route/policy.zig");
const Policy = routing.Policy;
const wire = @import("wire.zig");
const Server = @import("io.zig");
const Cache = @import("cache.zig");
const Allocator = std.mem.Allocator;
const Map = std.array_hash_map;

const Binding = struct { expires: i64, hits: routing.Match };

const Bucket = struct {
    names: Map.String(Binding) = .empty,
    next_expiry: i64 = std.math.maxInt(i64),
    projected: ?abi.Projection = null,
    retry: bool = false,

    fn deinit(self: *Bucket, gpa: Allocator) void {
        for (self.names.keys()) |name| gpa.free(name);
        self.names.deinit(gpa);
    }

    fn update(self: *Bucket, gpa: Allocator, host: []const u8, binding: Binding) !void {
        if (self.names.getPtr(host)) |current| {
            current.* = binding;
        } else {
            const name = try gpa.dupe(u8, host);
            errdefer gpa.free(name);
            try self.names.putNoClobber(gpa, name, binding);
        }
    }

    fn syncExpiry(self: *Bucket, source: *const Bucket, now: i64) bool {
        if (self.names.count() != source.names.count()) return false;
        var earliest: i64 = std.math.maxInt(i64);
        for (self.names.keys(), self.names.values()) |name, *binding| {
            const current = source.names.get(name) orelse return false;
            if (current.expires <= now) return false;
            binding.expires = current.expires;
            earliest = @min(earliest, current.expires);
        }
        self.next_expiry = earliest;
        return true;
    }

    fn refresh(self: *Bucket, gpa: Allocator, policy: *const Policy, address: abi.Address, now: i64) abi.Projection {
        self.next_expiry = std.math.maxInt(i64);
        var domains: routing.DomainSet = .{};
        const before = self.names.count();
        var i = before;
        while (i > 0) {
            i -= 1;
            const binding = self.names.values()[i];
            if (binding.expires <= now) {
                const key = self.names.keys()[i];
                log.trace("map {f} -= {f}", .{ address, std.zig.fmtString(key) });
                self.names.swapRemoveAt(i);
                gpa.free(key);
                continue;
            }
            self.next_expiry = @min(self.next_expiry, binding.expires);
            domains.add(policy, binding.hits);
        }
        if (before > self.names.count() and self.names.count() < self.names.capacity() / 2)
            self.names.shrinkAndFree(gpa, self.names.count());
        return domains.projection(policy);
    }
};

test "same action across a port rule, refresh and expiry" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try @import("../config/compile.zig").parse(t.allocator, &arena, t.io, "dns",
        \\{"gateway":{"lan":["lan"]},"sniffing":{"enable":true,"protocols":["tls"]},
        \\ "route":{"rules":["DOMAIN,a.test,direct","DOMAIN,b.test,direct","DST-PORT,443,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    const address = abi.Address.fromIp(.{ .ip4 = .loopback(0) });
    try t.expect(p.usesProxy());
    var bucket: Bucket = .{};
    defer bucket.deinit(t.allocator);
    for ([_][]const u8{ "a.test", "b.test" }) |name| {
        try bucket.update(t.allocator, name, .{ .expires = 10, .hits = try p.domainHits(name) });
    }
    try t.expect(!bucket.refresh(t.allocator, p, address, 0).pending());
    try bucket.update(t.allocator, "c.test", .{ .expires = 3, .hits = try p.domainHits("c.test") });
    try bucket.update(t.allocator, "c.test", .{ .expires = 5, .hits = .{} });
    try t.expect(bucket.refresh(t.allocator, p, address, 3).pending());
    try t.expect(!bucket.refresh(t.allocator, p, address, 5).pending());
    try t.expectEqual(2, bucket.names.count());
    try t.expect(bucket.refresh(t.allocator, p, address, 10).bits.first() == null);
}

pub const DomainTable = struct {
    io: std.Io,
    gpa: Allocator,
    controller: *const Controller,
    policy: *const Policy,
    mutex: std.Io.Mutex = .init,
    entries: Map.Auto(abi.Address, Bucket) = .empty,
    // One binding per available kernel slot in aggregate, including shared addresses.
    capacity: usize = abi.domain_capacity,
    bindings: usize = 0,
    victim: usize = 0,
    capacity_warning: log.Warning = .{},
    projection_warning: log.Warning = .{},
    successor: ?*DomainTable = null,
    epoch: std.atomic.Value(u64) = .init(0),
    published_ns: std.atomic.Value(u64) = .init(0),

    pub const Snapshot = struct {
        count: usize = 0,
        host: ?[]const u8 = null,
        projection: ?abi.Projection = null,
    };

    fn deinit(self: *DomainTable) void {
        for (self.entries.values()) |*bucket| bucket.deinit(self.gpa);
        self.entries.deinit(self.gpa);
    }

    // Caller owns the snapshot; no table pointers escape the lock.
    pub fn lookup(self: *DomainTable, buf: *[std.Io.net.HostName.max_len]u8, address: abi.Address) Snapshot {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const bucket = self.entries.getPtr(address) orelse return .{};
        const now = std.Io.Clock.boot.now(self.io).toMilliseconds();
        const projection = self.syncIfDue(address, bucket, now);
        const count = bucket.names.count();
        if (count != 1) return .{ .count = count, .projection = projection };
        const name = bucket.names.keys()[0];
        @memcpy(buf[0..name.len], name);
        return .{ .count = count, .host = buf[0..name.len], .projection = projection };
    }

    fn syncIfDue(self: *DomainTable, address: abi.Address, bucket: *Bucket, now: i64) ?abi.Projection {
        if (bucket.next_expiry <= now or bucket.retry) return self.sync(address, bucket, now);
        return bucket.projected;
    }

    fn updateDomain(self: *DomainTable, controller: anytype, address: abi.Address, value: ?abi.Projection) !void {
        if (value) |v| try controller.putDomain(address, v) else try controller.deleteDomain(address);
        // Publish the cutoff in the same clock as TCX's bpf_ktime_get_ns().
        self.published_ns.store(@intCast(std.Io.Clock.awake.now(self.io).toNanoseconds()), .monotonic);
        _ = self.epoch.fetchAdd(1, .release);
    }

    fn sync(self: *DomainTable, address: abi.Address, bucket: *Bucket, now: i64) ?abi.Projection {
        const before = bucket.names.count();
        const projection = bucket.refresh(self.gpa, self.policy, address, now);
        const value: ?abi.Projection = if (bucket.names.count() == 0) null else projection;
        self.bindings -= before - bucket.names.count();
        if (!std.meta.eql(value, bucket.projected)) {
            self.updateDomain(self.controller, address, value) catch |err| {
                self.projection_warning.log(now, "projection", err);
                bucket.retry = true;
                return value;
            };
            bucket.projected = value;
        }
        bucket.retry = false;
        return value;
    }

    fn copyNames(self: *DomainTable, old: *const DomainTable, now: i64) !void {
        try self.entries.ensureTotalCapacity(self.gpa, old.entries.count());
        for (old.entries.keys(), old.entries.values()) |address, source| {
            if (self.entries.contains(address)) continue;
            var bucket: Bucket = .{};
            errdefer bucket.deinit(self.gpa);
            for (source.names.keys(), source.names.values()) |name, binding| {
                if (binding.expires <= now) continue;
                try bucket.update(self.gpa, name, .{ .expires = binding.expires, .hits = .{} });
            }
            if (bucket.names.count() == 0) continue;
            self.entries.putAssumeCapacityNoClobber(address, bucket);
            self.bindings += bucket.names.count();
        }
    }

    fn project(self: *DomainTable, controller: anytype, now: i64) !void {
        for (self.entries.keys(), self.entries.values()) |address, *bucket| {
            if (bucket.projected != null) continue;
            for (bucket.names.keys(), bucket.names.values()) |name, *binding|
                binding.hits = try self.policy.domainHits(name);
            const projection = bucket.refresh(self.gpa, self.policy, address, now);
            try self.updateDomain(controller, address, projection);
            bucket.projected = projection;
        }
    }

    fn preload(self: *DomainTable, old: *DomainTable) !void {
        const now = std.Io.Clock.boot.now(self.io).toMilliseconds();
        {
            old.mutex.lockUncancelable(old.io);
            defer old.mutex.unlock(old.io);
            try self.copyNames(old, now);
        }
        try self.project(self.controller, now);
    }

    fn inherit(self: *DomainTable, old: *const DomainTable, controller: anytype) !void {
        const now = std.Io.Clock.boot.now(self.io).toMilliseconds();
        var i = self.entries.count();
        while (i != 0) {
            i -= 1;
            const address = self.entries.keys()[i];
            const bucket = &self.entries.values()[i];
            if (old.entries.getPtr(address)) |source| if (bucket.syncExpiry(source, now)) continue;
            if (bucket.projected != null) try self.updateDomain(controller, address, null);
            self.bindings -= bucket.names.count();
            bucket.deinit(self.gpa);
            self.entries.swapRemoveAt(i);
        }
        try self.copyNames(old, now);
        try self.project(controller, now);
    }

    fn evict(self: *DomainTable, now: i64) !void {
        const i = self.victim % self.entries.count();
        const bucket = &self.entries.values()[i];
        // Evict the entire address, never leave a partial set of conflicting names.
        const address = self.entries.keys()[i];
        try self.updateDomain(self.controller, address, null);
        if (self.capacity_warning.allow(now)) log.warn("DomainTable full: evict {f}", .{address});
        log.trace("map {f} evict", .{address});
        self.bindings -= bucket.names.count();
        bucket.deinit(self.gpa);
        self.entries.swapRemoveAt(i);
        self.victim = i + 1;
    }

    pub fn remember(self: *DomainTable, host: []const u8, records: []const wire.Record, stored_at_ms: i64, source: enum { upstream, cache }) !void {
        if (records.len == 0 or host.len == 0) return;
        const hits = try self.policy.domainHits(host);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        // A retiring worker may already have received its upstream answer.
        if (self.successor) |next| return next.remember(host, records, stored_at_ms, source);
        const now = std.Io.Clock.boot.now(self.io).toMilliseconds();
        for (records) |record| {
            const expires = stored_at_ms + @as(i64, record.ttl) * std.time.ms_per_s;
            if (source == .cache) {
                if (expires <= now) continue;
                if (self.entries.getPtr(record.address)) |bucket| {
                    _ = self.syncIfDue(record.address, bucket, now);
                    // Other cache keys can share this binding. Never overwrite a live one.
                    if (bucket.names.contains(host)) continue;
                }
            }
            if (record.ttl == 0 or self.bindings >= self.capacity or self.entries.count() >= self.capacity) {
                const current = self.entries.getPtr(record.address);
                if (current == null or !current.?.names.contains(host)) {
                    if (record.ttl == 0) continue;
                    while (self.bindings >= self.capacity or
                        (self.entries.count() >= self.capacity and !self.entries.contains(record.address)))
                        try self.evict(now);
                }
            }
            const entry = try self.entries.getOrPutValue(self.gpa, record.address, .{});
            errdefer if (!entry.found_existing) {
                entry.value_ptr.deinit(self.gpa);
                _ = self.entries.swapRemove(record.address);
            };
            const before = entry.value_ptr.names.count();
            try entry.value_ptr.update(self.gpa, host, .{ .expires = expires, .hits = hits });
            const added = entry.value_ptr.names.count() - before;
            self.bindings += added;
            if (expires > now) log.trace("map {f} += {f} ttl={d}", .{
                record.address, std.zig.fmtString(host), @divCeil(expires - now, std.time.ms_per_s),
            });
            _ = self.sync(record.address, entry.value_ptr, now);
            const count = entry.value_ptr.names.count();
            if (added != 0 and count > 1) log.trace("map {f} conflict hosts={d}", .{ record.address, count });
        }
    }

    pub fn expire(self: *DomainTable) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const now = std.Io.Clock.boot.now(self.io).toMilliseconds();
        var i = self.entries.count();
        while (i > 0) {
            i -= 1;
            const bucket = &self.entries.values()[i];
            _ = self.syncIfDue(self.entries.keys()[i], bucket, now);
            if (bucket.names.count() == 0 and !bucket.retry) {
                bucket.deinit(self.gpa);
                self.entries.swapRemoveAt(i);
            }
        }
    }
};

test "TTL-only changes keep the shadow projection and its new policy hits" {
    const t = std.testing;
    var shadow: Bucket = .{};
    defer shadow.deinit(t.allocator);
    var old: Bucket = .{};
    defer old.deinit(t.allocator);
    try shadow.update(t.allocator, "a.test", .{ .expires = 10, .hits = .{ .skip = true } });
    try old.update(t.allocator, "a.test", .{ .expires = 30, .hits = .{} });
    try t.expect(shadow.syncExpiry(&old, 20));
    try t.expectEqual(30, shadow.next_expiry);
    try t.expect(shadow.names.get("a.test").?.hits.skip);
    try t.expect(!shadow.syncExpiry(&old, 30));
}

test "reload reprojects live names and retries a partial shadow update without changing the source" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try @import("../config/compile.zig").parse(t.allocator, &arena, t.io, "dns",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["DOMAIN,a.test,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    var old: DomainTable = .{ .io = t.io, .gpa = t.allocator, .controller = undefined, .policy = &cfg.policy };
    defer old.deinit();
    var next = old;
    defer next.deinit();
    const expires = std.Io.Clock.boot.now(t.io).toMilliseconds() + 60_000;
    const first: abi.Address = .{ .version = 4, .ip = .{ .bytes = @splat(1) } };
    const second: abi.Address = .{ .version = 4, .ip = .{ .bytes = @splat(2) } };
    for ([_]abi.Address{ first, second }) |address| {
        const bucket = (try old.entries.getOrPutValue(t.allocator, address, .{})).value_ptr;
        try bucket.update(t.allocator, "a.test", .{ .expires = expires, .hits = .{} });
        try bucket.update(t.allocator, "expired.test", .{ .expires = 0, .hits = .{} });
    }
    const Sink = struct {
        fail: bool = true,
        count: usize = 0,
        projection: abi.Projection = undefined,

        fn putDomain(self: *@This(), address: abi.Address, value: abi.Projection) !void {
            if (self.fail and std.meta.eql(address, second)) return error.MapFull;
            self.projection = value;
            self.count += 1;
        }

        fn deleteDomain(self: *@This(), address: abi.Address) !void {
            try t.expectEqual(first, address);
            self.count -= 1;
        }
    };
    var sink: Sink = .{};
    try t.expectError(error.MapFull, next.inherit(&old, &sink));
    try t.expectEqual(1, sink.count);
    try t.expectEqual(1, next.epoch.load(.acquire));
    try t.expectEqual(1, next.entries.get(first).?.names.count());
    try t.expectEqual(2, old.entries.get(first).?.names.count());
    // A refresh that arrived between the bulk copy and the final freeze.
    old.entries.getPtr(first).?.names.getPtr("a.test").?.expires += 100;
    sink.fail = false;
    try next.inherit(&old, &sink);
    try t.expectEqual(2, sink.count);
    // Retrying deletes and reprojects the first address, then publishes the second.
    try t.expectEqual(4, next.epoch.load(.acquire));
    try t.expectEqual(2, next.bindings);
    const bucket = next.entries.get(first).?;
    try t.expectEqual(expires + 100, bucket.next_expiry);
    try t.expectEqual(expires + 100, bucket.names.get("a.test").?.expires);
    try t.expectEqual(@as(usize, 0), sink.projection.bits.first().?);
    try t.expectEqual(sink.projection, bucket.projected.?);

    // A worker already waiting for the old lock must refresh the new TTL.
    old.successor = &next;
    try old.remember("a.test", &.{.{ .address = first, .ttl = 600 }}, std.Io.Clock.boot.now(t.io).toMilliseconds(), .upstream);
    try t.expect(next.entries.get(first).?.next_expiry > expires + 100);
    try t.expectEqual(4, next.epoch.load(.acquire));
    try t.expectEqual(expires + 100, old.entries.get(first).?.names.get("a.test").?.expires);
}

pub const Handler = struct {
    table: DomainTable,
    rejected: []const u16,
    cache: ?Cache = null,

    pub fn deinit(self: *Handler) void {
        if (self.cache) |*cache| cache.deinit();
        self.table.deinit();
    }

    pub fn forwarded(self: *Handler, q: *const wire.Question, reply: []const u8, store: bool) !u8 {
        var arena = std.heap.ArenaAllocator.init(self.table.gpa);
        defer arena.deinit();
        var info: wire.CacheInfo = .{};
        const parsed = try wire.parseResponse(arena.allocator(), q, reply, if (store) &info else null);
        const now = std.Io.Clock.boot.now(self.table.io).toMilliseconds();
        const stored = if (store) self.cache.?.put(q, reply, &info, parsed.records, now) else {};
        try self.table.remember(q.name(), parsed.records, now, .upstream);
        try stored;
        return parsed.extended_rcode;
    }
};

pub const Service = struct {
    server: Server,
    cfg: *const Config,
    handler: Handler = undefined,
    frozen: bool = false,

    pub fn init(io: std.Io, gpa: Allocator, cfg: *const Config) !Service {
        return initWithResolver(io, gpa, cfg, std.Io.net.HostName.ResolvConf.init(io), -1);
    }

    pub fn initWithResolver(io: std.Io, gpa: Allocator, cfg: *const Config, conf: anyerror!std.Io.net.HostName.ResolvConf, stop_fd: i32) !Service {
        return .{ .server = try Server.init(io, gpa, &cfg.settings, conf, stop_fd), .cfg = cfg };
    }

    pub fn hijack(self: *const Service) Controller.Hijack {
        const dns = self.cfg.settings.dns orelse return .{};
        return .{ .keys = dns.hijack, .upstream = abi.Address.fromIp(self.server.upstream) };
    }

    pub fn start(self: *Service, controller: *const Controller) !void {
        try self.prepare(null, controller, null);
        self.activate();
    }

    pub fn prepare(self: *Service, net: ?*const @import("../net/network.zig").Network, controller: *const Controller, old: ?*Service) !void {
        if (self.server.failureFd() >= 0) return error.AlreadyStarted;
        const cfg = self.cfg;
        const dns = cfg.settings.dns orelse return;
        const io = self.server.io;
        const gpa = self.server.gpa;
        self.handler = .{
            .table = .{ .io = io, .gpa = gpa, .controller = controller, .policy = &cfg.policy },
            .rejected = dns.reject_qtypes,
            .cache = if (dns.cache_size == 0) null else .{ .io = io, .gpa = gpa, .capacity = dns.cache_size },
        };
        try self.server.prepare(net, &cfg.settings, &self.handler, if (old) |service| &service.server else null);
        errdefer self.stop();
        if (old) |prev| if (prev.server.failureFd() >= 0) try self.handler.table.preload(&prev.handler.table);
    }

    pub fn activate(self: *Service) void {
        self.server.activate();
    }

    // Keep the old snapshot stable through the link switch, including lookup-driven expiry.
    pub fn inherit(self: *Service, old: *Service) !void {
        if (old.server.failureFd() < 0) return;
        const source = &old.handler.table;
        source.mutex.lockUncancelable(source.io);
        old.frozen = true;
        errdefer old.thaw();
        if (self.cfg.settings.dns == null) return;
        const table = &self.handler.table;
        try table.inherit(source, table.controller);
    }

    pub fn retire(self: *Service, next: ?*DomainTable) void {
        if (self.frozen) self.handler.table.successor = next;
        self.stop();
    }

    pub fn thaw(self: *Service) void {
        if (!self.frozen) return;
        self.frozen = false;
        const table = &self.handler.table;
        table.mutex.unlock(table.io);
    }

    pub fn stop(self: *Service) void {
        if (self.server.failureFd() < 0) return;
        self.thaw();
        self.server.stop();
        self.handler.deinit();
    }
};
