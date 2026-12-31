const std = @import("std");
const abi = @import("abi.zig");
const Controller = @import("controller.zig");
const Config = @import("config.zig").Config;
const routing = @import("routing.zig");
const Policy = routing.Policy;
const wire = @import("dns_wire.zig");
const Server = @import("dns_io.zig");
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

    fn refresh(self: *Bucket, gpa: Allocator, policy: *const Policy, now: i64) abi.Projection {
        self.next_expiry = std.math.maxInt(i64);
        var domains: routing.DomainSet = .{};
        const before = self.names.count();
        var i = before;
        while (i > 0) {
            i -= 1;
            const binding = self.names.values()[i];
            if (binding.expires <= now) {
                const key = self.names.keys()[i];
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
    var cfg = try @import("config.zig").parse(&arena, t.io, "dns",
        \\{"gateway":{"lan":["lan"]},"sniffing":{"enable":true,"protocols":["tls"]},
        \\ "route":{"rules":["DOMAIN,a.test,direct","DOMAIN,b.test,direct","DST-PORT,443,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    try t.expect(p.usesProxy());
    var bucket: Bucket = .{};
    defer bucket.deinit(t.allocator);
    for ([_][]const u8{ "a.test", "b.test" }) |name| {
        try bucket.update(t.allocator, name, .{ .expires = 10, .hits = try p.domainHits(name) });
    }
    try t.expect(!bucket.refresh(t.allocator, p, 0).pending());
    try bucket.update(t.allocator, "c.test", .{ .expires = 3, .hits = try p.domainHits("c.test") });
    try bucket.update(t.allocator, "c.test", .{ .expires = 5, .hits = .{} });
    try t.expect(bucket.refresh(t.allocator, p, 3).pending());
    try t.expect(!bucket.refresh(t.allocator, p, 5).pending());
    try t.expectEqual(2, bucket.names.count());
    try t.expect(bucket.refresh(t.allocator, p, 10).bits.first() == null);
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
        const projection = if (bucket.next_expiry <= now or bucket.retry) self.sync(address, bucket, now) else bucket.projected;
        const count = bucket.names.count();
        if (count != 1) return .{ .count = count, .projection = projection };
        const name = bucket.names.keys()[0];
        @memcpy(buf[0..name.len], name);
        return .{ .count = count, .host = buf[0..name.len], .projection = projection };
    }

    fn sync(self: *DomainTable, address: abi.Address, bucket: *Bucket, now: i64) ?abi.Projection {
        const before = bucket.names.count();
        const projection = bucket.refresh(self.gpa, self.policy, now);
        const value: ?abi.Projection = if (bucket.names.count() == 0) null else projection;
        self.bindings -= before - bucket.names.count();
        if (!std.meta.eql(value, bucket.projected)) {
            const result = if (value) |v| self.controller.putDomain(address, v) else self.controller.deleteDomain(address);
            result catch |err| {
                if (!bucket.retry) std.log.warn("project DNS address: {t}; retrying", .{err});
                bucket.retry = true;
                return value;
            };
            bucket.projected = value;
        }
        bucket.retry = false;
        return value;
    }

    fn evict(self: *DomainTable) !void {
        const i = self.victim % self.entries.count();
        const bucket = &self.entries.values()[i];
        // Evict the entire address, never leave a partial set of conflicting names.
        try self.controller.deleteDomain(self.entries.keys()[i]);
        self.bindings -= bucket.names.count();
        bucket.deinit(self.gpa);
        self.entries.swapRemoveAt(i);
        self.victim = i + 1;
    }

    fn remember(self: *DomainTable, host: []const u8, records: []const wire.Record) !void {
        if (records.len == 0 or host.len == 0) return;
        const hits = try self.policy.domainHits(host);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const now = std.Io.Clock.boot.now(self.io).toMilliseconds();
        for (records) |record| {
            if (record.ttl == 0 or self.bindings >= self.capacity or self.entries.count() >= self.capacity) {
                const current = self.entries.getPtr(record.address);
                if (current == null or !current.?.names.contains(host)) {
                    if (record.ttl == 0) continue;
                    while (self.bindings >= self.capacity or
                        (self.entries.count() >= self.capacity and !self.entries.contains(record.address)))
                        try self.evict();
                }
            }
            const entry = try self.entries.getOrPutValue(self.gpa, record.address, .{});
            errdefer if (!entry.found_existing) {
                entry.value_ptr.deinit(self.gpa);
                _ = self.entries.swapRemove(record.address);
            };
            const expires = now + @as(i64, record.ttl) * std.time.ms_per_s;
            const before = entry.value_ptr.names.count();
            try entry.value_ptr.update(self.gpa, host, .{ .expires = expires, .hits = hits });
            self.bindings += entry.value_ptr.names.count() - before;
            _ = self.sync(record.address, entry.value_ptr, now);
        }
    }

    fn expire(self: *DomainTable) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const now = std.Io.Clock.boot.now(self.io).toMilliseconds();
        var i = self.entries.count();
        while (i > 0) {
            i -= 1;
            const bucket = &self.entries.values()[i];
            if (bucket.next_expiry <= now or bucket.retry) _ = self.sync(self.entries.keys()[i], bucket, now);
            if (bucket.names.count() == 0 and !bucket.retry) {
                bucket.deinit(self.gpa);
                self.entries.swapRemoveAt(i);
            }
        }
    }

    fn sweep(self: *DomainTable) std.Io.Cancelable!void {
        while (true) {
            try std.Io.sleep(self.io, .fromSeconds(1), .boot);
            self.expire();
        }
    }
};

pub const Handler = struct {
    table: DomainTable,
    rejected: []const u16,

    pub fn answer(self: *Handler, q: *const wire.Question, reply: []const u8) !void {
        var arena = std.heap.ArenaAllocator.init(self.table.gpa);
        defer arena.deinit();
        const records = try wire.response(arena.allocator(), q, reply);
        try self.table.remember(q.name(), records);
    }
};

pub const Service = struct {
    server: Server,
    cfg: *const Config,
    timer: std.Io.Group = .init,
    handler: Handler = undefined,

    pub fn init(io: std.Io, gpa: Allocator, cfg: *const Config) !Service {
        return .{ .server = try Server.init(io, gpa, &cfg.settings), .cfg = cfg };
    }

    pub fn start(self: *Service, controller: *const Controller) !void {
        const cfg = self.cfg;
        if (cfg.settings.dns == null) return;
        const io = self.server.io;
        const gpa = self.server.gpa;
        self.handler = .{
            .table = .{ .io = io, .gpa = gpa, .controller = controller, .policy = &cfg.policy },
            .rejected = cfg.settings.dns.?.reject_qtypes,
        };
        errdefer self.handler.table.deinit();
        try self.timer.concurrent(io, DomainTable.sweep, .{&self.handler.table});
        errdefer self.timer.cancel(io);
        try self.server.start(&cfg.settings, &self.handler);
    }

    pub fn stop(self: *Service) void {
        if (self.cfg.settings.dns == null) return;
        self.server.stop();
        self.timer.cancel(self.handler.table.io);
        self.handler.table.deinit();
    }
};
