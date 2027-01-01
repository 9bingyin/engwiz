const std = @import("std");
const wire = @import("wire.zig");
const Cache = @This();
const Allocator = std.mem.Allocator;
const List = std.DoublyLinkedList;

io: std.Io,
gpa: Allocator,
capacity: u32,
mutex: std.Io.Mutex = .init,
entries: std.array_hash_map.String(*Entry) = .empty,
lru: List = .{},

const Entry = struct {
    key: []const u8,
    packet: []u8,
    ttl_offsets: []const u16,
    records: []const wire.Record,
    stored_at_ms: i64,
    expires_at_ms: i64,
    node: List.Node = .{},

    fn destroy(self: *Entry, gpa: Allocator) void {
        gpa.free(self.key);
        gpa.free(self.packet);
        gpa.free(self.ttl_offsets);
        gpa.free(self.records);
        gpa.destroy(self);
    }
};

const Key = [253 + 5]u8;

fn key(buf: *Key, q: *const wire.Question) []const u8 {
    std.mem.writeInt(u16, buf[0..2], q.qtype, .big);
    std.mem.writeInt(u16, buf[2..4], q.class, .big);
    // RFC 6840 §5.8: an upstream may omit AD unless the client requested AD or DO.
    const do = q.edns != null and q.edns.?.dnssec_ok;
    buf[4] = (@as(u8, @intFromBool(do)) << 1) | @intFromBool(q.wantsAd());
    @memcpy(buf[5..][0..q.len], q.name());
    return buf[0 .. 5 + @as(usize, q.len)];
}

pub fn deinit(self: *Cache) void {
    for (self.entries.values()) |entry| entry.destroy(self.gpa);
    self.entries.deinit(self.gpa);
}

fn remove(self: *Cache, entry: *Entry) void {
    _ = self.entries.swapRemove(entry.key);
    self.lru.remove(&entry.node);
    entry.destroy(self.gpa);
}

pub fn expire(self: *Cache, now: i64) void {
    self.mutex.lockUncancelable(self.io);
    defer self.mutex.unlock(self.io);
    var cursor = self.lru.first;
    while (cursor) |node| {
        cursor = node.next;
        const entry: *Entry = @fieldParentPtr("node", node);
        if (now >= entry.expires_at_ms) self.remove(entry);
    }
}

pub fn put(self: *Cache, q: *const wire.Question, reply: []const u8, info: *const wire.CacheInfo, records: []const wire.Record, now: i64) !void {
    if (info.ttl == 0) return;
    const gpa = self.gpa;
    var buf: Key = undefined;
    const name = try gpa.dupe(u8, key(&buf, q));
    errdefer gpa.free(name);
    const packet = try gpa.dupe(u8, reply[0 .. info.opt_start orelse reply.len]);
    errdefer gpa.free(packet);
    if (!q.wantsAd()) packet[3] &= ~@as(u8, 0x20);
    if (info.opt_start != null) {
        const count = std.mem.readInt(u16, packet[10..12], .big);
        std.mem.writeInt(u16, packet[10..12], count - 1, .big);
    }
    const offsets = try gpa.dupe(u16, info.ttl_offsets.items);
    errdefer gpa.free(offsets);
    const projection = try gpa.dupe(wire.Record, records);
    errdefer gpa.free(projection);
    const entry = try gpa.create(Entry);
    errdefer gpa.destroy(entry);
    entry.* = .{
        .key = name,
        .packet = packet,
        .ttl_offsets = offsets,
        .records = projection,
        .stored_at_ms = now,
        .expires_at_ms = now + @as(i64, info.ttl) * std.time.ms_per_s,
    };

    self.mutex.lockUncancelable(self.io);
    defer self.mutex.unlock(self.io);
    const slot = try self.entries.getOrPut(gpa, name);
    if (slot.found_existing) {
        const old = slot.value_ptr.*;
        self.lru.remove(&old.node);
        old.destroy(gpa);
        slot.key_ptr.* = name;
    }
    slot.value_ptr.* = entry;
    self.lru.append(&entry.node);
    if (self.entries.count() > self.capacity) self.remove(@fieldParentPtr("node", self.lru.first.?));
}

// The smallest projectable RR is a root A record (1 + 10 + 4 bytes).
// Copy these before unlocking so eviction never races a DomainTable update.
pub const Records = [std.math.maxInt(u16) / 15]wire.Record;
const Hit = struct { packet: []u8, records: []const wire.Record, stored_at_ms: i64 };

pub fn get(self: *Cache, q: *const wire.Question, msg: []const u8, reply: []u8, records: *Records, now: i64) ?Hit {
    var buf: Key = undefined;
    const name = key(&buf, q);
    self.mutex.lockUncancelable(self.io);
    defer self.mutex.unlock(self.io);
    const entry = self.entries.get(name) orelse return null;
    if (now >= entry.expires_at_ms) {
        self.remove(entry);
        return null;
    }
    const len = entry.packet.len;
    const opt_len: usize = if (q.edns != null) 11 else 0;
    if (len + opt_len > reply.len) return null;
    self.lru.remove(&entry.node);
    self.lru.append(&entry.node);
    @memcpy(reply[0..len], entry.packet);
    @memcpy(reply[0..2], msg[0..2]);
    reply[2] = (reply[2] & 0xfe) | (msg[2] & 1);
    @memcpy(reply[12..q.end], msg[12..q.end]);
    const elapsed: u32 = @intCast(@divFloor(@max(0, now - entry.stored_at_ms), std.time.ms_per_s));
    for (entry.ttl_offsets) |offset| {
        const field = reply[offset..][0..4];
        const ttl = wire.ttlSeconds(std.mem.readInt(u32, field, .big));
        std.mem.writeInt(u32, field, @max(1, ttl -| elapsed), .big);
    }
    const projection = records[0..entry.records.len];
    @memcpy(projection, entry.records);
    return .{
        .packet = reply[0..wire.appendOpt(reply, len, q, 0)],
        .records = projection,
        .stored_at_ms = entry.stored_at_ms,
    };
}

const t = std.testing;
const question = "\x01A\x04TesT\x00\x00\x01\x00\x01";
const request = "\x12\x34\x01\x00\x00\x01" ++ @as([6]u8, @splat(0)) ++ question;
const opt = "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00";
const edns = request[0..11] ++ "\x01" ++ question ++ opt;
const dnssec = edns[0 .. edns.len - 4] ++ "\x80\x00\x00\x00";
const header = "\x12\x34\x80\x80\x00\x01";
const a = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";
const positive = header ++ "\x00\x01\x00\x00\x00\x00" ++ question ++ a;
const soa = "\xc0\x0e\x00\x06\x00\x01\x00\x00\x00\x78\x00\x18\xc0\x0c\xc0\x0e" ++
    @as([16]u8, @splat(0)) ++ "\x00\x00\x00\x1e";
const nodata = header ++ "\x00\x00\x00\x01\x00\x00" ++ question ++ soa;
const nx = header[0..3] ++ "\x83" ++ nodata[4..];

fn store(cache: *Cache, req: []const u8, reply: []const u8, now: i64) !void {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const q = try wire.query(req);
    var info: wire.CacheInfo = .{};
    const records = (try wire.parseResponse(arena.allocator(), &q, reply, &info)).records;
    try cache.put(&q, reply, &info, records, now);
}

fn lookup(cache: *Cache, req: []const u8, buf: []u8, now: i64) !?[]u8 {
    const q = try wire.query(req);
    var records: Records = undefined;
    return (cache.get(&q, req, buf, &records, now) orelse return null).packet;
}

test "cache bypass for RD=0, CD, extra records, EDNS versions and options including ECS" {
    for ([_][]const u8{ request, edns, dnssec }) |req| try t.expect((try wire.query(req)).cacheable());
    for ([_][]const u8{
        request[0..2] ++ "\x00" ++ request[3..],
        request[0..11] ++ "\x01" ++ question ++ a,
        request[0..11] ++ "\x02" ++ question ++ opt ++ a,
        request[0..3] ++ "\x10" ++ request[4..],
        edns[0 .. request.len + 6] ++ "\x01" ++ opt[7..],
        edns[0 .. edns.len - 1] ++ "\x08\x00\x08\x00\x04\x00\x01\x00\x00",
        edns[0 .. edns.len - 1] ++ "\x04\xfd\xe9\x00\x00",
    }) |req| try t.expect(!(try wire.query(req)).cacheable());
}

test "plain and AD queries coexist; DO clients share the upstream AD bit" {
    var cache: Cache = .{ .io = t.io, .gpa = t.allocator, .capacity = 3 };
    defer cache.deinit();
    var buf: [512]u8 = undefined;
    const ad = request[0..3] ++ "\x20" ++ request[4..];
    const authenticated = positive[0..3] ++ "\xa0" ++ positive[4..];
    try store(&cache, ad, authenticated, 0);
    try t.expect((try lookup(&cache, request, &buf, 0)) == null);
    try t.expectEqual(0xa0, (try lookup(&cache, ad, &buf, 0)).?[3]);
    try store(&cache, request, authenticated, 0);
    try t.expectEqual(0x80, (try lookup(&cache, request, &buf, 0)).?[3]);
    try t.expectEqual(0xa0, (try lookup(&cache, ad, &buf, 0)).?[3]);
    try store(&cache, dnssec, authenticated, 0);
    const both = ad[0..4] ++ dnssec[4..];
    try t.expectEqual(0xa0, (try lookup(&cache, both, &buf, 0)).?[3]);
    try store(&cache, both, positive, 0);
    try t.expectEqual(0x80, (try lookup(&cache, dnssec, &buf, 0)).?[3]);
    try t.expectEqual(0xa0, (try lookup(&cache, ad, &buf, 0)).?[3]);
    try t.expectEqual(0x80, (try lookup(&cache, request, &buf, 0)).?[3]);
}

test "cache rewrites ID, RD and 0x20, ages every section, strips tail OPT and regenerates EDNS" {
    var cache: Cache = .{ .io = t.io, .gpa = t.allocator, .capacity = 3 };
    defer cache.deinit();
    var buf: [512]u8 = undefined;
    const extra = a[0..9] ++ "\x0a" ++ a[10..];
    const upstream = header ++ "\x00\x01\x00\x01\x00\x02" ++ question ++ a ++ soa ++ extra ++
        opt[0..10] ++ "\x05\xfd\xe9\x00\x01x";
    try store(&cache, edns, upstream, 100);
    const mixed = "\xab\xcd" ++ request[2..12] ++ "\x01a\x04tEsT" ++ question[7..];
    const hit = (try lookup(&cache, mixed, &buf, 2099)).?;
    const aged = a[0..9] ++ "\x3b" ++ a[10..] ++ soa[0..9] ++ "\x77" ++ soa[10..] ++ extra[0..9] ++ "\x09" ++ extra[10..];
    try t.expectEqualSlices(u8, "\xab\xcd\x81\x80\x00\x01\x00\x01\x00\x01\x00\x01" ++ mixed[12..] ++ aged, hit);
    const smaller = edns[0 .. request.len + 3] ++ "\x02\x00" ++ opt[5..];
    try t.expectEqualSlices(u8, "\x12\x34\x81" ++ upstream[3..request.len] ++ aged ++ smaller[request.len..], (try lookup(&cache, smaller, &buf, 2099)).?);
    try t.expect((try lookup(&cache, edns, buf[0..hit.len], 2100)) == null);
    try t.expectEqual(1, (try lookup(&cache, request, &buf, 10099)).?[request.len + a.len + soa.len + 9]);
    try t.expect((try lookup(&cache, request, &buf, 10100)) == null);
    try t.expectEqual(0, cache.entries.count());
}

test "cache keys distinguish qname, type, class and DO; plain and EDNS0 share" {
    var cache: Cache = .{ .io = t.io, .gpa = t.allocator, .capacity = 2 };
    defer cache.deinit();
    var buf: [512]u8 = undefined;
    try store(&cache, request, positive, 0);
    for ([_][]const u8{
        request[0..13] ++ "b" ++ request[14..],
        request[0 .. request.len - 3] ++ "\x1c\x00\x01",
        request[0 .. request.len - 1] ++ "\x03",
        dnssec,
    }) |req| try t.expect((try lookup(&cache, req, &buf, 0)) == null);
    try store(&cache, dnssec, nx, 0);
    try t.expectEqualSlices(u8, "\x12\x34\x81" ++ positive[3..11] ++ "\x01" ++ positive[12..] ++ opt, (try lookup(&cache, edns, &buf, 0)).?);
    const hit = (try lookup(&cache, dnssec, &buf, 0)).?;
    try t.expectEqual(0x83, hit[3]);
    try t.expectEqualSlices(u8, dnssec[request.len..], hit[nx.len..]);
}

test "cache ignores TC, errors, zero and high TTL, nonfinal OPT and negatives without authority SOA" {
    var cache: Cache = .{ .io = t.io, .gpa = t.allocator, .capacity = 1 };
    defer cache.deinit();
    const additional = positive[0..11] ++ "\x01" ++ positive[12..];
    for ([_][]const u8{
        "\x12\x34\x82" ++ positive[3..],
        header[0..3] ++ "\x82" ++ positive[4..],
        header[0..3] ++ "\x85" ++ positive[4..],
        additional ++ opt[0..5] ++ "\x01" ++ opt[6..],
        additional ++ opt[0..6] ++ "\x01" ++ opt[7..],
        positive[0..11] ++ "\x02" ++ positive[12..] ++ opt ++ a,
        additional ++ a[0..9] ++ "\x00" ++ a[10..],
        positive[0 .. request.len + 6] ++ "\x80" ++ a[7..],
        header ++ request[6..],
        nx[0..8] ++ "\x00\x00\x00\x01" ++ question ++ soa,
        nx[0..8] ++ "\x00\x01\x00\x00" ++ question ++ a,
        nx[0 .. request.len + 9] ++ "\x00" ++ soa[10..],
        nodata[0 .. nodata.len - 1] ++ "\x00",
        nx[0 .. nx.len - 4] ++ "\x80\x00\x00\x01",
        nx[0..4] ++ "\x00\x00\x00\x00\x00\x01\x00\x00\x00" ++ soa[2..11] ++ "\x16\x00\x00" ++ soa[16..],
    }) |reply| {
        try store(&cache, request, reply, 0);
        try t.expectEqual(0, cache.entries.count());
    }
}

test "NXDOMAIN and NODATA use SOA TTL, MINIMUM and one-hour cap and age the returned SOA" {
    var cache: Cache = .{ .io = t.io, .gpa = t.allocator, .capacity = 1 };
    defer cache.deinit();
    var buf: [512]u8 = undefined;
    const short = nx[0 .. request.len + 9] ++ "\x0a" ++ soa[10..];
    const long = nx[0 .. request.len + 8] ++ "\x10\x00" ++ soa[10 .. soa.len - 2] ++ "\x20\x00";
    for ([_][]const u8{ nodata, nx, short, long }, [_]i64{ 30, 30, 10, 3600 }) |reply, seconds| {
        try store(&cache, request, reply, 0);
        const hit = (try lookup(&cache, request, &buf, seconds * 1000 - 1)).?;
        try t.expectEqual(reply[3], hit[3]);
        const original = std.mem.readInt(u32, reply[request.len + 6 ..][0..4], .big);
        try t.expectEqual(original - (seconds - 1), std.mem.readInt(u32, hit[request.len + 6 ..][0..4], .big));
        try t.expect((try lookup(&cache, request, &buf, seconds * 1000)) == null);
    }
}

test "negative cache expires with the shortest CNAME or additional record" {
    var cache: Cache = .{ .io = t.io, .gpa = t.allocator, .capacity = 1 };
    defer cache.deinit();
    var buf: [512]u8 = undefined;
    const cname = "\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x02\x00\x04\x01b\xc0\x0e";
    const reply = nx[0..7] ++ "\x01" ++ nx[8..request.len] ++ cname ++ soa;
    try store(&cache, request, reply, 0);
    const hit = (try lookup(&cache, request, &buf, 1999)).?;
    try t.expectEqual(1, hit[request.len + 9]);
    try t.expectEqual(119, hit[request.len + cname.len + 9]);
    try t.expect((try lookup(&cache, request, &buf, 2000)) == null);

    const extra = nodata[0..11] ++ "\x01" ++ nodata[12..] ++ a[0..9] ++ "\x03" ++ a[10..];
    try store(&cache, request, extra, 0);
    try t.expectEqual(1, (try lookup(&cache, request, &buf, 2999)).?[nodata.len + 9]);
    try t.expect((try lookup(&cache, request, &buf, 3000)) == null);
}

fn checkAllocation(gpa: Allocator) !void {
    var cache: Cache = .{ .io = t.io, .gpa = gpa, .capacity = 1 };
    defer cache.deinit();
    try store(&cache, request, positive, 0);
    try store(&cache, request, nx, 1);
}

test "partial allocation on cache insert or replacement leaks nothing" {
    try t.checkAllAllocationFailures(t.allocator, checkAllocation, .{});
}

test "LRU promotes hits, replaces duplicate keys and sweeps expired entries out of order" {
    var cache: Cache = .{ .io = t.io, .gpa = t.allocator, .capacity = 2 };
    defer cache.deinit();
    var buf: [512]u8 = undefined;
    const other = request[0..13] ++ "b" ++ request[14..];
    try store(&cache, request, positive, 0);
    try store(&cache, dnssec, positive, 0);
    try t.expect((try lookup(&cache, request, &buf, 1)) != null);
    try store(&cache, other, positive[0..12] ++ other[12..] ++ a, 2);
    try t.expect((try lookup(&cache, dnssec, &buf, 2)) == null);
    try t.expect((try lookup(&cache, request, &buf, 2)) != null);
    try store(&cache, other, nx[0..12] ++ other[12..] ++ soa, 3);
    try t.expectEqual(0x83, (try lookup(&cache, other, &buf, 3)).?[3]);
    cache.expire(30003);
    try t.expectEqual(1, cache.entries.count());
    try t.expect((try lookup(&cache, request, &buf, 30003)) != null);
    cache.expire(60000);
    try t.expectEqual(0, cache.entries.count());
}
