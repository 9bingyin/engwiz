const std = @import("std");
const Allocator = std.mem.Allocator;

const Type = enum(u16) {
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
    NAPTR = 35,
    DNAME = 39,
    DS = 43,
    RRSIG = 46,
    DNSKEY = 48,
    TLSA = 52,
    SVCB = 64,
    HTTPS = 65,
    ANY = 255,
    CAA = 257,
    _,
};

const opt_type: Type = @fromBackingInt(41);

pub fn qtype(name: []const u8) ?u16 {
    return @backingInt(std.meta.stringToEnum(Type, name) orelse return null);
}

const Edns = struct {
    payload: u16,
    extended_rcode: u8,
    version: u8,
    dnssec_ok: bool,
    start: usize,
    end: usize,
    has_options: bool,
};

pub const Question = struct {
    id: u16,
    qtype: u16,
    class: u16,
    rd: bool,
    cd: bool,
    ad: bool,
    extra_records: bool = false,
    end: usize,
    edns: ?Edns = null,
    host: [253]u8 = undefined,
    len: u8 = 0,

    pub fn wantsAd(self: *const Question) bool {
        return self.ad or (self.edns != null and self.edns.?.dnssec_ok);
    }

    pub fn cacheable(self: *const Question) bool {
        if (!self.rd or self.cd or self.extra_records) return false;
        const edns = self.edns orelse return true;
        return edns.version == 0 and !edns.has_options;
    }

    pub fn udpLimit(self: *const Question) usize {
        return if (self.edns) |edns| @max(512, edns.payload) else 512;
    }

    pub fn format(self: *const Question, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("{f}/", .{std.zig.fmtString(if (self.len == 0) "." else self.name())});
        if (std.enums.tagName(Type, @fromBackingInt(self.qtype))) |tag|
            try w.writeAll(tag)
        else
            try w.print("{d}", .{self.qtype});
    }

    pub fn name(self: *const Question) []const u8 {
        return self.host[0..self.len];
    }
};

pub fn ttlSeconds(raw: u32) u32 {
    return if (raw > 0x7fffffff) 0 else raw;
}

pub const Record = struct {
    address: @import("../net/abi.zig").Address,
    ttl: u32,
};

pub const CacheInfo = struct {
    ttl_offsets: std.ArrayList(u16) = .empty,
    ttl: u32 = 0,
    opt_start: ?usize = null,
    has_soa: bool = false,
};

const Answers = std.array_hash_map.String(struct {
    records: std.ArrayList(Record) = .empty,
    target: ?[]const u8 = null,
    ttl: u32 = 0x7fffffff,
    visited: bool = false,
});

fn addAnswer(a: Allocator, answers: *Answers, owner: []const u8, kind: Type, ttl: u32, data: []const u8) !void {
    const entry = try answers.getOrPut(a, owner);
    if (!entry.found_existing) {
        entry.key_ptr.* = try a.dupe(u8, owner);
        entry.value_ptr.* = .{};
    }
    const node = entry.value_ptr;
    if (kind == .CNAME) {
        if (node.records.items.len != 0) return error.InvalidDns;
        if (node.target) |old| {
            if (!std.mem.eql(u8, old, data)) return error.InvalidDns;
        } else node.target = try a.dupe(u8, data);
        node.ttl = @min(node.ttl, ttl);
    } else {
        if (node.target != null) return error.InvalidDns;
        var record: Record = .{
            .address = .{ .version = if (kind == .A) 4 else 6, .ip = .{ .bytes = @splat(0) } },
            .ttl = ttl,
        };
        @memcpy(record.address.ip.bytes[0..data.len], data);
        try node.records.append(a, record);
    }
}

const Parser = struct {
    packet: []const u8,
    pos: usize = 12,
    labels: std.StaticBitSet(1 << 14) = .empty,
    flags: u16,
    answers: u16,
    authority: u16,
    additional: u16,
    edns: ?Edns = null,

    fn init(packet: []const u8) !Parser {
        if (packet.len < 12 or packet.len > 65535) return error.InvalidDns;
        return .{
            .packet = packet,
            .flags = std.mem.readInt(u16, packet[2..4], .big),
            .answers = std.mem.readInt(u16, packet[6..8], .big),
            .authority = std.mem.readInt(u16, packet[8..10], .big),
            .additional = std.mem.readInt(u16, packet[10..12], .big),
        };
    }

    fn take(self: *Parser, n: usize) ![]const u8 {
        if (n > self.packet.len - self.pos) return error.InvalidDns;
        self.pos += n;
        return self.packet[self.pos - n .. self.pos];
    }

    // Keep label lengths in dictionary keys: a literal dot is not a label boundary.
    fn readName(self: *Parser, buf: *[255]u8) ![]const u8 {
        const start = self.pos;
        var next_pos: ?usize = null;
        var len: usize = 0;
        while (true) {
            const offset = self.pos;
            const size = (try self.take(1))[0];
            if (offset < 1 << 14) self.labels.set(offset);
            if (size >= 0xc0) {
                const target = (@as(usize, size & 0x3f) << 8) | (try self.take(1))[0];
                // Only completed earlier names can be referenced, so cycles are impossible.
                if (target >= start or !self.labels.isSet(target)) return error.InvalidDns;
                if (next_pos == null) next_pos = self.pos;
                self.pos = target;
                continue;
            }
            if (size > 63 or len + size >= buf.len) return error.InvalidDns;
            buf[len] = size;
            len += 1;
            if (size == 0) {
                self.pos = next_pos orelse self.pos;
                return buf[0..len];
            }
            _ = std.ascii.lowerString(buf[len..], try self.take(size));
            len += size;
        }
    }

    fn question(self: *Parser, wire: []const u8) !Question {
        const fields = try self.take(4);
        var q: Question = .{
            .id = std.mem.readInt(u16, self.packet[0..2], .big),
            .qtype = std.mem.readInt(u16, fields[0..2], .big),
            .class = std.mem.readInt(u16, fields[2..4], .big),
            .rd = self.flags & 0x0100 != 0,
            .cd = self.flags & 0x0010 != 0,
            .ad = self.flags & 0x0020 != 0,
            .end = self.pos,
        };
        var rest = wire;
        while (rest[0] != 0) {
            const label = rest[1..][0..rest[0]];
            if (std.mem.findAny(u8, label, ".\x00") != null) return error.InvalidDns;
            if (q.len != 0) {
                q.host[q.len] = '.';
                q.len += 1;
            }
            @memcpy(q.host[q.len..][0..label.len], label);
            q.len += rest[0];
            rest = rest[1 + label.len ..];
        }
        return q;
    }

    fn replyQuestion(self: *Parser, q: *const Question, buf: *[255]u8) ![]const u8 {
        if (self.flags & 0xf840 != 0x8000 or std.mem.readInt(u16, self.packet[0..2], .big) != q.id) return error.InvalidDns;
        switch (std.mem.readInt(u16, self.packet[4..6], .big)) {
            0 => {
                if (self.flags & 15 == 0 or self.answers != 0) return error.InvalidDns;
                return &.{};
            },
            1 => {},
            else => return error.InvalidDns,
        }
        const owner = try self.readName(buf);
        const echoed = try self.question(owner);
        if (q.qtype != echoed.qtype or q.class != echoed.class or
            !std.mem.eql(u8, q.name(), echoed.name())) return error.InvalidDns;
        return owner;
    }

    fn records(self: *Parser, output: ?struct {
        arena: Allocator,
        map: ?*Answers,
        cache: ?*CacheInfo,
        class: u16,
    }) !void {
        const cache = if (output) |out| out.cache else null;
        const negative = self.flags & 15 == 3 or self.answers == 0;
        var minimum: u32 = 0x7fffffff;
        const before_extra = @as(usize, self.answers) + self.authority;
        for (0..before_extra + self.additional) |i| {
            const start = self.pos;
            var owner_buf: [255]u8 = undefined;
            const owner = try self.readName(&owner_buf);
            const fields = try self.take(10);
            const kind: Type = @fromBackingInt(std.mem.readInt(u16, fields[0..2], .big));
            const class = std.mem.readInt(u16, fields[2..4], .big);
            const raw_ttl = std.mem.readInt(u32, fields[4..8], .big);
            const ttl = ttlSeconds(raw_ttl);
            const ttl_offset: u16 = @intCast(self.pos - 6);
            const size = std.mem.readInt(u16, fields[8..10], .big);
            const end = self.pos + size;
            var target_buf: [255]u8 = undefined;
            var data: []const u8 = undefined;
            switch (kind) {
                .NS, .CNAME, .PTR, .DNAME => data = try self.readName(&target_buf),
                .SOA => {
                    _ = try self.readName(&target_buf);
                    _ = try self.readName(&target_buf);
                    const soa = try self.take(20);
                    if (cache) |info| {
                        if (negative and i >= self.answers and i < before_extra and class == output.?.class) {
                            const seconds = ttlSeconds(std.mem.readInt(u32, soa[16..20], .big));
                            minimum = @min(minimum, seconds, 3600);
                            info.has_soa = true;
                        }
                    }
                },
                .MX, .SRV => {
                    _ = try self.take(if (kind == .MX) 2 else 6);
                    _ = try self.readName(&target_buf);
                },
                opt_type => {
                    if (self.edns != null or i < before_extra or owner.len != 1) return error.InvalidDns;
                    self.edns = .{
                        .payload = class,
                        .extended_rcode = fields[4],
                        .version = fields[5],
                        .dnssec_ok = raw_ttl & 0x8000 != 0,
                        .start = start,
                        .end = end,
                        .has_options = size != 0,
                    };
                    while (self.pos < end) {
                        const option = try self.take(4);
                        _ = try self.take(std.mem.readInt(u16, option[2..4], .big));
                    }
                },
                else => data = try self.take(size),
            }
            if (self.pos != end) return error.InvalidDns;
            if (kind == opt_type) continue;
            if (cache) |info| {
                try info.ttl_offsets.append(output.?.arena, ttl_offset);
                minimum = @min(minimum, ttl);
            }
            if (class != 1) continue;
            if ((kind == .A and size != 4) or (kind == .AAAA and size != 16)) return error.InvalidDns;
            const out = output orelse continue;
            const answers = out.map orelse continue;
            if (i < self.answers and (kind == .A or kind == .AAAA or kind == .CNAME))
                try addAnswer(out.arena, answers, owner, kind, ttl, data);
        }
        if (self.pos != self.packet.len) return error.InvalidDns;
        if (cache) |info| {
            if (negative and !info.has_soa) return;
            if (self.edns) |edns| {
                if (edns.extended_rcode != 0 or edns.version != 0 or edns.end != self.pos) return;
                info.opt_start = edns.start;
            }
            info.ttl = minimum;
        }
    }
};

pub fn query(packet: []const u8) !Question {
    var p = try Parser.init(packet);
    if (std.mem.readInt(u16, packet[4..6], .big) != 1) return error.InvalidDns;
    if (p.flags & ~@as(u16, 0x0130) != 0 or p.answers != 0 or p.authority != 0) return error.InvalidDns;
    var buf: [255]u8 = undefined;
    var q = try p.question(try p.readName(&buf));
    try p.records(null);
    // Additional records other than OPT (e.g. TSIG) are not part of the cache key.
    q.extra_records = p.additional > @as(u16, @intFromBool(p.edns != null));
    if (p.edns) |edns| {
        if (edns.extended_rcode != 0) return error.InvalidDns;
        q.edns = edns;
    }
    return q;
}

fn minimal(packet: []u8, q: *const Question, flags: u16, extended_rcode: u8) usize {
    std.mem.writeInt(u16, packet[0..2], q.id, .big);
    const qr_rd: u16 = if (q.rd) 0x8100 else 0x8000;
    std.mem.writeInt(u16, packet[2..4], qr_rd | flags, .big);
    @memset(packet[6..12], 0);
    return appendOpt(packet, q.end, q, extended_rcode);
}

pub fn appendOpt(packet: []u8, end: usize, q: *const Question, extended_rcode: u8) usize {
    const edns = q.edns orelse return end;
    const count = std.mem.readInt(u16, packet[10..12], .big);
    std.mem.writeInt(u16, packet[10..12], count + 1, .big);
    const rr = packet[end..][0..11];
    @memset(rr, 0);
    std.mem.writeInt(u16, rr[1..3], @backingInt(opt_type), .big);
    std.mem.writeInt(u16, rr[3..5], @intCast(q.udpLimit()), .big);
    rr[5] = extended_rcode;
    if (edns.dnssec_ok) rr[7] = 0x80;
    return end + rr.len;
}

pub fn nodata(packet: []u8, q: *const Question) usize {
    const badvers = q.edns != null and q.edns.?.version != 0;
    return minimal(packet, q, 0x0080, @intFromBool(badvers));
}

pub fn servfail(packet: []u8, q: *const Question) usize {
    return minimal(packet, q, 0x0082, 0);
}

// A truncated datagram can end inside an RR. Only trust TC after matching the question.
pub fn isTruncated(q: *const Question, packet: []const u8) !bool {
    if (packet.len < 3 or packet[2] & 2 == 0) return false;
    var p = try Parser.init(packet);
    var buf: [255]u8 = undefined;
    if ((try p.replyQuestion(q, &buf)).len == 0) return error.InvalidDns;
    return true;
}

pub fn validateReply(q: *const Question, reply: []const u8) !u8 {
    var p = try Parser.init(reply);
    var buf: [255]u8 = undefined;
    _ = try p.replyQuestion(q, &buf);
    try p.records(null);
    return if (p.edns) |edns| edns.extended_rcode else 0;
}

fn truncated(packet: []u8, q: *const Question, reply: []const u8) usize {
    const ext = validateReply(q, reply) catch return servfail(packet, q);
    return truncatedValidated(packet, q, reply, ext);
}

pub fn truncatedValidated(packet: []u8, q: *const Question, reply: []const u8, ext: u8) usize {
    if (ext != 0 and q.edns == null) return servfail(packet, q);
    const flags = std.mem.readInt(u16, reply[2..4], .big);
    // Preserve AA, RA, AD, CD and the low RCODE; RD comes from the request.
    return minimal(packet, q, 0x0200 | (flags & 0x04bf), ext);
}

pub fn response(a: Allocator, q: *const Question, packet: []const u8) ![]const Record {
    return (try parseResponse(a, q, packet, null)).records;
}

const Response = struct {
    records: []const Record = &.{},
    extended_rcode: u8 = 0,
};

pub fn parseResponse(a: Allocator, q: *const Question, packet: []const u8, cache: ?*CacheInfo) !Response {
    var p = try Parser.init(packet);
    var buf: [255]u8 = undefined;
    var owner = try p.replyQuestion(q, &buf);

    var answers: Answers = .empty;
    const project = q.class == 1 and p.flags & 0x020f == 0;
    const collect = owner.len != 0 and switch (p.flags & 0x020f) {
        0, 3 => true,
        else => false,
    };
    try p.records(.{
        .arena = a,
        .map = if (project) &answers else null,
        .cache = if (collect) cache else null,
        .class = q.class,
    });
    const ext = if (p.edns) |edns| edns.extended_rcode else 0;
    if (!project or ext != 0) return .{ .extended_rcode = ext };

    var ttl: u32 = 0x7fffffff;
    while (answers.getPtr(owner)) |node| {
        if (node.visited) return error.InvalidDns;
        node.visited = true;
        if (node.target) |target| {
            owner = target;
            ttl = @min(ttl, node.ttl);
            continue;
        }

        var a_ttl = ttl;
        var aaaa_ttl = ttl;
        for (node.records.items) |record| {
            const minimum = if (record.address.version == 4) &a_ttl else &aaaa_ttl;
            minimum.* = @min(minimum.*, record.ttl);
        }
        for (node.records.items) |*record| {
            record.ttl = if (record.address.version == 4) a_ttl else aaaa_ttl;
        }
        return .{ .records = node.records.items };
    }
    return .{};
}

const testing = std.testing;
const counts = "\x00\x00\x00\x00\x00\x00";
const question_bytes = "\x01A\x04TesT\x00\x00\x01\x00\x01";
const request = "\x12\x34\x01\x30\x00\x01" ++ counts ++ question_bytes;
const opt = "\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00";
const edns_request = request[0..11] ++ "\x01" ++ question_bytes ++ opt;
const reply_header = "\x12\x34\x81\x80\x00\x01";
const ipv4 = "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";
const alias = "\x00\x05\x00\x01\x00\x00\x00\x1e\x00\x04";
const loopback = @as([15]u8, @splat(0)) ++ "\x01";
const chain = reply_header ++ "\x00\x06\x00\x00\x00\x01" ++ question_bytes ++
    "\x01c\xc0\x0e" ++ ipv4 ++
    "\x01b\xc0\x0e" ++ alias ++ "\x01C\xc0\x0e" ++
    "\x01x\xc0\x0e" ++ ipv4 ++
    "\xc0\x0c" ++ alias[0..7] ++ "\x14" ++ alias[8..] ++ "\x01B\xc0\x0e" ++
    "\xc0\x0c" ++ alias ++ "\x01b\xc0\x0e" ++
    "\xc0\x18\x00\x1c\x00\x01\x00\x00\x00\x0a\x00\x10" ++ loopback ++
    "\xc0\x18" ++ ipv4;

test "question logs escape labels and preserve unknown query types" {
    var q = try query(request);
    try testing.expectFmt("a.test/A", "{f}", .{&q});
    q.host[0] = '\n';
    q.qtype = 65535;
    try testing.expectFmt("\\n.test/65535", "{f}", .{&q});
}

test "plain NODATA and SERVFAIL preserve only the question and RD" {
    var packet = request.*;
    const q = try query(&packet);
    try testing.expectEqualStrings("a.test", q.name());
    try testing.expectEqual(qtype("A").?, q.qtype);
    try testing.expectEqual(257, qtype("CAA").?);
    try testing.expect(qtype("a") == null);
    try testing.expectEqual(512, q.udpLimit());
    const n = nodata(&packet, &q);
    try testing.expectEqualSlices(u8, reply_header ++ counts ++ question_bytes, packet[0..n]);
    packet = request.*;
    const m = servfail(&packet, &q);
    try testing.expectEqualSlices(u8, "\x12\x34\x81\x82" ++ request[4..], packet[0..m]);
}

test "local EDNS replies keep payload and DO but discard other records, options and Z" {
    var packet = (request[0..11] ++ "\x02" ++ question_bytes ++ "\xc0\x0c" ++ ipv4 ++
        opt[0..7] ++ "\xff\xff\x00\x05\xfd\xe9\x00\x01x").*;
    const q = try query(&packet);
    try testing.expectEqual(1232, q.udpLimit());
    const n = nodata(&packet, &q);
    try testing.expectEqualSlices(u8, reply_header ++ edns_request[6..], packet[0..n]);
    try testing.expectEqual(0, (try response(testing.allocator, &q, packet[0..n])).len);

    var small = (edns_request[0 .. request.len + 3] ++ "\x00\x00\x00\x00\x00\x00\x00\x00").*;
    const sq = try query(&small);
    try testing.expectEqual(512, sq.udpLimit());
    const m = servfail(&small, &sq);
    try testing.expectEqualSlices(u8, "\x12\x34\x81\x82" ++ edns_request[4 .. request.len + 3] ++
        "\x02\x00\x00\x00\x00\x00\x00\x00", small[0..m]);
}

test "unsupported EDNS version gets BADVERS in an EDNS0 OPT" {
    var packet = edns_request.*;
    packet[request.len + 6] = 1;
    const q = try query(&packet);
    const n = nodata(&packet, &q);
    try testing.expectEqualSlices(u8, reply_header ++ edns_request[6 .. request.len + 5] ++ "\x01" ++ opt[6..], packet[0..n]);
}

test "TC keeps upstream flags and full RCODE but uses the original question and minimal OPT" {
    var packet = edns_request.*;
    const q = try query(&packet);
    const upstream = "\x12\x34\x85\xb3" ++ chain[4 .. chain.len - 16] ++ opt[0..5] ++ "\x02\x00\x00\x00\x00\x00";
    const n = truncated(&packet, &q, upstream);
    try testing.expectEqualSlices(u8, "\x12\x34\x87\xb3" ++ edns_request[4 .. request.len + 5] ++ "\x02" ++ opt[6..], packet[0..n]);
    try testing.expectEqual(0, (try response(testing.allocator, &q, packet[0..n])).len);

    var plain = request.*;
    const pq = try query(&plain);
    const m = truncated(&plain, &pq, chain);
    try testing.expectEqualSlices(u8, "\x12\x34\x83\x80" ++ request[4..], plain[0..m]);
    for ([_][]const u8{ upstream, chain[0..10], chain[0 .. chain.len - 1] }) |invalid| {
        plain = request.*;
        const len = truncated(&plain, &pq, invalid);
        try testing.expectEqualSlices(u8, "\x12\x34\x81\x82" ++ request[4..], plain[0..len]);
    }
}

test "query rejects nonstandard headers, damaged names and incomplete sections" {
    const label = "\x3f" ++ @as([63]u8, @splat('x'));
    for (0..request.len) |n| try testing.expectError(error.InvalidDns, query(request[0..n]));
    for ([_][]const u8{
        request ++ "\x00",
        reply_header ++ counts ++ question_bytes,
        "\x12\x34\x09" ++ request[3..],
        request[0..5] ++ "\x02" ++ request[6..],
        request[0..12] ++ "\xc0\x0c\x00\x01\x00\x01",
        request[0..12] ++ label ++ label ++ label ++ label ++ "\x00\x00\x01\x00\x01",
        request[0..11] ++ "\x01" ++ question_bytes ++ opt[0..10],
        request[0..11] ++ "\x02" ++ question_bytes ++ opt ++ opt,
        request[0..11] ++ "\x01" ++ question_bytes ++ "\x01x" ++ opt,
        edns_request[0 .. request.len + 5] ++ "\x01" ++ opt[6..],
        edns_request[0 .. edns_request.len - 1] ++ "\x04\x00\x01\x00\x01",
        request[0..11] ++ "\x01" ++ question_bytes ++ "\xc0\x18" ++ ipv4,
    }) |packet| try testing.expectError(error.InvalidDns, query(packet));
}

test "unordered CNAME chain limits TTL and excludes unrelated and additional addresses" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const q = try query(request);
    const records = try response(arena.allocator(), &q, chain);
    try testing.expectEqual(2, records.len);
    try testing.expectEqual(20, records[0].ttl);
    try testing.expectEqual(4, records[0].address.version);
    try testing.expectEqualSlices(u8, "\xc0\x00\x02\x01" ++ @as([12]u8, @splat(0)), &records[0].address.ip.bytes);
    try testing.expectEqual(10, records[1].ttl);
    try testing.expectEqual(6, records[1].address.version);
    try testing.expectEqualSlices(u8, loopback, &records[1].address.ip.bytes);
}

const ipv6 = "\x00\x1c\x00\x01\x00\x00\x00\x28\x00\x10" ++ loopback;
const mixed_ttls = reply_header ++ "\x00\x04\x00\x00\x00\x00" ++ question_bytes ++
    "\xc0\x0c" ++ ipv4 ++ "\xc0\x0c" ++ ipv6 ++
    "\xc0\x0c" ++ ipv4[0..7] ++ "\x14\x00\x04\xc0\x00\x02\x02" ++
    "\xc0\x0c" ++ ipv6[0..4] ++ "\x80" ++ ipv6[5 .. ipv6.len - 1] ++ "\x02";

test "RRSet TTL minima are independent by family and a high TTL bit means zero" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const q = try query(request);
    const records = try response(arena.allocator(), &q, mixed_ttls);
    try testing.expectEqual(4, records.len);
    for (records, [_]u32{ 20, 0, 20, 0 }) |record, ttl| try testing.expectEqual(ttl, record.ttl);
}

const two = reply_header ++ "\x00\x02\x00\x00\x00\x00" ++ question_bytes;
const cname = "\xc0\x0c" ++ alias ++ "\x01b\xc0\x0e";

test "CNAME and addresses at the same owner conflict in either order" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const q = try query(request);
    for ([_][]const u8{
        two ++ cname ++ "\xc0\x0c" ++ ipv4,
        two ++ "\xc0\x0c" ++ ipv6 ++ cname,
        two ++ cname ++ "\xc0\x0c" ++ alias ++ "\x01c\xc0\x0e",
    }) |packet| try testing.expectError(error.InvalidDns, response(arena.allocator(), &q, packet));
}

test "response checks identity, lengths, compression and CNAME cycles even with out-of-order data" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const q = try query(request);
    for (0..chain.len) |n| try testing.expectError(error.InvalidDns, response(a, &q, chain[0..n]));
    const one = reply_header ++ "\x00\x01\x00\x00\x00\x00" ++ question_bytes;
    for ([_][]const u8{
        request,
        chain ++ "x",
        one ++ "\xc0\x0d" ++ ipv4,
        one ++ "\xc0\x0c" ++ alias ++ "\x01a\xc0\x0e",
        one ++ "\xc0\x0c" ++ alias ++ "\x01a\xc0\x24",
        one ++ "\xc0\x0c" ++ alias ++ "\xc0\x0c\x00\x00",
        one ++ "\xc0\x0c" ++ ipv4[0..9] ++ "\x03abc",
    }) |packet| try testing.expectError(error.InvalidDns, response(a, &q, packet));
    inline for (.{ 0, 2, 13, 21, 23 }) |index| {
        var packet = chain.*;
        packet[index] ^= 0x80;
        try testing.expectError(error.InvalidDns, response(a, &q, &packet));
    }
}

test "questionless errors require matching ID, response flags and intact sections" {
    const q = try query(request);
    var packet = ("\x12\x34\x81\x81\x00\x00" ++ counts).*;
    for ([_]u8{ 1, 4, 5 }) |rcode| {
        packet[3] = 0x80 | rcode;
        try testing.expectEqual(0, (try response(testing.allocator, &q, &packet)).len);
    }
    for ([_]usize{ 0, 2, 5, 11 }) |i| {
        var bad = packet;
        bad[i] ^= 0x80;
        try testing.expectError(error.InvalidDns, validateReply(&q, &bad));
    }
    packet[3] = 0x80;
    try testing.expectError(error.InvalidDns, validateReply(&q, &packet));
}

test "TC, RCODE and EDNS extended errors pass without projection" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const q = try query(request);
    for ([_][]const u8{
        "\x12\x34\x83" ++ chain[3..],
        "\x12\x34\x81\x83" ++ chain[4..],
        chain[0 .. chain.len - 16] ++ opt[0..5] ++ "\x01" ++ opt[6..],
    }) |packet| try testing.expectEqual(0, (try response(arena.allocator(), &q, packet)).len);
}

fn fuzzPacket(_: void, smith: *testing.Smith) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var buf: [65535]u8 = undefined;
    const packet = buf[0..smith.slice(&buf)];
    const known = try query(request);
    _ = response(arena.allocator(), &known, packet) catch |err| switch (err) {
        error.InvalidDns => {},
        else => return err,
    };
    var original = edns_request.*;
    const edns = try query(&original);
    const n = truncated(&original, &edns, packet);
    try testing.expectEqual(0, (try response(arena.allocator(), &edns, original[0..n])).len);
    const q = query(packet) catch return;
    inline for (.{ nodata, servfail }) |emit| {
        const len = emit(packet, &q);
        try testing.expect(len <= q.udpLimit());
        try testing.expectEqual(0, (try response(arena.allocator(), &q, packet[0..len])).len);
    }
}

test "fuzz DNS query, rejection and upstream response" {
    try testing.fuzz({}, fuzzPacket, .{ .corpus = &.{
        "\xff\xff\x00\x00" ++ request,
        "\xff\xff\x00\x00" ++ edns_request,
        "\xff\xff\x00\x00" ++ chain,
        "\xff\xff\x00\x00" ++ mixed_ttls,
        "\xff\xff\x00\x00" ++ two ++ cname ++ "\xc0\x0c" ++ ipv4,
    } });
}
