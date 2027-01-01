const std = @import("std");
const log = @import("../log.zig").scoped(.config);
const routing = @import("policy.zig");
const Reader = std.Io.Reader;
const Allocator = std.mem.Allocator;
const Text = []const u8;
const eql = std.ascii.eqlIgnoreCase;

pub const Sources = struct {
    scratch: std.heap.ArenaAllocator,
    ip: Source = .{ .kind = .ip },
    site: Source = .{ .kind = .site },
};
const Request = struct {
    tag: Text,
    attribute: ?Text = null,
    exclude: bool = false,
    hits: routing.Match,
    found: bool = false,
};
const Source = struct {
    kind: enum { ip, site },
    requests: std.ArrayList(Request) = .empty,

    pub fn add(self: *Source, arena: Allocator, value: Text, hits: routing.Match) !void {
        const tag = try arena.dupe(u8, value);
        var req: Request = .{ .tag = tag, .hits = hits };
        if (std.mem.cutScalar(u8, tag, '@')) |parts| {
            if (self.kind != .site) return error.InvalidGeoSelector;
            req.tag = parts[0];
            req.exclude = std.mem.startsWith(u8, parts[1], "!");
            const attr = parts[1][@intFromBool(req.exclude)..];
            if (attr.len == 0 or std.mem.findAny(u8, attr, "@! \t\x00") != null) return error.InvalidGeoSelector;
            req.attribute = attr;
        }
        if (req.tag.len == 0 or std.mem.findAny(u8, req.tag, ": \t\x00") != null) return error.InvalidGeoSelector;
        try self.requests.append(arena, req);
    }

    pub fn load(self: Source, gpa: Allocator, arena: Allocator, io: std.Io, filename: ?Text, limit: ?usize, policy: *routing.Policy) !void {
        if (self.requests.items.len == 0 and limit == null) return;
        const path = filename orelse return switch (self.kind) {
            .ip => error.MissingGeoIpPath,
            .site => error.MissingGeoSitePath,
        };
        const file = try std.Io.Dir.cwd().openFile(io, path, .{});
        errdefer log.warn("failed to decode {f}", .{std.zig.fmtString(path)});
        defer file.close(io);
        const size = try file.length(io);
        if (limit) |max| if (size > max) return error.StreamTooLong;
        if (self.requests.items.len == 0) return;
        var buf: [16384]u8 = undefined;
        var stream = file.reader(io, &buf);
        self.readGroups(gpa, arena, &stream, size, policy) catch |err| switch (err) {
            error.EndOfStream => return error.TruncatedGeoData,
            error.ReadFailed => {
                if (stream.err) |cause| return cause;
                return stream.seek_err orelse err;
            },
            else => return err,
        };
        for (self.requests.items) |req| if (!req.found) {
            log.warn("missing tag '{f}' in {f}", .{ std.zig.fmtString(req.tag), std.zig.fmtString(path) });
            return error.MissingGeoTag;
        };
    }

    pub fn loadBytes(self: Source, gpa: Allocator, arena: Allocator, data: Text, policy: *routing.Policy) !void {
        for (self.requests.items) |*req| req.found = false;
        self.decodeBytes(gpa, arena, data, policy) catch |err| switch (err) {
            error.EndOfStream => return error.TruncatedGeoData,
            else => return err,
        };
        for (self.requests.items) |req| if (!req.found) return error.MissingGeoTag;
    }

    fn decodeBytes(self: Source, gpa: Allocator, arena: Allocator, data: Text, policy: *routing.Policy) !void {
        var r = Reader.fixed(data);
        var has_group = false;
        while (r.bufferedLen() != 0) switch (try Mode.full.key(&r)) {
            10 => {
                try decodeGroup(gpa, arena, self, try Mode.full.bytes(&r), policy, .full);
                has_group = true;
            },
            else => |field| try Mode.full.skip(&r, field, 1),
        };
        if (!has_group) return error.EmptyGeoData;
    }

    fn readGroups(self: Source, gpa: Allocator, arena: Allocator, stream: *std.Io.File.Reader, size: u64, policy: *routing.Policy) !void {
        const r = &stream.interface;
        // Only one country message is buffered, even when its code follows its records.
        while (stream.logicalPos() < size) {
            const field = try Mode.selected.key(r);
            if (field != 10) {
                try Mode.selected.skip(r, field, 1);
                continue;
            }
            const len = try r.takeLeb128(u32);
            if (len > size - stream.logicalPos()) return error.TruncatedGeoData;
            const buffered = len <= r.buffer.len;
            const group = if (buffered) try r.take(len) else try r.readAllocAll(gpa, len);
            defer if (!buffered) gpa.free(group);
            try decodeGroup(gpa, arena, self, group, policy, .selected);
        }
    }
};

const Mode = enum {
    selected,
    full,

    fn varint(comptime mode: Mode, r: *Reader, comptime T: type) !T {
        const before = r.bufferedLen();
        const value = try r.takeLeb128(T);
        // LEB128 accepts padding beyond protobuf's ten-byte limit.
        if (mode == .full and before - r.bufferedLen() > 10) return error.Overflow;
        return value;
    }

    fn key(comptime mode: Mode, r: *Reader) !u32 {
        const field = try mode.varint(r, u32);
        if (field < 8) return error.InvalidField;
        return field;
    }

    fn skip(comptime mode: Mode, r: *Reader, field: u32, last_known: u32) !void {
        if (mode == .full and field >> 3 <= last_known) return error.InvalidWireType;
        switch (field & 7) {
            0 => _ = try mode.varint(r, u64),
            1 => try r.discardAll(8),
            2 => try r.discardAll(try mode.varint(r, u32)),
            5 => try r.discardAll(4),
            else => return error.InvalidWireType,
        }
    }

    fn bytes(comptime mode: Mode, r: *Reader) !Text {
        const n = try mode.varint(r, u32);
        if (n > r.bufferedLen()) return error.TruncatedGeoData;
        return r.take(n);
    }
};

// Represent half-open IP ranges with one extra bit for the end of IPv6 space.
pub const Range = struct {
    width: u8,
    start: u129,
    end: u129,

    fn init(ip: Text, prefix: u64) !Range {
        const addr: u129 = switch (ip.len) {
            4 => std.mem.readInt(u32, ip[0..4], .big),
            16 => std.mem.readInt(u128, ip[0..16], .big),
            else => return error.InvalidCidr,
        };
        const width: u8 = @intCast(ip.len * 8);
        if (prefix > width) return error.InvalidCidr;
        const size = @as(u129, 1) << @intCast(width - prefix);
        const start = addr & ~(size - 1);
        return .{ .width = width, .start = start, .end = start + size };
    }

    fn less(_: void, a: Range, b: Range) bool {
        return a.start < b.start;
    }

    pub fn next(self: *Range, buffer: *[16]u8) ?struct { Text, u8 } {
        if (self.start >= self.end) return null;
        const shift = @min(@ctz(self.start), std.math.log2_int(u129, self.end - self.start));
        std.mem.writeInt(u128, buffer, @intCast(self.start), .big);
        self.start += @as(u129, 1) << @intCast(shift);
        return .{ buffer[16 - self.width / 8 ..], self.width - shift };
    }

    fn emit(self: Range, arena: Allocator, policy: *routing.Policy, hits: routing.Match) !void {
        var remaining = self;
        var buf: [16]u8 = undefined;
        while (remaining.next(&buf)) |p| try policy.addPrefix(arena, p[0], p[1], hits);
    }
};

fn decodeGroup(gpa: Allocator, arena: Allocator, source: Source, data: Text, policy: *routing.Policy, comptime mode: Mode) !void {
    var r = Reader.fixed(data);
    var code: Text = "";
    var inverse = false;
    while (r.bufferedLen() != 0) {
        switch (try mode.key(&r)) {
            10 => code = try mode.bytes(&r),
            18 => _ = try mode.bytes(&r),
            24 => inverse = (try mode.varint(&r, u64)) != 0,
            else => |field| try mode.skip(&r, field, if (source.kind == .ip) 3 else 2),
        }
    }
    if (code.len == 0 or (mode == .full and !std.unicode.utf8ValidateSlice(code))) return error.InvalidGeoTag;
    var selected: routing.Match = .{};
    var filters: std.ArrayList(*const Request) = .empty;
    defer filters.deinit(gpa);
    for (source.requests.items) |*req| {
        if (!eql(req.tag, code)) continue;
        req.found = true;
        if (req.attribute == null) {
            selected.merge(req.hits);
        } else {
            try filters.append(gpa, req);
        }
    }
    const wanted = filters.items.len != 0 or selected.skip or selected.bits.first() != null;
    if (mode == .selected and !wanted) return;
    var has_record = false;
    var excluded: std.ArrayList(Range) = .empty;
    defer excluded.deinit(gpa);
    r = Reader.fixed(data);
    while (r.bufferedLen() != 0) {
        const field = try mode.key(&r);
        if (field != 18) {
            try mode.skip(&r, field, 0);
            continue;
        }
        const record = try mode.bytes(&r);
        has_record = true;
        if (source.kind == .ip) {
            var cidr = Reader.fixed(record);
            var ip: Text = "";
            var prefix: u64 = 0;
            while (cidr.bufferedLen() != 0) switch (try mode.key(&cidr)) {
                10 => ip = try mode.bytes(&cidr),
                16 => prefix = try mode.varint(&cidr, u64),
                else => |other| try mode.skip(&cidr, other, 2),
            };
            if (!wanted) {
                _ = try Range.init(ip, prefix);
            } else if (inverse) {
                try excluded.append(gpa, try Range.init(ip, prefix));
            } else {
                try policy.addPrefix(arena, ip, prefix, selected);
            }
        } else {
            var hits = selected;
            for (filters.items) |req| {
                if (try hasAttribute(record, req.attribute.?) != req.exclude) hits.merge(req.hits);
            }
            const matched = hits.skip or hits.bits.first() != null;
            if (mode == .selected and !matched) continue;
            var domain = Reader.fixed(record);
            var kind: u32 = 0;
            var value: Text = "";
            while (domain.bufferedLen() != 0) switch (try mode.key(&domain)) {
                8 => kind = try mode.varint(&domain, u32),
                18 => value = try mode.bytes(&domain),
                26 => {
                    const attr = try mode.bytes(&domain);
                    if (mode == .full) _ = try attribute(attr, mode);
                },
                else => |other| try mode.skip(&domain, other, 3),
            };
            if (mode == .full and (value.len == 0 or !std.unicode.utf8ValidateSlice(value))) return error.InvalidDomain;
            const domain_kind: routing.DomainKind = switch (kind) {
                0 => .keyword,
                1 => .regex,
                2 => .suffix,
                3 => .exact,
                else => return error.InvalidDomainType,
            };
            if (matched) {
                try policy.addDomain(arena, domain_kind, value, hits);
            } else {
                try routing.validateDomain(domain_kind, value);
            }
        }
    }
    if (mode == .full and !has_record) return error.EmptyGeoData;
    if (wanted and source.kind == .ip and inverse) {
        // Complement the union, not individual CIDRs: adjacent actions may share a bit.
        std.mem.sortUnstable(Range, excluded.items, {}, Range.less);
        for ([_]u8{ 32, 128 }) |width| {
            var gap: Range = .{ .width = width, .start = 0, .end = 0 };
            for (excluded.items) |range| {
                if (range.width != width) continue;
                gap.end = range.start;
                try gap.emit(arena, policy, selected);
                gap.start = @max(gap.start, range.end);
            }
            gap.end = @as(u129, 1) << width;
            try gap.emit(arena, policy, selected);
        }
    }
}

fn hasAttribute(data: Text, name: Text) !bool {
    var r = Reader.fixed(data);
    while (r.bufferedLen() != 0) switch (try Mode.selected.key(&r)) {
        26 => {
            const attr = try attribute(try Mode.selected.bytes(&r), .selected) orelse continue;
            if (eql(attr, name)) return true;
        },
        else => |field| try Mode.selected.skip(&r, field, 0),
    };
    return false;
}

fn attribute(data: Text, comptime mode: Mode) !?Text {
    var attr = Reader.fixed(data);
    var name: Text = "";
    var enabled = true;
    while (attr.bufferedLen() != 0) switch (try mode.key(&attr)) {
        10 => name = try mode.bytes(&attr),
        16 => enabled = try mode.varint(&attr, u64) != 0,
        24 => {
            _ = try mode.varint(&attr, u64);
            enabled = true;
        },
        else => |other| try mode.skip(&attr, other, 3),
    };
    if (mode == .full and (name.len == 0 or !std.unicode.utf8ValidateSlice(name))) return error.InvalidGeoAttribute;
    return if (enabled) name else null;
}

fn testGroup(comptime tag: Text, comptime record: Text) Text {
    return &[_]u8{ 10, tag.len + record.len + 4, 10, tag.len } ++ tag ++ &[_]u8{ 18, record.len } ++ record;
}

test "loadBytes validates every GeoIP group and checks tags per download" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var policy: routing.Policy = .{ .fallback = .{} };
    var ip: Source = .{ .kind = .ip };
    const cidr = "\x0a\x04\xc0\x00\x02\x00\x10\x18";
    const other = comptime testGroup("other", cidr);
    try t.expectError(error.EmptyGeoData, ip.loadBytes(t.allocator, arena.allocator(), "", &policy));
    try t.expectError(error.EmptyGeoData, ip.loadBytes(t.allocator, arena.allocator(), "\x0a\x03\x0a\x01x", &policy));
    try t.expectError(error.TruncatedGeoData, ip.loadBytes(t.allocator, arena.allocator(), other ++ "\x0a\x80", &policy));
    const padding: [10]u8 = @splat(0x80);
    try t.expectError(error.Overflow, ip.loadBytes(t.allocator, arena.allocator(), other ++ "\x28" ++ padding ++ "\x00", &policy));
    try t.expectError(error.InvalidCidr, ip.loadBytes(t.allocator, arena.allocator(), testGroup("x", cidr ++ "\x10\x21"), &policy));
    try ip.loadBytes(t.allocator, arena.allocator(), other, &policy);
    try ip.add(arena.allocator(), "cn", .{ .skip = true });
    try ip.loadBytes(t.allocator, arena.allocator(), comptime other ++ testGroup("CN", cidr), &policy);
    try t.expectEqual(1, policy.prefixes.items.len);
    try t.expectError(error.MissingGeoTag, ip.loadBytes(t.allocator, arena.allocator(), other, &policy));
}

test "loadBytes validates unmatched GeoSite records and attributes" {
    const t = std.testing;
    t.log_level = .err;
    defer t.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var policy = routing.Policy.init(t.allocator);
    defer policy.deinit();
    var site: Source = .{ .kind = .site };
    const domain = "\x08\x02\x12\x04test";
    try t.expectError(error.InvalidDomain, site.loadBytes(t.allocator, arena.allocator(), testGroup("x", "\x08\x02"), &policy));
    try t.expectError(error.InvalidWireType, site.loadBytes(t.allocator, arena.allocator(), testGroup("x", domain ++ "\x18\x01"), &policy));
    try site.add(arena.allocator(), "x@cn", .{ .skip = true });
    try t.expectError(error.InvalidDomainType, site.loadBytes(t.allocator, arena.allocator(), testGroup("x", domain ++ "\x08\x04"), &policy));
    const selected = comptime testGroup("x", domain ++ "\x1a\x04\x0a\x02CN");
    const corrupt = comptime testGroup("other", domain ++ "\x1a\x01\x80");
    {
        var first = routing.Policy.init(t.allocator);
        defer first.deinit();
        try site.loadBytes(t.allocator, arena.allocator(), selected, &first);
        try first.finish(arena.allocator());
        try t.expect((try first.domainHits("a.test")).skip);
    }
    try t.expectError(error.TruncatedGeoData, site.loadBytes(t.allocator, arena.allocator(), selected ++ corrupt, &policy));
    const bad_exact = comptime testGroup("other", "\x08\x03\x12\x07a..test");
    const bad_regex = comptime testGroup("other", "\x08\x01\x12\x01(");
    try t.expectError(error.InvalidDomain, site.loadBytes(t.allocator, arena.allocator(), selected ++ bad_exact, &policy));
    try t.expectError(error.InvalidRegex, site.loadBytes(t.allocator, arena.allocator(), selected ++ bad_regex, &policy));
    try t.expectError(error.InvalidDomain, site.loadBytes(t.allocator, arena.allocator(), testGroup("x", "\x12\x03a b"), &policy));
    try site.loadBytes(t.allocator, arena.allocator(), comptime selected ++ testGroup("other", "\x08\x01\x12\x01x"), &policy);
    try policy.finish(arena.allocator());
    try t.expect((try policy.domainHits("a.test")).skip);
    try t.expect(policy.scratch == null);
    try t.expectEqual(0, policy.regexes.count());
}
