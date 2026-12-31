const std = @import("std");
const routing = @import("routing.zig");
const Reader = std.Io.Reader;
const Allocator = std.mem.Allocator;
const Text = []const u8;
const eql = std.ascii.eqlIgnoreCase;

pub const Sources = struct {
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

    pub fn add(self: *Source, arena: Allocator, tag: Text, hits: routing.Match) !void {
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

    pub fn load(self: Source, arena: *std.heap.ArenaAllocator, io: std.Io, dir: Text, filename: ?Text, policy: *routing.Policy) !void {
        if (self.requests.items.len == 0) return;
        const name = filename orelse return switch (self.kind) {
            .ip => error.MissingGeoIpPath,
            .site => error.MissingGeoSitePath,
        };
        const path = try std.fs.path.resolveAlloc(arena.allocator(), &.{ dir, name });
        errdefer std.log.warn("failed to decode {s}", .{path});
        const file = try std.Io.Dir.cwd().openFile(io, path, .{});
        defer file.close(io);
        const size = try file.length(io);
        var buf: [16384]u8 = undefined;
        var stream = file.reader(io, &buf);
        self.readGroups(arena, &stream, size, policy) catch |err| switch (err) {
            error.EndOfStream => return error.TruncatedGeoData,
            error.ReadFailed => {
                if (stream.err) |cause| return cause;
                return stream.seek_err orelse err;
            },
            else => return err,
        };
        for (self.requests.items) |req| if (!req.found) {
            std.log.warn("missing tag '{s}' in {s}", .{ req.tag, path });
            return error.MissingGeoTag;
        };
    }

    fn readGroups(self: Source, arena: *std.heap.ArenaAllocator, stream: *std.Io.File.Reader, size: u64, policy: *routing.Policy) !void {
        const r = &stream.interface;
        // Only one country message is buffered, even when its code follows its records.
        while (stream.logicalPos() < size) {
            const field = try key(r);
            if (field != 10) {
                try skip(r, field);
                continue;
            }
            const len = try r.takeLeb128(u32);
            if (len > size - stream.logicalPos()) return error.TruncatedGeoData;
            const buffered = len <= r.buffer.len;
            const group = if (buffered) try r.take(len) else try r.readAllocAll(arena.child_allocator, len);
            defer if (!buffered) arena.child_allocator.free(group);
            try decodeGroup(arena, self, group, policy);
        }
    }
};

// Protobuf keys encode field_number << 3 | wire_type. Nested messages are bounded slices.
fn key(r: *Reader) !u32 {
    const field = try r.takeLeb128(u32);
    if (field < 8) return error.InvalidField;
    return field;
}

fn skip(r: *Reader, field: u32) !void {
    switch (field & 7) {
        0 => _ = try r.takeLeb128(u64),
        1 => try r.discardAll(8),
        2 => try r.discardAll(try r.takeLeb128(u32)),
        5 => try r.discardAll(4),
        else => return error.InvalidWireType,
    }
}

fn bytes(r: *Reader) !Text {
    const n = try r.takeLeb128(u32);
    if (n > r.bufferedLen()) return error.TruncatedGeoData;
    return r.take(n);
}

// Represent half-open IP ranges with one extra bit for the end of IPv6 space.
const Range = struct {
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

    fn emit(self: Range, arena: Allocator, policy: *routing.Policy, hits: routing.Match) !void {
        var pos = self.start;
        while (pos < self.end) {
            const shift = @min(@ctz(pos), std.math.log2_int(u129, self.end - pos));
            var buf: [16]u8 = undefined;
            std.mem.writeInt(u128, &buf, @intCast(pos), .big);
            try policy.addPrefix(arena, buf[16 - self.width / 8 ..], self.width - shift, hits);
            pos += @as(u129, 1) << @intCast(shift);
        }
    }
};

fn decodeGroup(pool: *std.heap.ArenaAllocator, source: Source, data: Text, policy: *routing.Policy) !void {
    const arena = pool.allocator();
    var r = Reader.fixed(data);
    var code: Text = "";
    var inverse = false;
    while (r.bufferedLen() != 0) {
        switch (try key(&r)) {
            10 => code = try bytes(&r),
            24 => inverse = (try r.takeLeb128(u64)) != 0,
            else => |field| try skip(&r, field),
        }
    }
    if (code.len == 0) return error.InvalidGeoTag;
    var selected: routing.Match = .{};
    var filters: std.ArrayList(*const Request) = .empty;
    for (source.requests.items) |*req| {
        if (!eql(req.tag, code)) continue;
        req.found = true;
        if (req.attribute == null) {
            selected.merge(req.hits);
        } else {
            try filters.append(arena, req);
        }
    }
    if (filters.items.len == 0 and !selected.skip and selected.bits.first() == null) return;
    var excluded: std.ArrayList(Range) = .empty;
    defer excluded.deinit(pool.child_allocator);
    r = Reader.fixed(data);
    while (r.bufferedLen() != 0) {
        const field = try key(&r);
        if (field != 18) {
            try skip(&r, field);
            continue;
        }
        const record = try bytes(&r);
        if (source.kind == .ip) {
            var cidr = Reader.fixed(record);
            var ip: Text = "";
            var prefix: u64 = 0;
            while (cidr.bufferedLen() != 0) switch (try key(&cidr)) {
                10 => ip = try bytes(&cidr),
                16 => prefix = try cidr.takeLeb128(u64),
                else => |other| try skip(&cidr, other),
            };
            if (inverse) {
                try excluded.append(pool.child_allocator, try Range.init(ip, prefix));
            } else {
                try policy.addPrefix(arena, ip, prefix, selected);
            }
        } else {
            var hits = selected;
            for (filters.items) |req| {
                if (try hasAttribute(record, req.attribute.?) != req.exclude) hits.merge(req.hits);
            }
            if (!hits.skip and hits.bits.first() == null) continue;
            var domain = Reader.fixed(record);
            var kind: u32 = 0;
            var value: Text = "";
            while (domain.bufferedLen() != 0) switch (try key(&domain)) {
                8 => kind = try domain.takeLeb128(u32),
                18 => value = try bytes(&domain),
                else => |other| try skip(&domain, other),
            };
            try policy.addDomain(arena, switch (kind) {
                0 => .keyword,
                1 => .regex,
                2 => .suffix,
                3 => .exact,
                else => return error.InvalidDomainType,
            }, value, hits);
        }
    }
    if (source.kind == .ip and inverse) {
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
    while (r.bufferedLen() != 0) switch (try key(&r)) {
        26 => {
            var attr = Reader.fixed(try bytes(&r));
            var matches = false;
            var enabled = true;
            while (attr.bufferedLen() != 0) switch (try key(&attr)) {
                10 => matches = eql(try bytes(&attr), name),
                16 => enabled = try attr.takeLeb128(u64) != 0,
                24 => {
                    _ = try attr.takeLeb128(u64);
                    enabled = true;
                },
                else => |other| try skip(&attr, other),
            };
            if (matches and enabled) return true;
        },
        else => |field| try skip(&r, field),
    };
    return false;
}
