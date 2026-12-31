const std = @import("std");
const c = @import("c");
const abi = @import("abi.zig");
const Allocator = std.mem.Allocator;
const Bitmap = abi.Bitmap;
const Address = abi.Address;
const Map = std.array_hash_map;

pub const Match = struct {
    bits: Bitmap = .{},
    skip: bool = false,

    pub fn merge(self: *Match, other: Match) void {
        self.bits.merge(other.bits);
        self.skip = self.skip or other.skip;
    }
};

const Prefix = struct {
    base: Address,
    len: u8,
    hits: Match,
    parent: ?usize = null,

    fn compare(ip: Address, p: Prefix) std.math.Order {
        if (ip.version != p.base.version) return std.math.order(ip.version, p.base.version);
        return std.mem.order(u8, &ip.ip.bytes, &p.base.ip.bytes);
    }

    fn less(_: void, a: Prefix, b: Prefix) bool {
        return switch (compare(a.base, b)) {
            .eq => a.len < b.len,
            else => |order| order == .lt,
        };
    }

    pub fn needsInstall(self: Prefix, prefixes: []const Prefix) bool {
        if (self.hits.bits.first() == null) return false;
        const parent = self.parent orelse return true;
        return !std.meta.eql(self.hits.bits, prefixes[parent].hits.bits);
    }

    fn contains(self: Prefix, ip: Address) bool {
        if (self.base.version != ip.version) return false;
        const diff = std.mem.readInt(u128, &ip.ip.bytes, .big) ^ std.mem.readInt(u128, &self.base.ip.bytes, .big);
        return @clz(diff) >= self.len;
    }
};

pub const DomainKind = enum { exact, suffix, keyword, regex };

fn domainName(kind: DomainKind, raw: []const u8) ![]const u8 {
    var name = raw;
    if (kind == .suffix and std.mem.startsWith(u8, name, ".")) name = name[1..];
    if (std.mem.endsWith(u8, name, ".")) name = name[0 .. name.len - 1];
    if (name.len == 0 or name.len >= std.Io.net.HostName.max_len) return error.InvalidDomain;
    var labels = std.mem.splitScalar(u8, name, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidDomain;
        for (label) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return error.InvalidDomain;
        }
    }
    return name;
}

const Regex = struct {
    code: *c.pcre2_code_8,
    hits: Match,

    fn compile(pattern: []const u8, hits: Match) !Regex {
        if (pattern.len == 0) return error.InvalidRegex;
        var err: c_int = undefined;
        var offset: usize = undefined;
        const code = c.pcre2_compile_8(pattern.ptr, pattern.len, c.PCRE2_UTF | c.PCRE2_UCP | c.PCRE2_CASELESS, &err, &offset, null) orelse {
            var buf: [256]u8 = undefined;
            const n = c.pcre2_get_error_message_8(err, &buf, buf.len);
            std.log.warn("regex '{s}' at byte {d}: {s}", .{ pattern, offset, if (n > 0) buf[0..@intCast(n)] else "compile failed" });
            return error.InvalidRegex;
        };
        // pcre2_match uses the interpreter when JIT is unavailable.
        _ = c.pcre2_jit_compile_8(code, c.PCRE2_JIT_COMPLETE);
        return .{ .code = code, .hits = hits };
    }
};

const RegexScratch = struct {
    context: *c.pcre2_match_context_8,
    cached: std.atomic.Value(?*c.pcre2_match_data_8) = .init(null),

    fn init(arena: Allocator) !*RegexScratch {
        const scratch = try arena.create(RegexScratch);
        const ctx = c.pcre2_match_context_create_8(null) orelse return error.OutOfMemory;
        errdefer c.pcre2_match_context_free_8(ctx);
        // Per pattern: allow roughly quadratic work and two frames per DNS byte.
        if (c.pcre2_set_match_limit_8(ctx, 65_536) != 0 or c.pcre2_set_depth_limit_8(ctx, 512) != 0)
            return error.InvalidRegexLimit;
        scratch.* = .{ .context = ctx };
        return scratch;
    }

    fn deinit(self: *RegexScratch) void {
        c.pcre2_match_data_free_8(self.cached.load(.monotonic));
        c.pcre2_match_context_free_8(self.context);
    }
};

pub const Policy = struct {
    actions: std.ArrayList(abi.Route) = .empty,
    fallback: abi.Route,
    prefixes: std.ArrayList(Prefix) = .empty,
    services: Map.Auto(abi.Service, Bitmap) = .empty,
    exact: Map.String(Match) = .empty,
    suffix: Map.String(Match) = .empty,
    edges: Map.Auto(u64, u32) = .empty,
    keywords: Map.Auto(u32, Match) = .empty,
    regexes: Map.String(Regex) = .empty,
    scratch: ?*RegexScratch = null,

    pub fn deinit(self: *Policy) void {
        if (self.scratch) |scratch| scratch.deinit();
        self.scratch = null;
        for (self.regexes.values()) |re| c.pcre2_code_free_8(re.code);
        self.regexes = .empty;
    }

    pub fn usesProxy(self: *const Policy) bool {
        if (self.fallback.action == .proxy) return true;
        for (self.actions.items) |route| if (route.action == .proxy) return true;
        return false;
    }

    pub fn slot(self: *Policy, arena: Allocator, route: abi.Route) !Match {
        const n = self.actions.items.len;
        if (n != 0 and std.meta.eql(self.actions.items[n - 1], route)) return .{ .bits = Bitmap.single(n - 1) };
        if (n == Bitmap.capacity) return error.TooManyRuleSlots;
        try self.actions.append(arena, route);
        return .{ .bits = Bitmap.single(n) };
    }

    pub fn addService(self: *Policy, arena: Allocator, protocol: u8, port: u16, bits: Bitmap) !void {
        const entry = try self.services.getOrPutValue(arena, .{ .protocol = protocol, .port = port }, .{});
        entry.value_ptr.merge(bits);
    }

    pub fn addPrefix(self: *Policy, arena: Allocator, bytes: []const u8, len: u64, hits: Match) !void {
        if ((bytes.len != 4 and bytes.len != 16) or len > bytes.len * 8) return error.InvalidCidr;
        var base: Address = .{ .version = if (bytes.len == 4) 4 else 6, .ip = .{ .bytes = @splat(0) } };
        const whole = len / 8;
        @memcpy(base.ip.bytes[0..whole], bytes[0..whole]);
        if (len % 8 != 0) base.ip.bytes[whole] = bytes[whole] & (@as(u8, 0xff) << @intCast(8 - len % 8));
        try self.prefixes.append(arena, .{ .base = base, .len = @intCast(len), .hits = hits });
    }

    // Parents precede children; the previous entry's ancestor chain is the active stack.
    pub fn finish(self: *Policy) void {
        const items = self.prefixes.items;
        std.mem.sortUnstable(Prefix, items, {}, Prefix.less);
        var count: usize = 0;
        for (items) |item| {
            var p = item;
            if (findAncestor(items[0..count], p.base)) |i| {
                if (items[i].len == p.len) {
                    items[i].hits.merge(p.hits);
                    continue;
                }
                p.hits.merge(items[i].hits);
                p.parent = i;
            }
            items[count] = p;
            count += 1;
        }
        self.prefixes.shrinkRetainingCapacity(count);
    }

    pub fn matchIp(self: *const Policy, ip: Address) Match {
        const items = self.prefixes.items;
        const end = std.sort.upperBound(Prefix, items, ip, Prefix.compare);
        const i = findAncestor(items[0..end], ip) orelse return .{};
        return items[i].hits;
    }

    fn findAncestor(items: []const Prefix, ip: Address) ?usize {
        var index: ?usize = if (items.len == 0) null else items.len - 1;
        while (index) |i| : (index = items[i].parent) {
            if (items[i].contains(ip)) return i;
        }
        return null;
    }

    fn edge(node: u32, char: u8) u64 {
        return (@as(u64, node) << 8) | std.ascii.toLower(char);
    }

    pub fn addDomain(self: *Policy, arena: Allocator, kind: DomainKind, raw: []const u8, hits: Match) !void {
        if (kind == .regex) {
            if (self.regexes.getPtr(raw)) |re| return re.hits.merge(hits);
            if (self.scratch == null) self.scratch = try RegexScratch.init(arena);
            try self.regexes.ensureUnusedCapacity(arena, 1);
            const pattern = try arena.dupe(u8, raw);
            self.regexes.putAssumeCapacityNoClobber(pattern, try Regex.compile(pattern, hits));
            return;
        }
        if (kind == .keyword) {
            const name = raw;
            if (name.len == 0 or std.mem.findAny(u8, name, " \t\r\n\x00") != null) return error.InvalidDomain;
            var node: u32 = 0;
            for (name) |ch| {
                const entry = try self.edges.getOrPut(arena, edge(node, ch));
                if (!entry.found_existing) entry.value_ptr.* = @intCast(self.edges.count());
                node = entry.value_ptr.*;
            }
            (try self.keywords.getOrPutValue(arena, node, .{})).value_ptr.merge(hits);
        } else {
            const name = try domainName(kind, raw);
            const map = if (kind == .exact) &self.exact else &self.suffix;
            const key = try std.ascii.allocLowerString(arena, name);
            const entry = try map.getOrPutValue(arena, key, .{});
            if (entry.found_existing) arena.free(key);
            entry.value_ptr.merge(hits);
        }
    }

    fn domainHits(self: *const Policy, host: []const u8) !Match {
        var buf: [std.Io.net.HostName.max_len]u8 = undefined;
        if (host.len > buf.len) return .{};
        const name = std.ascii.lowerString(&buf, std.mem.trimEnd(u8, host, "."));
        var result = self.exact.get(name) orelse Match{};
        for (name, 0..) |_, i| {
            if (i == 0 or name[i - 1] == '.') {
                if (self.suffix.get(name[i..])) |hits| result.merge(hits);
            }
            if (self.edges.count() == 0) continue;
            var node: u32 = 0;
            for (name[i..]) |ch| {
                node = self.edges.get(edge(node, ch)) orelse break;
                if (self.keywords.get(node)) |hits| result.merge(hits);
            }
        }
        if (self.scratch) |scratch| {
            if (!std.unicode.utf8ValidateSlice(name)) return result;
            // Checkout gives each concurrent lookup exclusive match data.
            const data = scratch.cached.swap(null, .acquire) orelse
                c.pcre2_match_data_create_8(1, null) orelse return error.OutOfMemory;
            defer if (scratch.cached.swap(data, .acq_rel)) |extra| c.pcre2_match_data_free_8(extra);
            for (self.regexes.values()) |re| {
                var rc = c.pcre2_match_8(re.code, name.ptr, name.len, 0, c.PCRE2_NO_UTF_CHECK, data, scratch.context);
                if (rc == c.PCRE2_ERROR_JIT_STACKLIMIT)
                    rc = c.pcre2_match_8(re.code, name.ptr, name.len, 0, c.PCRE2_NO_UTF_CHECK | c.PCRE2_NO_JIT, data, scratch.context);
                switch (rc) {
                    c.PCRE2_ERROR_NOMATCH, c.PCRE2_ERROR_MATCHLIMIT, c.PCRE2_ERROR_DEPTHLIMIT, c.PCRE2_ERROR_HEAPLIMIT => continue,
                    c.PCRE2_ERROR_NOMEMORY => return error.OutOfMemory,
                    0...std.math.maxInt(c_int) => result.merge(re.hits),
                    else => {
                        std.log.warn("PCRE2 match failed: {d}", .{rc});
                        return error.RegexMatchFailed;
                    },
                }
            }
        }
        return result;
    }

    pub fn matchDomain(self: *const Policy, host: []const u8) !Bitmap {
        return (try self.domainHits(host)).bits;
    }

    pub fn shouldSkipSniff(self: *const Policy, host: ?[]const u8, ip: Address) !bool {
        return self.matchIp(ip).skip or (if (host) |name| (try self.domainHits(name)).skip else false);
    }

    pub fn matchRoute(self: *const Policy, host: ?[]const u8, ip: Address, protocol: u8, port: u16) !abi.Route {
        var bits = self.matchIp(ip).bits;
        if (host) |name| bits.merge(try self.matchDomain(name));
        for ([_]u16{ port, 0 }) |p| {
            if (self.services.get(.{ .protocol = protocol, .port = p })) |service| bits.merge(service);
        }
        return if (bits.first()) |i| self.actions.items[i] else self.fallback;
    }
};
