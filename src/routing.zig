const std = @import("std");
const c = @import("c");
const abi = @import("abi.zig");
const Allocator = std.mem.Allocator;
const Bitmap = abi.Bitmap;
const sniff = @import("sniff.zig");
pub const Protocol = sniff.Protocol;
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

pub const DomainSet = struct {
    hits: Match = .{},
    earliest: usize = Bitmap.capacity,
    latest: usize = 0,
    route: ?abi.Route = null,
    conflict: bool = false,

    pub fn add(self: *DomainSet, policy: *const Policy, hits: Match) void {
        const slot = hits.bits.first() orelse policy.actions.items.len;
        const route = if (slot == policy.actions.items.len) policy.fallback else policy.actions.items[slot];
        if (self.route) |prev| {
            if (!std.meta.eql(prev, route)) self.conflict = true;
        } else self.route = route;
        self.earliest = @min(self.earliest, slot);
        self.latest = @max(self.latest, slot);
        self.hits.merge(hits);
    }

    pub fn projection(self: DomainSet, policy: *const Policy) abi.Projection {
        var result: abi.Projection = .{ .bits = self.hits.bits };
        if (policy.sniffers.len == 0) return result;
        result.skip = @intFromBool(self.hits.skip);
        if (!self.hits.skip and policy.domain_slot < Bitmap.capacity and
            (self.conflict or policy.separatesDomains(self.earliest, self.latest)))
            result.conflict_slot = @intCast(self.earliest);
        return result;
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

    pub fn needsInstall(self: Prefix, policy: *const Policy) bool {
        const parent = if (self.parent) |i| policy.prefixes.items[i].hits else Match{};
        return !std.meta.eql(self.hits.bits, parent.bits) or
            (policy.sniffers.len != 0 and self.hits.skip != parent.skip);
    }

    fn contains(self: Prefix, ip: Address) bool {
        if (self.base.version != ip.version) return false;
        const diff = std.mem.readInt(u128, &ip.ip.bytes, .big) ^ std.mem.readInt(u128, &self.base.ip.bytes, .big);
        return @clz(diff) >= self.len;
    }
};

pub const DomainKind = enum { exact, suffix, keyword, regex, subdomain };

pub fn domainName(kind: DomainKind, raw: []const u8) ![]const u8 {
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

fn validateKeyword(raw: []const u8) !void {
    if (raw.len == 0 or std.mem.findAny(u8, raw, " \t\r\n\x00") != null) return error.InvalidDomain;
}

pub fn validateDomain(kind: DomainKind, raw: []const u8) !void {
    switch (kind) {
        .regex => c.pcre2_code_free_8(try Regex.compile(raw)),
        .keyword => try validateKeyword(raw),
        .exact, .suffix, .subdomain => _ = try domainName(kind, raw),
    }
}

const Regex = struct {
    code: *c.pcre2_code_8,
    hits: Match,

    fn compile(pattern: []const u8) !*c.pcre2_code_8 {
        if (pattern.len == 0) return error.InvalidRegex;
        var err: c_int = undefined;
        var offset: usize = undefined;
        return c.pcre2_compile_8(pattern.ptr, pattern.len, c.PCRE2_UTF | c.PCRE2_UCP | c.PCRE2_CASELESS, &err, &offset, null) orelse {
            var buf: [256]u8 = undefined;
            const n = c.pcre2_get_error_message_8(err, &buf, buf.len);
            std.log.warn("regex '{s}' at byte {d}: {s}", .{ pattern, offset, if (n > 0) buf[0..@intCast(n)] else "compile failed" });
            return error.InvalidRegex;
        };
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
    processes: Map.Auto(abi.ProcessName, Match) = .empty,
    services: Map.Auto(abi.Service, abi.ServiceRules) = .empty,
    domain_slot: u32 = Bitmap.capacity,
    sniffers: []const sniff.Entry = &.{},
    protocols: std.EnumArray(Protocol, Bitmap) = .initFill(.{}),
    domains: Bitmap = .{},
    non_domain: Bitmap = .{},
    exact: Map.String(Match) = .empty,
    suffix: Map.String(Match) = .empty,
    subdomain: Map.String(Match) = .empty,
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

    fn unknownDomainSlot(self: *const Policy) u32 {
        const first = self.domains.first() orelse return Bitmap.capacity;
        for (self.actions.items[first..]) |route| {
            if (!std.meta.eql(route, self.fallback)) return @intCast(first);
        }
        return Bitmap.capacity;
    }

    // Equal domain actions can straddle a higher-priority non-domain rule.
    fn separatesDomains(self: *const Policy, first: usize, last: usize) bool {
        if (first >= last) return false;
        for (first + 1..last) |i| {
            if (self.non_domain.words[i / 64] & (@as(u64, 1) << @intCast(i % 64)) == 0) continue;
            if (!std.meta.eql(self.actions.items[i], self.actions.items[first])) return true;
        }
        return false;
    }

    pub fn usesProxy(self: *const Policy) bool {
        if (self.fallback.action == .proxy or self.domain_slot < Bitmap.capacity) return true;
        for (self.sniffers) |entry| if (self.protocols.get(entry.protocol).first() != null) return true;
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

    pub fn addProcess(self: *Policy, arena: Allocator, name: []const u8, hits: Match) !void {
        var key: abi.ProcessName = .{ .bytes = @splat(0) };
        if (name.len == 0 or name.len > key.bytes.len or std.mem.findAny(u8, name, "/\r\n\x00") != null)
            return error.InvalidProcessName;
        @memcpy(key.bytes[0..name.len], name);
        self.non_domain.merge(hits.bits);
        (try self.processes.getOrPutValue(arena, key, .{})).value_ptr.merge(hits);
    }

    pub fn matchProcess(self: *const Policy, process: ?abi.ProcessName) Match {
        return self.processes.get(process orelse return .{}) orelse .{};
    }

    pub fn addService(self: *Policy, arena: Allocator, protocol: u8, port: u16, bits: Bitmap) !void {
        self.non_domain.merge(bits);
        (try self.service(arena, protocol, port)).bits.merge(bits);
    }

    fn service(self: *Policy, arena: Allocator, l4: u8, port: u16) !*abi.ServiceRules {
        return (try self.services.getOrPutValue(arena, .{ .protocol = l4, .port = port }, .{})).value_ptr;
    }

    pub fn compileProtocols(self: *Policy, arena: Allocator) !void {
        const unknown = self.unknownDomainSlot();
        for (self.sniffers) |entry| {
            const protocol: u32 = @intCast(self.protocols.get(entry.protocol).first() orelse Bitmap.capacity);
            const domain = if (entry.protocol.hasDomain()) unknown else Bitmap.capacity;
            if (protocol == Bitmap.capacity and domain == Bitmap.capacity) continue;
            if (protocol < Bitmap.capacity) self.non_domain.merge(Bitmap.single(protocol));
            self.domain_slot = @min(self.domain_slot, domain);
            for ([_]u8{ std.os.linux.IPPROTO.TCP, std.os.linux.IPPROTO.UDP }) |l4| {
                if (!entry.protocol.supports(l4)) continue;
                const ranges = if (entry.ports.len == 0) &[_]sniff.PortRange{.{ .first = 0, .last = 0 }} else entry.ports;
                for (ranges) |range| {
                    for (range.first..@as(usize, range.last) + 1) |port| {
                        const value = try self.service(arena, l4, @intCast(port));
                        value.merge(.{ .protocol_slot = protocol, .domain_slot = domain });
                    }
                }
            }
        }
    }

    pub fn addPrefix(self: *Policy, arena: Allocator, bytes: []const u8, len: u64, hits: Match) !void {
        if ((bytes.len != 4 and bytes.len != 16) or len > bytes.len * 8) return error.InvalidCidr;
        var base: Address = .{ .version = if (bytes.len == 4) 4 else 6, .ip = .{ .bytes = @splat(0) } };
        const whole = len / 8;
        @memcpy(base.ip.bytes[0..whole], bytes[0..whole]);
        if (len % 8 != 0) base.ip.bytes[whole] = bytes[whole] & (@as(u8, 0xff) << @intCast(8 - len % 8));
        self.non_domain.merge(hits.bits);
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
        self.domains.merge(hits.bits);
        if (kind == .regex) {
            if (self.regexes.getPtr(raw)) |re| return re.hits.merge(hits);
            if (self.scratch == null) self.scratch = try RegexScratch.init(arena);
            try self.regexes.ensureUnusedCapacity(arena, 1);
            const pattern = try arena.dupe(u8, raw);
            const code = try Regex.compile(pattern);
            // pcre2_match uses the interpreter when JIT is unavailable.
            _ = c.pcre2_jit_compile_8(code, c.PCRE2_JIT_COMPLETE);
            self.regexes.putAssumeCapacityNoClobber(pattern, .{ .code = code, .hits = hits });
            return;
        }
        if (kind == .keyword) {
            try validateKeyword(raw);
            var node: u32 = 0;
            for (raw) |ch| {
                const entry = try self.edges.getOrPut(arena, edge(node, ch));
                if (!entry.found_existing) entry.value_ptr.* = @intCast(self.edges.count());
                node = entry.value_ptr.*;
            }
            (try self.keywords.getOrPutValue(arena, node, .{})).value_ptr.merge(hits);
        } else {
            const name = try domainName(kind, raw);
            const map = switch (kind) {
                .exact => &self.exact,
                .suffix => &self.suffix,
                .subdomain => &self.subdomain,
                else => unreachable,
            };
            const key = try std.ascii.allocLowerString(arena, name);
            const entry = try map.getOrPutValue(arena, key, .{});
            if (entry.found_existing) arena.free(key);
            entry.value_ptr.merge(hits);
        }
    }

    pub fn domainHits(self: *const Policy, host: []const u8) !Match {
        if (host.len > std.Io.net.HostName.max_len) return .{};
        // PCRE2 JIT may read a full SIMD lane past a short subject.
        var buf: [256]u8 align(32) = @splat(0);
        const name = std.ascii.lowerString(&buf, std.mem.trimEnd(u8, host, "."));
        var result = self.exact.get(name) orelse Match{};
        for (name, 0..) |_, i| {
            if (i == 0 or name[i - 1] == '.') {
                if (self.suffix.get(name[i..])) |hits| result.merge(hits);
                if (i != 0) {
                    if (self.subdomain.get(name[i..])) |hits| result.merge(hits);
                }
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

    fn serviceRules(self: *const Policy, l4: u8, port: u16) abi.ServiceRules {
        var rules: abi.ServiceRules = .{};
        for ([_]u16{ port, 0 }) |p| {
            if (self.services.get(.{ .protocol = l4, .port = p })) |value| rules.merge(value);
        }
        return rules;
    }

    fn mergeProjection(known: *Match, projection: abi.Projection, rules: abi.ServiceRules) void {
        if (known.skip or projection.skip != 0 or !projection.pending() or rules.domain_slot == Bitmap.capacity)
            known.bits.merge(projection.bits);
    }

    fn staticHits(self: *const Policy, ip: Address, process: ?abi.ProcessName, rules: abi.ServiceRules) Match {
        var hits = self.matchIp(ip);
        hits.merge(self.matchProcess(process));
        hits.bits.merge(rules.bits);
        return hits;
    }

    pub fn shouldSniffFlow(self: *const Policy, host: ?[]const u8, projection: ?abi.Projection, ip: Address, l4: u8, port: u16, process: ?abi.ProcessName) !bool {
        const rules = self.serviceRules(l4, port);
        var pending = rules.protocol_slot;
        if (host == null and rules.domain_slot < Bitmap.capacity) {
            pending = @min(pending, if (projection) |p| p.conflict_slot else rules.domain_slot);
        }
        if (pending == Bitmap.capacity) return false;
        var known = self.staticHits(ip, process, rules);
        if (known.skip or (known.bits.first() orelse Bitmap.capacity) <= pending) return false;
        if (host) |name| {
            known.merge(try self.domainHits(name));
        } else if (projection) |p| {
            if (p.skip != 0) return false;
            mergeProjection(&known, p, rules);
        }
        return !known.skip and pending < (known.bits.first() orelse Bitmap.capacity);
    }

    pub fn decision(self: *const Policy, bits: Bitmap) abi.Route {
        return if (bits.first()) |i| self.actions.items[i] else self.fallback;
    }

    pub fn matchFlow(self: *const Policy, host: ?[]const u8, projection: ?abi.Projection, ip: Address, l4: u8, port: u16, detected_protocol: ?Protocol, process: ?abi.ProcessName) !abi.Route {
        const rules = self.serviceRules(l4, port);
        var known = self.staticHits(ip, process, rules);
        if (host) |name| {
            known.bits.merge(try self.matchDomain(name));
        } else if (projection) |p| mergeProjection(&known, p, rules);
        if (detected_protocol) |protocol| known.bits.merge(self.protocols.get(protocol));
        return self.decision(known.bits);
    }
};
