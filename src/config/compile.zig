const std = @import("std");
const log = @import("../log.zig").scoped(.config);
const abi = @import("../net/abi.zig");
const routing = @import("../route/policy.zig");
const sniff = @import("../sniff/sniff.zig");
const geo = @import("../route/geodata.zig");
const Text = []const u8;
const Arena = std.heap.ArenaAllocator;
const eql = std.mem.eql;
const tcp = std.os.linux.IPPROTO.TCP;
const udp = std.os.linux.IPPROTO.UDP;
const sets = @import("../route/rule_set.zig");
const Allocator = std.mem.Allocator;
const schema = @import("schema.zig");
const RuleSet = schema.RuleSet;
const number = schema.number;
const column = schema.column;
const portRange = schema.portRange;

pub const Settings = schema.Settings;
pub const Outbound = schema.Outbound;
pub const Remote = schema.Remote;
pub const DnsEndpoint = schema.DnsEndpoint;
pub const readSettings = schema.readSettings;
pub const parseSettings = schema.parseSettings;

pub const Config = struct {
    settings: Settings,
    policy: routing.Policy,
    destination_sniffers: []const sniff.Entry,

    const SniffStart = union(enum) { none, skip, started: *sniff.Session };

    pub fn beginFlowSniff(self: *const Config, gpa: std.mem.Allocator, host: ?Text, projection: ?abi.Projection, ip: abi.Address, l4: u8, port: u16, now_ms: i64, process: ?abi.ProcessName) !SniffStart {
        return switch (try self.policy.sniffDecision(host, projection, ip, l4, port, process)) {
            .none => .none,
            .skip => .skip,
            .start => .{ .started = try self.createSniffer(gpa, self.policy.sniffers, l4, port, now_ms) },
        };
    }

    pub fn beginDestinationSniff(self: *const Config, gpa: std.mem.Allocator, projection: ?abi.Projection, ip: abi.Address, l4: u8, port: u16, now_ms: i64, process: ?abi.ProcessName) !SniffStart {
        for (self.destination_sniffers) |entry| {
            if (!entry.accepts(l4, port)) continue;
            if (projection) |p| if (p.skip != 0) return .skip;
            if (self.policy.matchProcess(process).skip or self.policy.matchIp(ip).skip) return .skip;
            return .{ .started = try self.createSniffer(gpa, self.destination_sniffers, l4, port, now_ms) };
        }
        return .none;
    }

    fn createSniffer(self: *const Config, gpa: std.mem.Allocator, entries: []const sniff.Entry, l4: u8, port: u16, now_ms: i64) !*sniff.Session {
        const state = try gpa.create(sniff.Session);
        state.* = .{
            .entries = entries,
            .l4 = l4,
            .port = port,
            .deadline_ms = now_ms +| self.settings.sniffing.timeout_ms,
        };
        return state;
    }

    pub fn deinit(self: *Config) void {
        self.policy.deinit();
    }
};

const Condition = enum { DOMAIN, @"DOMAIN-SUFFIX", @"DOMAIN-KEYWORD", @"DOMAIN-REGEX", GEOSITE, @"IP-CIDR", @"IP-CIDR6", GEOIP, @"DST-PORT", NETWORK, PROTOCOL, @"PROCESS-NAME", @"RULE-SET", MATCH };

const RuleState = enum { route, matched, skip };

fn argument(kind: Condition, raw: Text) !Text {
    if (kind == .@"PROCESS-NAME") return raw;
    const value = try column(raw);
    if (kind != .@"DOMAIN-REGEX" and std.mem.findScalar(u8, value, ',') != null) return error.ExtraColumn;
    return value;
}

const Sink = struct {
    arena: Allocator,
    policy: *routing.Policy,
    sources: *geo.Sources,
    hits: routing.Match,
    validate_only: bool = false,

    pub fn domain(self: *Sink, kind: routing.DomainKind, value: Text) !void {
        if (self.validate_only) return routing.validateDomain(kind, value);
        try self.policy.addDomain(self.arena, kind, value, self.hits);
    }

    pub fn prefix(self: *Sink, bytes: Text, len: u64) !void {
        if (!self.validate_only) try self.policy.addPrefix(self.arena, bytes, len, self.hits);
    }

    pub fn classical(self: *Sink, line: Text) !void {
        const parts = std.mem.cutScalar(u8, line, ',') orelse return error.MissingColumn;
        const kind = std.meta.stringToEnum(Condition, try column(parts[0])) orelse return error.InvalidCondition;
        try self.condition(kind, try argument(kind, parts[1]));
    }

    fn condition(self: *Sink, kind: Condition, value: Text) !void {
        const arena = self.arena;
        const policy = self.policy;
        const hits = self.hits;
        const skip = hits.skip;
        switch (kind) {
            .MATCH, .@"RULE-SET" => return error.InvalidClassicalRule,
            .@"PROCESS-NAME" => try policy.addProcess(arena, value, hits),
            .DOMAIN, .@"DOMAIN-SUFFIX", .@"DOMAIN-KEYWORD" => {
                const domain_kind: routing.DomainKind = switch (kind) {
                    .DOMAIN => .exact,
                    .@"DOMAIN-SUFFIX" => .suffix,
                    else => .keyword,
                };
                try self.domain(domain_kind, value);
            },
            .@"DOMAIN-REGEX" => try self.domain(.regex, value),
            .GEOIP => try self.sources.ip.add(self.sources.scratch.allocator(), value, hits),
            .GEOSITE => try self.sources.site.add(self.sources.scratch.allocator(), value, hits),
            .@"IP-CIDR", .@"IP-CIDR6" => {
                const cidr = std.mem.cutScalar(u8, value, '/') orelse return error.InvalidCidr;
                const ip = try std.Io.net.IpAddress.parse(cidr[0], 0);
                if (kind == .@"IP-CIDR6" and ip != .ip6) return error.InvalidCidr;
                switch (ip) {
                    inline else => |addr| try policy.addPrefix(arena, &addr.bytes, try number(cidr[1]), hits),
                }
            },
            .@"DST-PORT" => {
                if (skip) return error.InvalidSkip;
                const range = try portRange(value);
                if (self.validate_only) return;
                for (range.first..@as(usize, range.last) + 1) |port| {
                    try policy.addService(arena, tcp, @intCast(port), hits.bits);
                    try policy.addService(arena, udp, @intCast(port), hits.bits);
                }
            },
            .PROTOCOL => {
                if (skip) return error.InvalidSkip;
                const protocol = std.meta.stringToEnum(sniff.Protocol, value) orelse return error.InvalidProtocol;
                for (policy.sniffers) |entry| {
                    if (entry.protocol == protocol) break;
                } else return error.ProtocolNotEnabled;
                policy.protocols.getPtr(protocol).merge(hits.bits);
            },
            .NETWORK => {
                if (skip) return error.InvalidSkip;
                const protocol: u8 = if (eql(u8, value, "tcp")) tcp else if (eql(u8, value, "udp")) udp else return error.InvalidNetwork;
                try policy.addService(arena, protocol, 0, hits.bits);
            },
        }
    }
};

fn rule(arena: Allocator, settings: *const Settings, policy: *routing.Policy, sources: *geo.Sources, matches: []routing.Match, line: Text, state: RuleState) !RuleState {
    const parts = std.mem.cutScalar(u8, line, ',') orelse return error.MissingColumn;
    const kind = std.meta.stringToEnum(Condition, try column(parts[0])) orelse return error.InvalidCondition;
    if (state == .matched) return if (kind == .MATCH) error.DuplicateMatch else error.MatchNotLast;
    const skip = state == .skip;
    if (kind == .MATCH) {
        if (skip) return error.InvalidSkip;
        policy.fallback = try settings.target(try column(parts[1]));
        return .matched;
    }
    const pair = if (skip) null else std.mem.cutScalarLast(u8, parts[1], ',') orelse return error.MissingColumn;
    const value = try argument(kind, if (pair) |p| p[0] else parts[1]);
    const hits: routing.Match = if (pair) |p| try policy.slot(arena, try settings.target(try column(p[1]))) else .{ .skip = true };
    if (kind == .@"RULE-SET") {
        const index = settings.rule_sets.getIndex(value) orelse return error.UnknownRuleSet;
        matches[index].merge(hits);
    } else {
        var sink: Sink = .{ .arena = arena, .policy = policy, .sources = sources, .hits = hits };
        try sink.condition(kind, value);
    }
    return state;
}

// Pending downloads shadow disk files until the entire candidate policy compiles.
pub const Inputs = struct {
    pending: std.array_hash_map.String(Text) = .empty,
    check: bool = false,

    const Data = struct {
        bytes: Text,
        owned: bool,
        fn deinit(self: Data, gpa: Allocator) void {
            if (self.owned) gpa.free(self.bytes);
        }
    };

    fn read(self: Inputs, io: std.Io, gpa: Allocator, path: Text, limit: usize, remote: bool) !?Data {
        if (self.pending.get(path)) |bytes| return .{ .bytes = bytes, .owned = false };
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(limit + 1)) catch |err| {
            if (err == error.FileNotFound and self.check and remote) return null;
            return err;
        };
        return .{ .bytes = bytes, .owned = true };
    }

    fn loadGeo(self: Inputs, gpa: Allocator, arena: Allocator, io: std.Io, settings: *const Settings, policy: *routing.Policy, sources: *const geo.Sources) !void {
        const g = settings.gateway;
        for ([_]?Text{ g.geoip, g.geosite }, [_]@TypeOf(sources.ip){ sources.ip, sources.site }) |name, source| {
            const remote = if (name) |file| settings.remotes.get(file) else null;
            if (remote) |r| {
                if (self.pending.get(r.path)) |bytes| {
                    if (bytes.len > r.limit) return error.StreamTooLong;
                    try source.loadBytes(gpa, arena, bytes, policy);
                    continue;
                }
            }
            source.load(gpa, arena, io, name, if (remote) |r| r.limit else null, policy) catch |err| {
                if (err == error.FileNotFound and self.check and remote != null) continue;
                return err;
            };
        }
    }
};

pub fn load(gpa: Allocator, arena: *Arena, io: std.Io, path: Text) !Config {
    const settings = try readSettings(arena, io, path);
    return compile(gpa, arena.allocator(), io, path, &settings, .{ .check = true });
}

pub fn parse(gpa: Allocator, arena: *Arena, io: std.Io, path: Text, data: Text) !Config {
    const settings = try parseSettings(arena, io, path, data);
    return compile(gpa, arena.allocator(), io, path, &settings, .{ .check = true });
}

// Compile static conditions once, before resolving outbounds or fetching missing inputs.
pub const Plan = struct {
    gpa: Allocator,
    arena: Allocator,
    settings: *const Settings,
    matches: []routing.Match,
    sources: geo.Sources,
    policy: routing.Policy,

    pub fn init(gpa: Allocator, arena: Allocator, path: Text, settings: *const Settings) !Plan {
        var plan: Plan = .{
            .gpa = gpa,
            .arena = arena,
            .settings = settings,
            .matches = try gpa.alloc(routing.Match, settings.rule_sets.count()),
            .sources = .{ .scratch = .init(gpa) },
            .policy = routing.Policy.init(gpa),
        };
        errdefer plan.deinit();
        if (settings.sniffing.enable) plan.policy.sniffers = settings.sniffing.protocols;
        @memset(plan.matches, .{});
        for ([_][]const Text{ settings.route.rules, settings.sniffing.skip }, [_]RuleState{ .route, .skip }) |lines, initial| {
            var state = initial;
            for (lines, 0..) |line, i| {
                errdefer log.warn("{f}: {s}[{d}]: {f}", .{ std.zig.fmtString(path), if (initial == .skip) "sniffing.skip" else "route.rules", i, std.zig.fmtString(line) });
                state = try rule(arena, settings, &plan.policy, &plan.sources, plan.matches, line, state);
            }
            if (state == .route) return error.MissingMatch;
        }

        for (settings.rule_sets.keys(), settings.rule_sets.values(), plan.matches) |name, set, hits| {
            if (set.path != null) continue;
            errdefer log.warn("invalid rule set: {f}", .{std.zig.fmtString(name)});
            try plan.addSet(set, hits, null);
        }
        if (plan.sources.ip.requests.items.len != 0 and settings.gateway.geoip == null) return error.MissingGeoIpPath;
        if (plan.sources.site.requests.items.len != 0 and settings.gateway.geosite == null) return error.MissingGeoSitePath;
        return plan;
    }

    pub fn deinit(self: *Plan) void {
        self.gpa.free(self.matches);
        self.sources.scratch.deinit();
        self.policy.deinit();
    }

    fn addSet(self: *Plan, set: RuleSet, hits: routing.Match, data: ?Text) !void {
        const policy = &self.policy;
        // Validate unreferenced providers without installing their conditions.
        var unused_sources: geo.Sources = .{ .scratch = .init(self.gpa) };
        defer unused_sources.scratch.deinit();
        var unused: routing.Policy = .{ .fallback = .{}, .sniffers = policy.sniffers };
        defer unused.deinit();
        const used = hits.skip or hits.bits.first() != null;
        var sink: Sink = .{
            .arena = if (used) self.arena else unused_sources.scratch.allocator(),
            .policy = if (used) policy else &unused,
            .sources = if (used) &self.sources else &unused_sources,
            .hits = hits,
            .validate_only = !used,
        };

        if (data) |bytes| {
            try sets.parse(self.gpa, set.behavior, set.format, bytes, set.limit, &sink);
        } else {
            for (set.payload) |line| try sets.item(set.behavior, line.value, &sink);
        }
    }

    pub fn finish(self: *Plan, io: std.Io, inputs: Inputs) !Config {
        const settings = self.settings;
        const policy = &self.policy;
        const gpa = self.gpa;
        const a = self.arena;
        for (settings.rule_sets.keys(), settings.rule_sets.values(), self.matches) |name, set, hits| {
            const path = set.path orelse continue;
            errdefer log.warn("invalid rule set: {f}", .{std.zig.fmtString(name)});
            const data = try inputs.read(io, gpa, path, set.limit, settings.remotes.contains(path)) orelse continue;
            defer data.deinit(gpa);
            try self.addSet(set, hits, data.bytes);
        }
        try inputs.loadGeo(gpa, a, io, settings, policy, &self.sources);
        try policy.compileProtocols(a);
        try policy.finish(a);
        var destination: std.ArrayList(sniff.Entry) = .empty;
        if (settings.sniffing.override_destination) {
            for (policy.sniffers) |entry| switch (entry.protocol) {
                .tls, .http, .quic => try destination.append(a, entry),
                else => {},
            };
        }

        const result: Config = .{ .settings = settings.*, .policy = policy.*, .destination_sniffers = destination.items };
        self.policy = .{ .fallback = undefined };
        return result;
    }
};

pub fn compile(gpa: Allocator, arena: Allocator, io: std.Io, path: Text, settings: *const Settings, inputs: Inputs) !Config {
    var plan = try Plan.init(gpa, arena, path, settings);
    defer plan.deinit();
    return plan.finish(io, inputs);
}
