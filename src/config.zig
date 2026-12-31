const std = @import("std");
const abi = @import("abi.zig");
const routing = @import("routing.zig");
const sniff = @import("sniff.zig");
const wire = @import("dns_wire.zig");
const geo = @import("geodata.zig");
const Text = []const u8;
const Arena = std.heap.ArenaAllocator;
const eql = std.mem.eql;
const tcp = std.os.linux.IPPROTO.TCP;
const udp = std.os.linux.IPPROTO.UDP;

// std.json also accepts byte arrays for slices and quoted numbers for integers.
fn Scalar(comptime T: type) type {
    return struct {
        value: T,

        pub fn jsonParse(a: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !@This() {
            if (T == u32) {
                const token = try source.next();
                if (token != .number) return error.UnexpectedToken;
                return .{ .value = try std.fmt.parseUnsigned(u32, token.number, 10) };
            }
            if (try source.peekNextTokenType() != .string) return error.UnexpectedToken;
            return .{ .value = try std.json.innerParse(T, a, source, options) };
        }
    };
}

const String = Scalar(Text);
const network = @import("network.zig");
const Interface = network.Interface;

const sets = @import("rule_set.zig");
const download = @import("download.zig");
const Allocator = std.mem.Allocator;
const Headers = std.json.ArrayHashMap(String);
const default_limit = 64 * 1024 * 1024;

const SizeLimit = struct {
    specified: bool = false,
    value: u32 = default_limit,

    pub fn jsonParse(a: Allocator, source: anytype, options: std.json.ParseOptions) !SizeLimit {
        const limit = try std.json.innerParse(?Scalar(u32), a, source, options);
        return .{ .specified = true, .value = if (limit) |v| v.value else default_limit };
    }
};

const GeoFile = struct {
    path: String,
    url: ?String = null,
    interval_sec: ?Scalar(u32) = null,
    outbound: ?String = null,
    size_limit: SizeLimit = .{},
    headers: ?Headers = null,
};

const Geo = struct {
    file: GeoFile,

    pub fn jsonParse(a: Allocator, source: anytype, options: std.json.ParseOptions) !Geo {
        return .{ .file = if (try source.peekNextTokenType() == .string)
            .{ .path = try std.json.innerParse(String, a, source, options) }
        else
            try std.json.innerParse(GeoFile, a, source, options) };
    }
};

const RawSet = struct {
    type: String,
    behavior: String,
    format: ?String = null,
    path: ?String = null,
    url: ?String = null,
    interval_sec: ?Scalar(u32) = null,
    outbound: ?String = null,
    size_limit: SizeLimit = .{},
    headers: ?Headers = null,
    payload: ?[]const String = null,
};

const RuleSet = struct {
    behavior: sets.Behavior,
    format: sets.Format,
    path: ?Text,
    limit: usize,
    payload: []const String,
};

pub const Remote = struct {
    path: Text,
    url: Text,
    interval_sec: u32,
    outbound: u32,
    limit: usize,
    headers: []const download.Header,
};

const Paths = struct {
    arena: Allocator,
    io: std.Io,
    dir: Text,
    used: std.array_hash_map.String(enum { file, directory }) = .empty,

    fn reserve(self: *Paths, name: Text) !void {
        var parent: Text = name;
        const key = while (true) {
            const real = std.Io.Dir.cwd().realPathFileAlloc(self.io, parent, self.arena) catch |err| switch (err) {
                error.FileNotFound => {
                    parent = std.fs.path.dirname(parent) orelse return err;
                    continue;
                },
                else => return err,
            };
            break try std.fs.path.join(self.arena, &.{ real, name[parent.len..] });
        };
        const entry = try self.used.getOrPut(self.arena, key);
        if (entry.found_existing) return error.DuplicateDataPath;
        entry.value_ptr.* = .file;
        parent = key;
        while (std.fs.path.dirname(parent)) |dir| {
            const ancestor = try self.used.getOrPut(self.arena, dir);
            if (ancestor.found_existing) {
                if (ancestor.value_ptr.* == .file) return error.DuplicateDataPath;
                break;
            }
            ancestor.value_ptr.* = .directory;
            parent = dir;
        }
    }

    fn add(self: *Paths, settings: *Settings, file: GeoFile) !Text {
        const path = file.path.value;
        if (path.len == 0 or std.mem.findScalar(u8, path, 0) != null or path[path.len - 1] == '/') return error.InvalidGeoPath;
        const name = try std.fs.path.resolveAlloc(self.arena, &.{ self.dir, path });
        try self.reserve(name);
        if (file.url) |url| {
            const limit = file.size_limit.value;
            if (limit == 0) return error.InvalidSizeLimit;
            const interval = if (file.interval_sec) |v| v.value else 86400;
            if (interval == 0) return error.InvalidInterval;
            const out = try settings.target(if (file.outbound) |v| v.value else "direct");
            if (out.action == .block) return error.UnknownOutbound;
            const raw = file.headers orelse Headers{};
            const headers = try self.arena.alloc(download.Header, raw.map.count());
            for (headers, raw.map.keys(), raw.map.values()) |*h, k, v| h.* = .{ .name = k, .value = v.value };
            try download.validate(url.value, headers);
            try settings.remotes.putNoClobber(self.arena, name, .{
                .path = name,
                .url = url.value,
                .interval_sec = interval,
                .limit = limit,
                .outbound = out.outbound,
                .headers = headers,
            });
        } else if (file.interval_sec != null or file.outbound != null or file.headers != null or file.size_limit.specified) return error.InvalidLocalOptions;
        return name;
    }
};

const RawSettings = struct {
    rule_sets: std.json.ArrayHashMap(RawSet) = .{},
    gateway: struct {
        lan: []const Scalar(Interface) = &.{},
        wan: []const Scalar(Interface) = &.{},
        link: String = .{ .value = "auto" },
        data_dir: ?String = null,
        geoip: ?Geo = null,
        geosite: ?Geo = null,
    },
    dns: ?struct {
        listen: []const String,
        upstream: String,
        reject_qtypes: []const String = &.{},
    } = null,
    outbounds: std.json.ArrayHashMap(struct {
        address: String,
        username: ?String = null,
        password: ?String = null,
        udp: bool = true,
    }) = .{},
    sniffing: struct {
        enable: bool = false,
        override_destination: bool = true,
        timeout_ms: Scalar(u32) = .{ .value = 30 },
        protocols: []const String = &.{},
        skip: []const String = &.{},
    } = .{},
    route: struct { rules: []const String },

    fn strings(a: std.mem.Allocator, items: []const String) ![]const Text {
        const result = try a.alloc(Text, items.len);
        for (result, items) |*dest, item| dest.* = item.value;
        return result;
    }

    fn interfaces(a: std.mem.Allocator, items: []const Scalar(Interface)) ![]const Interface {
        var seen: std.array_hash_map.String(void) = .empty;
        defer seen.deinit(a);
        const names = try a.alloc(Interface, items.len);
        for (names, items) |*name, item| {
            try network.validateInterface(item.value);
            if ((try seen.getOrPut(a, item.value)).found_existing) return error.DuplicateInterface;
            name.* = item.value;
        }
        return names;
    }

    fn decode(raw: *const RawSettings, a: Allocator, io: std.Io, path: Text) !Settings {
        const g = raw.gateway;
        var settings: Settings = .{
            .gateway = .{
                .lan = try interfaces(a, g.lan),
                .wan = try interfaces(a, g.wan),
                .link_mode = std.meta.stringToEnum(network.LinkMode, g.link.value) orelse return error.InvalidLinkMode,
                .geoip = null,
                .geosite = null,
            },
            .dns = if (raw.dns) |dns| .{
                .listen = try strings(a, dns.listen),
                .upstream = dns.upstream.value,
                .reject_qtypes = blk: {
                    const codes = try a.alloc(u16, dns.reject_qtypes.len);
                    for (codes, dns.reject_qtypes) |*code, q| code.* = wire.qtype(q.value) orelse return error.InvalidQueryType;
                    break :blk codes;
                },
            } else null,
            .sniffing = .{
                .enable = raw.sniffing.enable,
                .override_destination = raw.sniffing.override_destination,
                .timeout_ms = raw.sniffing.timeout_ms.value,
                .protocols = try parseProtocols(a, raw.sniffing.protocols),
                .skip = try strings(a, raw.sniffing.skip),
            },
            .route = .{ .rules = try strings(a, raw.route.rules) },
        };
        for (raw.outbounds.map.keys(), raw.outbounds.map.values()) |name, out| {
            try settings.outbounds.putNoClobber(a, name, .{
                .address = out.address.value,
                .username = if (out.username) |v| v.value else null,
                .password = if (out.password) |v| v.value else null,
                .udp = out.udp,
            });
        }
        if (g.geoip == null and g.geosite == null and g.data_dir == null and raw.rule_sets.map.count() == 0) return settings;
        const cwd = try std.process.currentPathAlloc(io, a);
        const config_path = try std.fs.path.resolveAlloc(a, &.{ cwd, path });
        const dir = std.fs.path.dirname(config_path) orelse return error.InvalidPath;
        const data_dir = if (g.data_dir) |v| v.value else ".";
        if (data_dir.len == 0 or std.mem.findScalar(u8, data_dir, 0) != null) return error.InvalidDataDir;
        var paths: Paths = .{ .arena = a, .io = io, .dir = try std.fs.path.resolveAlloc(a, &.{ dir, data_dir }) };
        try paths.reserve(config_path);
        if (g.geoip) |v| settings.gateway.geoip = try paths.add(&settings, v.file);
        if (g.geosite) |v| settings.gateway.geosite = try paths.add(&settings, v.file);
        for (raw.rule_sets.map.keys(), raw.rule_sets.map.values()) |name, set| {
            if (name.len == 0 or std.mem.findAny(u8, name, ",\x00\r\n") != null or !eql(u8, name, std.mem.trim(u8, name, " \t"))) return error.InvalidRuleSetName;
            const kind = std.meta.stringToEnum(enum { file, http, @"inline" }, set.type.value) orelse return error.InvalidRuleSetType;
            const behavior = std.meta.stringToEnum(sets.Behavior, set.behavior.value) orelse return error.InvalidBehavior;
            const format = if (set.format) |v| std.meta.stringToEnum(sets.Format, v.value) orelse return error.InvalidFormat else if (kind == .@"inline") sets.Format.text else return error.MissingFormat;
            if (format == .mrs and behavior == .classical) return error.InvalidFormat;
            if ((kind == .http) != (set.url != null) or (kind == .@"inline") != (set.payload != null)) return error.InvalidRuleSet;
            const limit = set.size_limit.value;
            if (kind == .file and limit == 0) return error.InvalidSizeLimit;
            const file = if (kind == .@"inline") blk: {
                if (set.payload.?.len == 0 or set.size_limit.specified) return error.InvalidRuleSet;
                if (set.path != null or set.headers != null or set.interval_sec != null or set.outbound != null or format != .text) return error.InvalidRuleSet;
                break :blk null;
            } else try paths.add(&settings, .{
                .path = set.path orelse return error.MissingRuleSetPath,
                .url = set.url,
                .headers = set.headers,
                .interval_sec = set.interval_sec,
                .outbound = set.outbound,
                .size_limit = if (kind == .http) set.size_limit else .{},
            });
            try settings.rule_sets.putNoClobber(a, name, .{ .behavior = behavior, .format = format, .path = file, .limit = limit, .payload = set.payload orelse &.{} });
        }
        return settings;
    }
};

pub const Gateway = struct {
    lan: []const Interface = &.{},
    wan: []const Interface = &.{},
    link_mode: network.LinkMode,
    geoip: ?Text,
    geosite: ?Text,
};

pub const Outbound = struct {
    address: Text,
    username: ?Text,
    password: ?Text,
    udp: bool,
};

pub const Settings = struct {
    remotes: std.array_hash_map.String(Remote) = .empty,
    rule_sets: std.array_hash_map.String(RuleSet) = .empty,
    gateway: Gateway,
    dns: ?struct { listen: []const Text, upstream: Text, reject_qtypes: []const u16 },
    outbounds: std.array_hash_map.String(Outbound) = .empty,
    sniffing: struct {
        enable: bool,
        override_destination: bool,
        timeout_ms: u32,
        protocols: []const sniff.Entry,
        skip: []const Text,
    },
    route: struct { rules: []const Text },

    pub fn outbound(self: *const Settings, id: u32) !*const Outbound {
        if (id == 0 or id > self.outbounds.count()) return error.InvalidOutbound;
        return &self.outbounds.values()[id - 1];
    }

    fn target(self: *const Settings, name: Text) !abi.Route {
        if (eql(u8, name, "direct")) return .{};
        if (eql(u8, name, "block")) return .{ .action = .block };
        const index = self.outbounds.getIndex(name) orelse return error.UnknownOutbound;
        return .{ .action = .proxy, .outbound = @intCast(index + 1) };
    }

    fn validate(self: *const Settings) !void {
        const g = self.gateway;
        if (g.lan.len == 0 and g.wan.len == 0) return error.MissingInterface;
        for (self.outbounds.keys(), self.outbounds.values()) |name, out| {
            if (eql(u8, name, "direct") or eql(u8, name, "block")) return error.ReservedOutbound;
            if (name.len == 0 or std.mem.findAny(u8, name, ",:\x00 \r\n\t") != null) return error.InvalidOutbound;
            try endpoint(out.address, .connect);
            if ((out.username == null) != (out.password == null)) return error.InvalidCredentials;
            for ([_]?Text{ out.username, out.password }) |field| {
                if (field) |s| if (s.len == 0 or s.len > 255) return error.InvalidCredentials;
            }
        }
        if (self.dns) |dns| {
            if (dns.listen.len == 0) return error.MissingDnsListener;
            for (dns.listen) |addr| _ = try DnsEndpoint.parse(addr, .listen);
            _ = try DnsEndpoint.parse(dns.upstream, .upstream);
        }
        if (self.sniffing.enable and self.sniffing.protocols.len == 0) return error.MissingSniffProtocols;
        if (self.sniffing.timeout_ms == 0) return error.InvalidTimeout;
    }
};

pub const Config = struct {
    settings: Settings,
    policy: routing.Policy,
    destination_sniffers: []const sniff.Entry,

    pub fn beginFlowSniff(self: *const Config, gpa: std.mem.Allocator, host: ?Text, projection: ?abi.Projection, ip: abi.Address, l4: u8, port: u16, now_ms: i64, process: ?abi.ProcessName) !?*sniff.Session {
        if (!try self.policy.shouldSniffFlow(host, projection, ip, l4, port, process)) return null;
        return try self.createSniffer(gpa, self.policy.sniffers, l4, port, now_ms);
    }

    pub fn beginDestinationSniff(self: *const Config, gpa: std.mem.Allocator, projection: ?abi.Projection, ip: abi.Address, l4: u8, port: u16, now_ms: i64) !?*sniff.Session {
        if (projection) |p| if (p.skip != 0) return null;
        for (self.destination_sniffers) |entry| {
            if (!entry.accepts(l4, port)) continue;
            if (self.policy.matchIp(ip).skip) return null;
            return try self.createSniffer(gpa, self.destination_sniffers, l4, port, now_ms);
        }
        return null;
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

fn number(s: Text) !u16 {
    for (s) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidNumber;
    return std.fmt.parseUnsigned(u16, s, 10);
}

pub const DnsEndpoint = struct {
    const Transport = enum { tcp, udp, @"tcp+udp" };
    transport: Transport,
    address: Text,

    pub fn parse(s: Text, role: enum { listen, upstream }) !DnsEndpoint {
        const parts = std.mem.cut(u8, s, "://");
        const transport: Transport = if (parts) |pair|
            std.meta.stringToEnum(Transport, pair[0]) orelse return error.InvalidDnsTransport
        else if (role == .listen) .@"tcp+udp" else .udp;
        const address = if (parts) |pair| pair[1] else s;
        try endpoint(address, if (role == .listen) .bind else .connect);
        return .{ .transport = transport, .address = address };
    }
};

fn endpoint(s: Text, role: enum { bind, connect }) !void {
    const parts = std.mem.cutScalarLast(u8, s, ':') orelse return error.InvalidEndpoint;
    if (try number(parts[1]) == 0) return error.InvalidPort;
    _ = std.Io.net.IpAddress.parseLiteral(s) catch |err| {
        if (role == .bind or std.mem.findNone(u8, parts[0], "0123456789.") == null) return err;
        return std.Io.net.HostName.validate(parts[0]);
    };
}

// Blank comments and trailing commas in place so scanner offsets stay meaningful.
fn stripJsonc(data: []u8) !void {
    var i: usize = 0;
    var comma: ?usize = null;
    var can_end = false;
    while (i < data.len) : (i += 1) {
        switch (data[i]) {
            ' ', '\t', '\r', '\n' => continue,
            '/' => {
                if (i + 1 == data.len) return error.InvalidComment;
                const start = i;
                switch (data[i + 1]) {
                    '/' => i = (std.mem.findAnyPos(u8, data, i + 2, "\r\n") orelse data.len) - 1,
                    '*' => i = (std.mem.findPos(u8, data, i + 2, "*/") orelse return error.UnterminatedComment) + 1,
                    else => return error.InvalidComment,
                }
                for (data[start .. i + 1]) |*ch| {
                    if (ch.* != '\n' and ch.* != '\r') ch.* = ' ';
                }
                continue;
            },
            '"' => {
                i += 1;
                while (i < data.len and data[i] != '"') : (i += 1) {
                    if (data[i] == '\\') i += 1;
                }
                if (i >= data.len) return error.UnterminatedString;
            },
            ']', '}' => if (comma) |pos| {
                data[pos] = ' ';
            },
            else => {},
        }
        comma = if (data[i] == ',' and can_end) i else null;
        can_end = switch (data[i]) {
            '{', '[', ',', ':' => false,
            else => true,
        };
    }
}

const Condition = enum { DOMAIN, @"DOMAIN-SUFFIX", @"DOMAIN-KEYWORD", @"DOMAIN-REGEX", GEOSITE, @"IP-CIDR", @"IP-CIDR6", GEOIP, @"DST-PORT", NETWORK, PROTOCOL, @"PROCESS-NAME", @"RULE-SET", MATCH };

fn column(raw: Text) !Text {
    const value = std.mem.trim(u8, raw, " \t");
    if (value.len == 0 or std.mem.findAny(u8, value, "\r\n\x00") != null) return error.InvalidColumn;
    return value;
}

fn portRange(value: Text) !sniff.PortRange {
    const pair = std.mem.cutScalar(u8, value, '-');
    const first = try number(if (pair) |r| r[0] else value);
    const last = if (pair) |r| try number(r[1]) else first;
    if (first == 0 or first > last) return error.InvalidPort;
    return .{ .first = first, .last = last };
}

fn parseProtocols(a: std.mem.Allocator, lines: []const String) ![]const sniff.Entry {
    var seen: std.EnumSet(sniff.Protocol) = .empty;
    const entries = try a.alloc(sniff.Entry, lines.len);
    for (lines, entries) |line, *entry| {
        var columns = std.mem.splitScalar(u8, line.value, ',');
        const protocol = std.meta.stringToEnum(sniff.Protocol, try column(columns.next().?)) orelse return error.InvalidProtocol;
        if (seen.contains(protocol)) return error.DuplicateProtocol;
        seen.insert(protocol);
        const ranges = try a.alloc(sniff.PortRange, std.mem.countScalar(u8, line.value, ','));
        for (ranges) |*range| range.* = portRange(try column(columns.next().?)) catch return error.InvalidPort;
        entry.* = .{ .protocol = protocol, .ports = ranges };
    }
    return entries;
}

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
            .GEOIP => try self.sources.ip.add(arena, try arena.dupe(u8, value), hits),
            .GEOSITE => try self.sources.site.add(arena, try arena.dupe(u8, value), hits),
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

    fn loadGeo(self: Inputs, arena: *Arena, io: std.Io, settings: *const Settings, policy: *routing.Policy, sources: geo.Sources) !void {
        const g = settings.gateway;
        for ([_]?Text{ g.geoip, g.geosite }, [_]@TypeOf(sources.ip){ sources.ip, sources.site }) |name, source| {
            const remote = if (name) |file| settings.remotes.get(file) else null;
            if (remote) |r| {
                if (self.pending.get(r.path)) |bytes| {
                    if (bytes.len > r.limit) return error.StreamTooLong;
                    try source.loadBytes(arena, bytes, policy);
                    continue;
                }
            }
            source.load(arena, io, name, if (remote) |r| r.limit else null, policy) catch |err| {
                if (err == error.FileNotFound and self.check and remote != null) continue;
                return err;
            };
        }
    }
};

pub fn readSettings(arena: *Arena, io: std.Io, path: Text) !Settings {
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, arena.allocator(), .unlimited);
    return decode(arena, io, path, data);
}

pub fn load(arena: *Arena, io: std.Io, path: Text) !Config {
    const settings = try readSettings(arena, io, path);
    return compile(arena, io, path, &settings, .{ .check = true });
}

pub fn parse(arena: *Arena, io: std.Io, path: Text, data: Text) !Config {
    const settings = try parseSettings(arena, io, path, data);
    return compile(arena, io, path, &settings, .{ .check = true });
}

pub fn parseSettings(arena: *Arena, io: std.Io, path: Text, data: Text) !Settings {
    return decode(arena, io, path, try arena.allocator().dupe(u8, data));
}

fn decode(arena: *Arena, io: std.Io, path: Text, data: []u8) !Settings {
    try stripJsonc(data);
    const a = arena.allocator();
    var scanner = std.json.Scanner.initCompleteInput(a, data);
    defer scanner.deinit();
    var diag: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&diag);
    const raw = std.json.parseFromTokenSourceLeaky(RawSettings, a, &scanner, .{}) catch |err| {
        std.log.warn("{s}:{d}:{d}: {t}", .{ path, diag.getLine(), diag.getColumn(), err });
        return err;
    };
    const settings = try raw.decode(a, io, path);
    try settings.validate();
    return settings;
}

// Compile static conditions once, before resolving outbounds or fetching missing inputs.
pub const Plan = struct {
    arena: *Arena,
    settings: *const Settings,
    matches: []routing.Match,
    sources: geo.Sources = .{},
    policy: routing.Policy,

    pub fn init(arena: *Arena, path: Text, settings: *const Settings) !Plan {
        var plan: Plan = .{
            .arena = arena,
            .settings = settings,
            .matches = try arena.child_allocator.alloc(routing.Match, settings.rule_sets.count()),
            .policy = routing.Policy.init(arena.child_allocator),
        };
        errdefer plan.deinit();
        if (settings.sniffing.enable) plan.policy.sniffers = settings.sniffing.protocols;
        @memset(plan.matches, .{});
        for ([_][]const Text{ settings.route.rules, settings.sniffing.skip }, [_]RuleState{ .route, .skip }) |lines, initial| {
            var state = initial;
            for (lines, 0..) |line, i| {
                errdefer std.log.warn("{s}: {s}[{d}]: {s}", .{ path, if (initial == .skip) "sniffing.skip" else "route.rules", i, line });
                state = try rule(arena.allocator(), settings, &plan.policy, &plan.sources, plan.matches, line, state);
            }
            if (state == .route) return error.MissingMatch;
        }

        for (settings.rule_sets.keys(), settings.rule_sets.values(), plan.matches) |name, set, hits| {
            if (set.path != null) continue;
            errdefer std.log.warn("invalid rule set: {s}", .{name});
            try plan.addSet(set, hits, null);
        }
        if (plan.sources.ip.requests.items.len != 0 and settings.gateway.geoip == null) return error.MissingGeoIpPath;
        if (plan.sources.site.requests.items.len != 0 and settings.gateway.geosite == null) return error.MissingGeoSitePath;
        return plan;
    }

    pub fn deinit(self: *Plan) void {
        self.arena.child_allocator.free(self.matches);
        self.policy.deinit();
    }

    fn addSet(self: *Plan, set: RuleSet, hits: routing.Match, data: ?Text) !void {
        const arena = self.arena;
        const policy = &self.policy;
        const sources = &self.sources;
        const a = arena.allocator();
        // Validate unreferenced providers without installing their conditions.
        var tmp = Arena.init(arena.child_allocator);
        defer tmp.deinit();
        var unused_sources: geo.Sources = .{};
        var unused: routing.Policy = .{ .fallback = .{}, .sniffers = policy.sniffers };
        defer unused.deinit();
        const used = hits.skip or hits.bits.first() != null;
        var sink: Sink = .{ .arena = if (used) a else tmp.allocator(), .policy = if (used) policy else &unused, .sources = if (used) sources else &unused_sources, .hits = hits, .validate_only = !used };

        if (data) |bytes| {
            try sets.parse(arena.child_allocator, set.behavior, set.format, bytes, set.limit, &sink);
        } else {
            for (set.payload) |line| try sets.item(set.behavior, line.value, &sink);
        }
    }

    pub fn finish(self: *Plan, io: std.Io, inputs: Inputs) !Config {
        const settings = self.settings;
        const policy = &self.policy;
        const gpa = self.arena.child_allocator;
        const a = self.arena.allocator();
        for (settings.rule_sets.keys(), settings.rule_sets.values(), self.matches) |name, set, hits| {
            const path = set.path orelse continue;
            errdefer std.log.warn("invalid rule set: {s}", .{name});
            const data = try inputs.read(io, gpa, path, set.limit, settings.remotes.contains(path)) orelse continue;
            defer data.deinit(gpa);
            try self.addSet(set, hits, data.bytes);
        }
        try inputs.loadGeo(self.arena, io, settings, policy, self.sources);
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

pub fn compile(arena: *Arena, io: std.Io, path: Text, settings: *const Settings, inputs: Inputs) !Config {
    var plan = try Plan.init(arena, path, settings);
    defer plan.deinit();
    return plan.finish(io, inputs);
}
