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

const RawSettings = struct {
    gateway: struct {
        lan: []const Scalar(Interface) = &.{},
        wan: []const Scalar(Interface) = &.{},
        link: String = .{ .value = "auto" },
        geoip: ?String = null,
        geosite: ?String = null,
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

    fn decode(raw: *const RawSettings, a: std.mem.Allocator) !Settings {
        const g = raw.gateway;
        var settings: Settings = .{
            .gateway = .{
                .lan = try interfaces(a, g.lan),
                .wan = try interfaces(a, g.wan),
                .link = g.link.value,
                .geoip = if (g.geoip) |v| v.value else null,
                .geosite = if (g.geosite) |v| v.value else null,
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
        return settings;
    }
};

pub const Gateway = struct {
    lan: []const Interface = &.{},
    wan: []const Interface = &.{},
    link: Text,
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
        for ([_]?Text{ g.geoip, g.geosite }) |value| {
            const path = value orelse continue;
            if (path.len == 0 or std.mem.findScalar(u8, path, 0) != null) return error.InvalidGeoPath;
        }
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
    link_mode: network.LinkMode,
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

const Condition = enum { DOMAIN, @"DOMAIN-SUFFIX", @"DOMAIN-KEYWORD", @"DOMAIN-REGEX", GEOSITE, @"IP-CIDR", @"IP-CIDR6", GEOIP, @"DST-PORT", NETWORK, PROTOCOL, @"PROCESS-NAME", MATCH };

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

fn rule(arena: std.mem.Allocator, settings: *const Settings, policy: *routing.Policy, sources: *geo.Sources, line: Text, state: RuleState) !RuleState {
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
    const raw = if (pair) |p| p[0] else parts[1];
    const value = if (kind == .@"PROCESS-NAME") raw else try column(raw);
    if (kind != .@"DOMAIN-REGEX" and kind != .@"PROCESS-NAME" and std.mem.findScalar(u8, value, ',') != null) return error.ExtraColumn;
    const hits: routing.Match = if (pair) |p| try policy.slot(arena, try settings.target(try column(p[1]))) else .{ .skip = true };
    switch (kind) {
        .MATCH => unreachable,
        .@"PROCESS-NAME" => try policy.addProcess(arena, value, hits),
        .DOMAIN, .@"DOMAIN-SUFFIX", .@"DOMAIN-KEYWORD" => {
            try policy.addDomain(arena, switch (kind) {
                .DOMAIN => .exact,
                .@"DOMAIN-SUFFIX" => .suffix,
                else => .keyword,
            }, value, hits);
        },
        .@"DOMAIN-REGEX" => try policy.addDomain(arena, .regex, value, hits),
        .GEOIP => try sources.ip.add(arena, value, hits),
        .GEOSITE => try sources.site.add(arena, value, hits),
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
    return state;
}

pub fn load(arena: *Arena, io: std.Io, path: Text) !Config {
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, arena.allocator(), .unlimited);
    return parseBuffer(arena, io, path, data);
}

pub fn parse(arena: *Arena, io: std.Io, path: Text, data: Text) !Config {
    return parseBuffer(arena, io, path, try arena.allocator().dupe(u8, data));
}

fn parseBuffer(arena: *Arena, io: std.Io, path: Text, data: []u8) !Config {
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
    const settings = try raw.decode(a);
    try settings.validate();
    const link_mode = std.meta.stringToEnum(network.LinkMode, settings.gateway.link) orelse return error.InvalidLinkMode;
    var policy: routing.Policy = .{
        .fallback = undefined,
        .sniffers = if (settings.sniffing.enable) settings.sniffing.protocols else &.{},
    };
    errdefer policy.deinit();
    var sources: geo.Sources = .{};
    for ([_][]const Text{ settings.route.rules, settings.sniffing.skip }, [_]RuleState{ .route, .skip }) |lines, initial| {
        var state = initial;
        for (lines, 0..) |line, i| {
            errdefer std.log.warn("{s}: {s}[{d}]: {s}", .{ path, if (initial == .skip) "sniffing.skip" else "route.rules", i, line });
            state = try rule(a, &settings, &policy, &sources, line, state);
        }
        if (state == .route) return error.MissingMatch;
    }
    const dir = std.fs.path.dirname(path) orelse ".";
    try sources.ip.load(arena, io, dir, settings.gateway.geoip, &policy);
    try sources.site.load(arena, io, dir, settings.gateway.geosite, &policy);
    try policy.compileProtocols(a);
    policy.finish();
    var destination: std.ArrayList(sniff.Entry) = .empty;
    if (settings.sniffing.override_destination) {
        for (policy.sniffers) |entry| switch (entry.protocol) {
            .tls, .http, .quic => try destination.append(a, entry),
            else => {},
        };
    }
    return .{ .settings = settings, .link_mode = link_mode, .policy = policy, .destination_sniffers = destination.items };
}
