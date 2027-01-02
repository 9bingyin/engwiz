const std = @import("std");
const log = @import("../log.zig").scoped(.config);
const abi = @import("../net/abi.zig");
const sniff = @import("../sniff/sniff.zig");
const wire = @import("../dns/wire.zig");
const Text = []const u8;
const Arena = std.heap.ArenaAllocator;
const eql = std.mem.eql;

// std.json also accepts byte arrays for slices and quoted numbers for integers.
fn Scalar(comptime T: type) type {
    return struct {
        value: T,

        pub fn jsonParse(a: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !@This() {
            if (T == u32 or T == u16) {
                const token = try source.next();
                if (token != .number) return error.UnexpectedToken;
                return .{ .value = try std.fmt.parseUnsigned(T, token.number, 10) };
            }
            if (try source.peekNextTokenType() != .string) return error.UnexpectedToken;
            return .{ .value = try std.json.innerParse(T, a, source, options) };
        }
    };
}

const String = Scalar(Text);
const network = @import("../net/network.zig");
const Interface = network.Interface;

const sets = @import("../route/rule_set.zig");
const download = @import("../update/download.zig");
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

pub const RuleSet = struct {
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

const Level = @import("../log.zig").Level;
const RawOutbound = struct {
    type: String,
    server: String,
    port: Scalar(u16),
    username: Scalar(?Text) = .{ .value = null },
    password: Scalar(?Text) = .{ .value = null },
    udp: bool = true,

    fn decode(self: *const RawOutbound) !Outbound {
        const kind = std.meta.stringToEnum(std.meta.Tag(Outbound), self.type.value) orelse return error.InvalidEnumTag;
        return switch (kind) {
            .socks5 => .{ .socks5 = .{
                .server = self.server.value,
                .port = self.port.value,
                .username = self.username.value,
                .password = self.password.value,
                .udp = self.udp,
            } },
        };
    }
};

const RawSettings = struct {
    log_level: String = .{ .value = "info" },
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
        listen: []const String = &.{},
        hijack: []const String = &.{},
        cache_size: Scalar(u32) = .{ .value = 0 },
        upstream: String,
        reject_qtypes: []const String = &.{},
    } = null,
    outbounds: std.json.ArrayHashMap(RawOutbound) = .{},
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
            .log_level = std.meta.stringToEnum(Level, raw.log_level.value) orelse return error.InvalidLogLevel,
            .gateway = .{
                .lan = try interfaces(a, g.lan),
                .wan = try interfaces(a, g.wan),
                .link_mode = std.meta.stringToEnum(network.LinkMode, g.link.value) orelse return error.InvalidLinkMode,
                .geoip = null,
                .geosite = null,
            },
            .dns = if (raw.dns) |dns| .{
                .listen = try strings(a, dns.listen),
                .hijack = try parseHijack(a, dns.hijack),
                .cache_size = dns.cache_size.value,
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
        try settings.outbounds.ensureTotalCapacity(a, raw.outbounds.map.count());
        for (raw.outbounds.map.keys(), raw.outbounds.map.values()) |name, *out| {
            settings.outbounds.putAssumeCapacityNoClobber(name, try out.decode());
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

const Gateway = struct {
    lan: []const Interface = &.{},
    wan: []const Interface = &.{},
    link_mode: network.LinkMode,
    geoip: ?Text,
    geosite: ?Text,
};

const Outbound = @import("../outbound/outbound.zig").Config;

pub const Settings = struct {
    log_level: Level = .info,
    remotes: std.array_hash_map.String(Remote) = .empty,
    rule_sets: std.array_hash_map.String(RuleSet) = .empty,
    gateway: Gateway,
    dns: ?struct {
        listen: []const Text = &.{},
        hijack: []const abi.HijackKey = &.{},
        cache_size: u32 = 0,
        upstream: Text,
        reject_qtypes: []const u16,
    },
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

    pub fn target(self: *const Settings, name: Text) !abi.Route {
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
            try out.validate();
        }
        if (self.dns) |dns| {
            if (dns.listen.len == 0 and dns.hijack.len == 0) return error.MissingDnsListener;
            for (dns.listen) |addr| _ = try DnsEndpoint.parse(addr, .listen);
            _ = try DnsEndpoint.parse(dns.upstream, .upstream);
        }
        if (self.sniffing.enable and self.sniffing.protocols.len == 0) return error.MissingSniffProtocols;
        if (self.sniffing.timeout_ms == 0) return error.InvalidTimeout;
    }
};

pub fn number(s: Text) !u16 {
    for (s) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidNumber;
    return std.fmt.parseUnsigned(u16, s, 10);
}

pub const DnsEndpoint = struct {
    const Transport = enum { tcp, udp, @"tcp+udp" };
    transport: Transport,
    address: Text,

    fn split(s: Text, default: Transport) !DnsEndpoint {
        const parts = std.mem.cut(u8, s, "://");
        const transport: Transport = if (parts) |pair|
            std.meta.stringToEnum(Transport, pair[0]) orelse return error.InvalidDnsTransport
        else
            default;
        return .{ .transport = transport, .address = if (parts) |pair| pair[1] else s };
    }

    pub fn parse(s: Text, role: enum { listen, upstream }) !DnsEndpoint {
        const spec = try split(s, if (role == .listen) .@"tcp+udp" else .udp);
        try endpoint(spec.address, if (role == .listen) .bind else .connect);
        return spec;
    }
};

fn parseHijack(a: Allocator, lines: []const String) ![]const abi.HijackKey {
    var keys = try std.ArrayList(abi.HijackKey).initCapacity(a, lines.len * 2);
    for (lines) |line| {
        const spec = try DnsEndpoint.split(line.value, .udp);
        const parts = std.mem.cutScalarLast(u8, spec.address, ':') orelse return error.InvalidEndpoint;
        const port = try number(parts[1]);
        if (port == 0) return error.InvalidPort;
        const addr = if (eql(u8, parts[0], "any"))
            std.mem.zeroes(abi.Address)
        else
            abi.Address.fromIp(try std.Io.net.IpAddress.parseLiteral(spec.address));
        var key: abi.HijackKey = .{
            .ip = addr.ip,
            .version = addr.version,
            .port = std.mem.nativeToBig(u16, port),
            .protocol = std.os.linux.IPPROTO.UDP,
        };
        if (spec.transport != .tcp) keys.appendAssumeCapacity(key);
        key.protocol = std.os.linux.IPPROTO.TCP;
        if (spec.transport != .udp) keys.appendAssumeCapacity(key);
    }
    return keys.items;
}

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

pub fn column(raw: Text) !Text {
    const value = std.mem.trim(u8, raw, " \t");
    if (value.len == 0 or std.mem.findAny(u8, value, "\r\n\x00") != null) return error.InvalidColumn;
    return value;
}

pub fn portRange(value: Text) !sniff.PortRange {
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

pub fn readSettings(arena: *Arena, io: std.Io, path: Text) !Settings {
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, arena.allocator(), .unlimited);
    return decode(arena, io, path, data);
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
        log.warn("{f}:{d}:{d}: {t}", .{ std.zig.fmtString(path), diag.getLine(), diag.getColumn(), err });
        return err;
    };
    const settings = try raw.decode(a, io, path);
    try settings.validate();
    return settings;
}
