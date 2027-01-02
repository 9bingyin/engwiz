const std = @import("std");
const c = @import("c");

pub const Action = enum(u32) { direct = c.ENGWIZ_DIRECT, block = c.ENGWIZ_BLOCK, proxy = c.ENGWIZ_PROXY, dns = c.ENGWIZ_DNS };
pub const Slot = enum(u32) { tcp = c.ENGWIZ_TCP, udp = c.ENGWIZ_UDP, dns_tcp = c.ENGWIZ_DNS_TCP, dns_udp = c.ENGWIZ_DNS_UDP };
pub const Ip = extern struct { bytes: [16]u8 };

pub const Address = extern struct {
    ip: Ip,
    version: u8,

    pub fn format(self: Address, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const b = self.ip.bytes;
        if (self.version == 4) return w.print("{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] });
        const v6: std.Io.net.Ip6Address.Unresolved = .{ .bytes = b, .interface_name = null };
        try v6.format(w);
    }

    pub fn fromIp(addr: std.Io.net.IpAddress) Address {
        const v4 = std.Io.net.Ip4Address.fromAny(addr) orelse return .{ .ip = .{ .bytes = addr.ip6.bytes }, .version = 6 };
        return .{ .ip = .{ .bytes = v4.bytes ++ @as([12]u8, @splat(0)) }, .version = 4 };
    }
};

pub const HijackKey = extern struct { ip: Ip, port: u16, version: u8, protocol: u8 };

pub const ProcessName = extern struct {
    bytes: [c.ENGWIZ_PROCESS_MAX]u8,

    pub fn format(self: *const ProcessName, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const name = std.mem.sliceTo(&self.bytes, 0);
        if (name.len != 0) try w.print(" proc={f}", .{std.zig.fmtString(name)});
    }
};

pub const Flow = extern struct {
    src: Ip,
    dst: Ip,
    sport: u16,
    dport: u16,
    version: u8,
    protocol: u8,
    reserved: u16 = 0,

    pub fn format(self: Flow, w: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.version != 4 and self.version != 6) return w.writeAll("unknown");
        const endpoint = @import("transparent.zig").endpoint;
        const protocol: []const u8 = switch (self.protocol) {
            std.os.linux.IPPROTO.TCP => "tcp",
            std.os.linux.IPPROTO.UDP => "udp",
            else => "unknown",
        };
        try w.print("{s} {f} -> {f}", .{ protocol, endpoint(self.src, self.version, self.sport), endpoint(self.dst, self.version, self.dport) });
    }
};

pub const Event = extern struct {
    flow: Flow,
    ifindex: u32,
    kind: enum(u8) { decision = c.ENGWIZ_DECISION, drop = c.ENGWIZ_DROP },
    reason: u8,
    reserved: u16,
    process: ProcessName,

    pub fn format(self: *const Event, w: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.kind == .drop) try w.writeAll("drop ");
        try w.print("{f}", .{self.flow});
        if (self.ifindex == 0) {
            try w.writeAll(" local");
            try self.process.format(w);
        } else try w.print(" if={d}", .{self.ifindex});
        if (self.kind == .decision) return w.writeAll(if (self.reason == c.ENGWIZ_DIRECT) " direct" else " block");
        try w.writeAll(switch (self.reason) {
            c.ENGWIZ_FRAGMENT => " reason=fragment",
            c.ENGWIZ_MULTI_LAN => " reason=multi_lan",
            else => " reason=malformed",
        });
    }
};

pub const CachedRoute = extern struct {
    route: Route,
    ifindex: u32,
    seen_ns: u64,
};

pub const Path = extern struct {
    route: Route,
    ifindex: u32,
    src: [6]u8,
    dst: [6]u8,
    local: u8,
    ethernet: u8,
    inbound: u8 = 0,
    reserved: u8 = 0,
    seen_ns: u64,
};

pub const UdpEndpoint = extern struct {
    src: Ip,
    sport: u16,
    version: u8,
    pad: u8 = 0,
};

pub const UdpReturn = extern struct {
    ifindex: u32,
    src: [6]u8,
    dst: [6]u8,
    local: u8,
    ethernet: u8,
    ambiguous: u8,
    reserved: u8,
    seen_ns: u64,
};

pub const Bitmap = extern struct {
    words: [c.ENGWIZ_WORDS]u64 = @splat(0),
    pub const capacity = c.ENGWIZ_WORDS * 64;

    pub fn single(index: usize) Bitmap {
        var bits: Bitmap = .{};
        bits.words[index / 64] = @as(u64, 1) << @intCast(index % 64);
        return bits;
    }

    pub fn merge(self: *Bitmap, other: Bitmap) void {
        for (&self.words, other.words) |*word, value| word.* |= value;
    }

    pub fn first(self: Bitmap) ?usize {
        for (self.words, 0..) |word, i| {
            if (word != 0) return i * 64 + @ctz(word);
        }
        return null;
    }
};

pub const Projection = extern struct {
    bits: Bitmap = .{},
    conflict_slot: u32 = c.ENGWIZ_NO_CONFLICT,
    skip: u32 = 0,

    pub fn pending(self: Projection) bool {
        return self.conflict_slot < Bitmap.capacity;
    }
};

pub const domain_capacity = c.ENGWIZ_DOMAIN_CAPACITY;

pub const ServiceRules = extern struct {
    bits: Bitmap = .{},
    protocol_slot: u32 = Bitmap.capacity,
    domain_slot: u32 = Bitmap.capacity,

    pub fn merge(self: *ServiceRules, other: ServiceRules) void {
        self.bits.merge(other.bits);
        self.protocol_slot = @min(self.protocol_slot, other.protocol_slot);
        self.domain_slot = @min(self.domain_slot, other.domain_slot);
    }
};

pub const Route = extern struct {
    action: Action = .direct,
    outbound: u32 = 0,
    mark: u32 = 0,
};

pub const Cidr4 = extern struct { prefix: u32, bytes: [4]u8 };
pub const Cidr6 = extern struct { prefix: u32, bytes: [16]u8 };
pub const Service = extern struct { port: u16, protocol: u8, reserved: u8 = 0 };

pub const Iface = extern struct {
    pub const lan: u8 = c.ENGWIZ_IFACE_LAN;
    pub const wan: u8 = c.ENGWIZ_IFACE_WAN;

    role: u8,
    ethernet: u8,
    reserved: [6]u8 = @splat(0),
    wan_since_ns: u64 = 0,
};

pub const Config = extern struct {
    peer_nsid: u32,
    host_index: u32,
    peer_index: u32,
    proxy_mark: u32,
    bypass_mark: u32,
    netkit: u8,
    multi_lan: u8,
    has_process_rules: u8 = 0,
    hijack: u8 = 0,
    fallback: Route = .{},
    dns_upstream: Address = std.mem.zeroes(Address),
    trace: u8 = 0,
};

fn checkLayout(comptime T: type, comptime C: type) !void {
    try std.testing.expectEqual(@sizeOf(C), @sizeOf(T));
    try std.testing.expectEqual(@alignOf(C), @alignOf(T));
    try std.testing.expectEqual(std.meta.fieldNames(C).len, std.meta.fieldNames(T).len);
    inline for (comptime std.meta.fieldNames(T)) |name| {
        try std.testing.expectEqual(@offsetOf(C, name), @offsetOf(T, name));
        try std.testing.expectEqual(@sizeOf(@FieldType(C, name)), @sizeOf(@FieldType(T, name)));
    }
}

test "C and Zig map and rodata layouts" {
    try checkLayout(Ip, c.struct_engwiz_ip);
    try checkLayout(Address, c.struct_engwiz_address);
    try checkLayout(HijackKey, c.struct_engwiz_hijack_key);
    try checkLayout(ProcessName, c.struct_engwiz_process_name);
    try checkLayout(Flow, c.struct_engwiz_flow);
    try checkLayout(Event, c.struct_engwiz_event);
    try checkLayout(CachedRoute, c.struct_engwiz_cached_route);
    try checkLayout(Path, c.struct_engwiz_path);
    try checkLayout(UdpEndpoint, c.struct_engwiz_udp_endpoint);
    try checkLayout(UdpReturn, c.struct_engwiz_udp_return);
    try checkLayout(Bitmap, c.struct_engwiz_bitmap);
    try checkLayout(Projection, c.struct_engwiz_projection);
    try checkLayout(ServiceRules, c.struct_engwiz_service_rules);
    try checkLayout(Route, c.struct_engwiz_route);
    try checkLayout(Cidr4, c.struct_engwiz_cidr4);
    try checkLayout(Cidr6, c.struct_engwiz_cidr6);
    try checkLayout(Service, c.struct_engwiz_service);
    try checkLayout(Iface, c.struct_engwiz_iface);
    try checkLayout(Config, c.struct_engwiz_config);
}
