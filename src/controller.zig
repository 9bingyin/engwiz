const std = @import("std");
const c = @import("c");
const abi = @import("abi.zig");
const linux = std.os.linux;
const network = @import("network.zig");
const Network = network.Network;
const Policy = @import("routing.zig").Policy;
const errors = @import("errors.zig");
const rtnl = @import("rtnetlink.zig");
const Addresses = std.array_hash_map.Auto(abi.Address, void);
const Controller = @This();

gpa: std.mem.Allocator,
object: *c.struct_bpf_object,
links: std.ArrayList(*c.struct_bpf_link) = .empty,
routes: *c.struct_bpf_map,
address_fd: i32 = -1,
addresses: Addresses = .empty,

fn open(gpa: std.mem.Allocator) !Controller {
    const bytes = @embedFile("engwiz.bpf.o");
    const object = c.bpf_object__open_mem(bytes.ptr, bytes.len, null) orelse return errors.last();
    errdefer c.bpf_object__close(object);
    return .{
        .gpa = gpa,
        .object = object,
        .routes = c.bpf_object__find_map_by_name(object, "engwiz_routes") orelse return error.MissingMap,
    };
}

fn map(self: *const Controller, name: [:0]const u8) !*c.struct_bpf_map {
    return c.bpf_object__find_map_by_name(self.object, name.ptr) orelse error.MissingMap;
}

fn update(self: *const Controller, name: [:0]const u8, key: anytype, value: anytype) !void {
    try updateMap(try self.map(name), key, value);
}

fn updateMap(m: *c.struct_bpf_map, key: anytype, value: anytype) !void {
    try errors.check(c.bpf_map__update_elem(m, &key, @sizeOf(@TypeOf(key)), &value, @sizeOf(@TypeOf(value)), 0));
}

fn deleteAddress(m: *c.struct_bpf_map, key: abi.Address) !void {
    errors.check(c.bpf_map__delete_elem(m, &key, @sizeOf(abi.Address), 0)) catch |err| {
        if (err != error.ENOENT) return err;
    };
}

fn install(self: *const Controller, policy: *const Policy) !void {
    for (policy.actions.items, 0..) |route, i| try self.update("engwiz_actions", @as(u32, @intCast(i)), route);
    const services = try self.map("engwiz_services");
    for (policy.services.keys(), policy.services.values()) |service, bits| try updateMap(services, service, bits);

    const v4 = try self.map("engwiz_v4");
    const v6 = try self.map("engwiz_v6");
    for (policy.prefixes.items) |p| {
        if (!p.needsInstall(policy)) continue;
        const value: abi.Projection = .{ .bits = p.hits.bits, .skip = @intFromBool(p.hits.skip) };
        if (p.base.version == 4) {
            const key: abi.Cidr4 = .{ .prefix = p.len, .bytes = p.base.ip.bytes[0..4].* };
            try updateMap(v4, key, value);
        } else {
            const key: abi.Cidr6 = .{ .prefix = p.len, .bytes = p.base.ip.bytes };
            try updateMap(v6, key, value);
        }
    }
}

pub fn putDomain(self: *const Controller, address: abi.Address, projection: abi.Projection) !void {
    try self.update("engwiz_domains", address, projection);
}

pub fn deleteDomain(self: *const Controller, address: abi.Address) !void {
    try deleteAddress(try self.map("engwiz_domains"), address);
}

fn lookupFlow(comptime T: type, m: *c.struct_bpf_map, flow: abi.Flow) !?T {
    var value: T = undefined;
    errors.check(c.bpf_map__lookup_elem(m, &flow, @sizeOf(abi.Flow), &value, @sizeOf(T), 0)) catch |err| {
        if (err == error.ENOENT) return null;
        return err;
    };
    return value;
}

pub fn lookup(self: *const Controller, flow: abi.Flow) !?abi.Route {
    const cached = try lookupFlow(abi.CachedRoute, self.routes, flow) orelse return null;
    return cached.route;
}

pub fn interceptedRoute(self: *const Controller, flow: abi.Flow) !abi.CachedRoute {
    const cached = try lookupFlow(abi.CachedRoute, self.routes, flow) orelse blk: {
        const path = try lookupFlow(abi.Path, try self.map("engwiz_paths"), flow) orelse return error.MissingRoute;
        break :blk abi.CachedRoute{ .route = path.route, .ifindex = if (path.local == 0) path.ifindex else 0, .seen_ns = path.seen_ns };
    };
    if (cached.route.action != .proxy) return error.UnexpectedRoute;
    return cached;
}

pub fn claim(self: *const Controller, flow: abi.Flow, index: u32) !void {
    const owners = try self.map("engwiz_owners");
    try errors.check(c.bpf_map__update_elem(owners, &flow, @sizeOf(abi.Flow), &index, @sizeOf(u32), c.BPF_NOEXIST));
}

pub fn release(self: *const Controller, flow: abi.Flow) !void {
    try errors.check(c.bpf_map__delete_elem(try self.map("engwiz_owners"), &flow, @sizeOf(abi.Flow), 0));
}

fn attach(self: *Controller, name: [:0]const u8, index: u32) !void {
    const program = c.bpf_object__find_program_by_name(self.object, name.ptr) orelse return error.MissingProgram;
    const link = c.bpf_program__attach_tcx(program, @intCast(index), null) orelse return errors.last();
    self.links.appendAssumeCapacity(link);
}

const Peer = struct {
    controller: *Controller,
    index: u32,

    fn attachPeer(ctx: Peer) !void {
        try ctx.controller.attach("peer_ingress", ctx.index);
    }
};

fn installInterfaces(m: *c.struct_bpf_map, net: *const Network, first: [*c]c.struct_ifaddrs) !void {
    var installed: usize = 0;
    var it = first;
    while (it != null) : (it = it.*.ifa_next) {
        const addr = it.*.ifa_addr;
        if (addr == null or addr.*.sa_family != c.AF_PACKET) continue;
        const link: *const c.struct_sockaddr_ll = @ptrCast(@alignCast(addr));
        const index: u32 = @intCast(link.sll_ifindex);
        const role = net.ifaces.get(index) orelse continue;
        try updateMap(m, index, abi.Iface{ .role = role, .ethernet = @intFromBool(link.sll_hatype == c.ARPHRD_ETHER) });
        installed += 1;
    }
    if (installed != net.ifaces.count()) return error.ENODEV;
}

fn syncAddresses(self: *Controller, first: [*c]c.struct_ifaddrs) !void {
    var current: Addresses = .empty;
    defer current.deinit(self.gpa);
    var it = first;
    while (it != null) : (it = it.*.ifa_next) {
        const addr = it.*.ifa_addr;
        if (addr == null) continue;
        var key: abi.Address = .{ .ip = .{ .bytes = @splat(0) }, .version = undefined };
        switch (addr.*.sa_family) {
            c.AF_INET => {
                const v4: *const linux.sockaddr.in = @ptrCast(@alignCast(addr));
                key.version = 4;
                key.ip.bytes[0..4].* = @bitCast(v4.addr);
            },
            c.AF_INET6 => {
                const v6: *const linux.sockaddr.in6 = @ptrCast(@alignCast(addr));
                key.version = 6;
                key.ip.bytes = v6.addr;
            },
            else => continue,
        }
        try current.put(self.gpa, key, {});
    }
    const local = try self.map("engwiz_local");
    // Reserve before touching the kernel; commit each successful change without allocating.
    try self.addresses.ensureTotalCapacity(self.gpa, current.count());
    var i = self.addresses.count();
    while (i != 0) {
        i -= 1;
        const key = self.addresses.keys()[i];
        if (current.contains(key)) continue;
        try deleteAddress(local, key);
        self.addresses.swapRemoveAt(i);
    }
    if (self.addresses.count() == current.count()) return;
    for (current.keys()) |key| {
        if (self.addresses.contains(key)) continue;
        try updateMap(local, key, @as(u8, 1));
        self.addresses.putAssumeCapacityNoClobber(key, {});
    }
}

pub fn refreshAddresses(self: *Controller) !void {
    try rtnl.drainAddresses(self.address_fd);
    var first: [*c]c.struct_ifaddrs = null;
    if (c.getifaddrs(&first) != 0) return errors.last();
    defer c.freeifaddrs(first);
    try self.syncAddresses(first);
}

pub fn init(gpa: std.mem.Allocator, net: *const Network, policy: *const Policy) !Controller {
    var self = try open(gpa);
    errdefer self.deinit();

    self.address_fd = try rtnl.subscribeAddresses();
    var first: [*c]c.struct_ifaddrs = null;
    if (c.getifaddrs(&first) != 0) return errors.last();
    defer c.freeifaddrs(first);
    const config: abi.Config = .{
        .host_index = net.host_index,
        .peer_index = net.peer_index,
        .peer_nsid = net.peer_nsid,
        .netkit = @intFromBool(net.netkit),
        .multi_lan = @intFromBool(net.multi_lan),
        .proxy_mark = network.proxy_mark,
        .bypass_mark = network.bypass_mark,
        .fallback = policy.fallback,
    };
    const ifaces = try self.map("engwiz_ifaces");
    const count = std.math.cast(u32, net.ifaces.count()) orelse return error.TooManyInterfaces;
    try errors.check(c.bpf_map__set_max_entries(ifaces, count));
    if (!net.multi_lan or !policy.usesProxy())
        try errors.check(c.bpf_map__set_max_entries(try self.map("engwiz_owners"), 1));
    try errors.check(c.bpf_map__set_initial_value(try self.map(".rodata.cfg"), &config, @sizeOf(abi.Config)));
    try errors.check(c.bpf_map__set_max_entries(try self.map("engwiz_services"), @intCast(@max(1, policy.services.count()))));
    var v4: u32 = 0;
    var v6: u32 = 0;
    for (policy.prefixes.items) |p| {
        if (!p.needsInstall(policy)) continue;
        if (p.base.version == 4) v4 += 1 else v6 += 1;
    }
    try errors.check(c.bpf_map__set_max_entries(try self.map("engwiz_v4"), @max(1, v4)));
    try errors.check(c.bpf_map__set_max_entries(try self.map("engwiz_v6"), @max(1, v6)));
    try errors.check(c.bpf_object__load(self.object));
    try installInterfaces(ifaces, net, first);
    try self.install(policy);
    try self.syncAddresses(first);
    try self.update("engwiz_sockets", abi.Slot.tcp, @as(u64, @intCast(net.tcp)));
    try self.update("engwiz_sockets", abi.Slot.udp, @as(u64, @intCast(net.udp)));

    try self.links.ensureTotalCapacityPrecise(gpa, 2 + 2 * net.ifaces.count());
    try net.ns.withNetns(Peer{ .controller = &self, .index = config.peer_index }, Peer.attachPeer);
    try self.attach("host_ingress", config.host_index);
    for (net.ifaces.keys()) |index| {
        try self.attach("iface_ingress", index);
        try self.attach("iface_egress", index);
    }
    return self;
}

pub fn deinit(self: *Controller) void {
    while (self.links.pop()) |link| {
        errors.check(c.bpf_link__destroy(link)) catch |err| std.log.warn("detach TCX: {t}", .{err});
    }
    self.links.deinit(self.gpa);
    if (self.address_fd >= 0) _ = linux.close(self.address_fd);
    self.addresses.deinit(self.gpa);
    c.bpf_object__close(self.object);
}

test "libbpf opens embedded BTF and recognizes TCX hooks and maps" {
    var self = try open(std.testing.allocator);
    defer self.deinit();
    try std.testing.expect(c.bpf_object__btf(self.object) != null);
    inline for (.{ "iface_ingress", "peer_ingress", "host_ingress", "iface_egress" }, 0..) |name, i| {
        const prog = c.bpf_object__find_program_by_name(self.object, name) orelse return error.MissingProgram;
        try std.testing.expect(c.bpf_program__expected_attach_type(prog) == if (i == 3) c.BPF_TCX_EGRESS else c.BPF_TCX_INGRESS);
    }
    inline for (.{
        .{ "engwiz_sockets", c.BPF_MAP_TYPE_SOCKMAP, abi.Slot, u64 },
        .{ "engwiz_routes", c.BPF_MAP_TYPE_LRU_HASH, abi.Flow, abi.CachedRoute },
        .{ "engwiz_owners", c.BPF_MAP_TYPE_HASH, abi.Flow, u32 },
        .{ "engwiz_paths", c.BPF_MAP_TYPE_LRU_HASH, abi.Flow, abi.Path },
        .{ "engwiz_udp", c.BPF_MAP_TYPE_LRU_HASH, abi.Flow, u64 },
        .{ "engwiz_ifaces", c.BPF_MAP_TYPE_HASH, u32, abi.Iface },
        .{ "engwiz_local", c.BPF_MAP_TYPE_HASH, abi.Address, u8 },
        .{ "engwiz_v4", c.BPF_MAP_TYPE_LPM_TRIE, abi.Cidr4, abi.Projection },
        .{ "engwiz_v6", c.BPF_MAP_TYPE_LPM_TRIE, abi.Cidr6, abi.Projection },
        .{ "engwiz_services", c.BPF_MAP_TYPE_HASH, abi.Service, abi.ServiceRules },
        .{ "engwiz_domains", c.BPF_MAP_TYPE_HASH, abi.Address, abi.Projection },
        .{ "engwiz_actions", c.BPF_MAP_TYPE_ARRAY, u32, abi.Route },
        .{ ".rodata.cfg", c.BPF_MAP_TYPE_ARRAY, u32, abi.Config },
    }) |entry| {
        const m = try self.map(entry[0]);
        try std.testing.expect(c.bpf_map__type(m) == entry[1]);
        if (entry[1] == c.BPF_MAP_TYPE_HASH)
            try std.testing.expect(c.bpf_map__map_flags(m) & c.BPF_F_NO_PREALLOC != 0);
        try std.testing.expectEqual(@sizeOf(entry[2]), c.bpf_map__key_size(m));
        try std.testing.expectEqual(@sizeOf(entry[3]), c.bpf_map__value_size(m));
    }
}
