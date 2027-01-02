const std = @import("std");
const log = @import("../log.zig").scoped(.net);
const c = @import("c");
const abi = @import("abi.zig");
const linux = std.os.linux;
const network = @import("network.zig");
const Network = network.Network;
const transparent = @import("transparent.zig");
const Policy = @import("../route/policy.zig").Policy;
const errors = @import("../errors.zig");
const rtnl = @import("rtnetlink.zig");
const Addresses = std.array_hash_map.Auto(abi.Address, void);
const Controller = @This();

gpa: std.mem.Allocator,
object: *c.struct_bpf_object,
links: std.array_hash_map.Auto(Target, Link) = .empty,
cgroup: ?std.Io.Dir = null,
guard: bool = false,
processes: ?*c.struct_bpf_map = null,
process_lookup: ?*c.struct_bpf_program = null,
routes: *c.struct_bpf_map,
address_fd: i32 = -1,
addresses: Addresses = .empty,
events: ?*c.struct_ring_buffer = null,

fn event(_: ?*anyopaque, data: ?*anyopaque, len: usize) callconv(.c) c_int {
    if (len != @sizeOf(abi.Event)) return 0;
    const sample: *const abi.Event = @ptrCast(@alignCast(data.?));
    @import("../log.zig").scoped(.kern).trace("{f}", .{sample});
    return 0;
}

pub fn eventFd(self: *const Controller) i32 {
    return c.ring_buffer__epoll_fd(self.events orelse return -1);
}

pub fn consumeEvents(self: *Controller) !void {
    // Bound each batch so signals and reloads cannot starve under continuous traffic.
    try errors.check(c.ring_buffer__consume_n(self.events.?, 256));
}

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

    const processes = try self.map("engwiz_processes");
    for (policy.processes.keys(), policy.processes.values()) |key, hits|
        try updateMap(processes, key, abi.Projection{ .bits = hits.bits, .skip = @intFromBool(hits.skip) });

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

fn lookupMap(comptime T: type, m: *c.struct_bpf_map, key: anytype) !?T {
    var value: T = undefined;
    errors.check(c.bpf_map__lookup_elem(m, &key, @sizeOf(@TypeOf(key)), &value, @sizeOf(T), 0)) catch |err| {
        if (err == error.ENOENT) return null;
        return err;
    };
    return value;
}

pub fn prepareInbound(self: *const Controller, flow: abi.Flow, index: u32, now_ns: u64) !void {
    const dst: abi.Address = .{ .ip = flow.dst, .version = flow.version };
    if (try lookupMap(u8, try self.map("engwiz_local"), dst) != null) return error.UnexpectedSource;
    const endpoint: abi.UdpEndpoint = .{ .src = flow.src, .sport = flow.sport, .version = flow.version };
    const ret = try lookupMap(abi.UdpReturn, try self.map("engwiz_udp_return"), endpoint) orelse return error.MissingRoute;
    if (ret.ambiguous != 0 or (if (ret.local != 0) 0 else ret.ifindex) != index or
        now_ns -| ret.seen_ns >= transparent.udp_stream_idle_ms * std.time.ns_per_ms)
        return error.UnexpectedSource;
    if (self.guard) {
        if (try lookupMap(abi.CachedRoute, self.routes, flow)) |cached| {
            if (cached.ifindex != index and now_ns -| cached.seen_ns < transparent.udp_idle_ms * std.time.ns_per_ms)
                return error.UnexpectedSource;
        }
    }
    const paths = try self.map("engwiz_paths");
    if (try lookupMap(abi.Path, paths, flow)) |path| {
        if (path.route.action != .proxy) return error.UnexpectedSource;
        if (self.guard and path.ifindex != ret.ifindex and now_ns -| path.seen_ns < transparent.udp_idle_ms * std.time.ns_per_ms)
            return error.UnexpectedSource;
        try deleteFlow(paths, flow);
    }
    const pins = try self.map("engwiz_inbound");
    try errors.check(c.bpf_map__update_elem(pins, &flow, @sizeOf(abi.Flow), &index, @sizeOf(u32), c.BPF_NOEXIST));
}

fn deleteFlow(m: *c.struct_bpf_map, flow: abi.Flow) !void {
    errors.check(c.bpf_map__delete_elem(m, &flow, @sizeOf(abi.Flow), 0)) catch |err| {
        if (err != error.ENOENT) return err;
    };
}

pub fn forgetInbound(self: *const Controller, flow: abi.Flow) !void {
    try deleteFlow(try self.map("engwiz_inbound"), flow);
    const paths = try self.map("engwiz_paths");
    const path = try lookupMap(abi.Path, paths, flow) orelse return;
    if (path.inbound != 0) try deleteFlow(paths, flow);
}

pub fn lookup(self: *const Controller, flow: abi.Flow) !?abi.Route {
    const cached = try lookupMap(abi.CachedRoute, self.routes, flow) orelse return null;
    return cached.route;
}

pub fn interceptedRoute(self: *const Controller, flow: abi.Flow) !abi.CachedRoute {
    const cached = try lookupMap(abi.CachedRoute, self.routes, flow) orelse blk: {
        const path = try lookupMap(abi.Path, try self.map("engwiz_paths"), flow) orelse return error.MissingRoute;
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

pub fn process(self: *const Controller, flow: abi.Flow) !?abi.ProcessName {
    const m = self.processes orelse return null;
    if (try lookupMap(abi.ProcessName, m, flow)) |name| return name;
    return self.socketProcess(flow);
}

pub fn socketProcess(self: *const Controller, flow: abi.Flow) !?abi.ProcessName {
    const prog = self.process_lookup orelse return null;
    const header = c.ETH_HLEN;
    var frame: [header + @sizeOf(abi.ProcessName)]u8 = @splat(0);
    @memcpy(frame[header..][0..@sizeOf(abi.Flow)], std.mem.asBytes(&flow));
    var run: c.struct_bpf_test_run_opts = .{
        .sz = @sizeOf(c.struct_bpf_test_run_opts),
        .data_in = &frame,
        .data_out = &frame,
        .data_size_in = frame.len,
        .data_size_out = frame.len,
    };
    try errors.check(c.bpf_prog_test_run_opts(c.bpf_program__fd(prog), &run));
    if (run.retval == 0) return null;
    return .{ .bytes = frame[header..].* };
}

const Hook = enum {
    peer_ingress,
    host_ingress,
    iface_ingress,
    iface_egress,
    proc_create,
    proc_connect4,
    proc_connect6,
    proc_sendmsg4,
    proc_sendmsg6,
};
const cgroup_hooks = [_]Hook{ .proc_create, .proc_connect4, .proc_connect6, .proc_sendmsg4, .proc_sendmsg6 };
const Target = struct { hook: Hook, index: u32 };
const Link = struct {
    program: *c.struct_bpf_program,
    handle: ?*c.struct_bpf_link = null,
    retained: bool = false,
    wan_since_ns: u64 = 0,

    fn attached(self: Link, key: Target) !bool {
        if (key.hook != .iface_ingress and key.hook != .iface_egress) return true;
        var info: [c.ENGWIZ_LINK_WORDS]u32 align(8) = @splat(0);
        var size: u32 = @sizeOf(@TypeOf(info));
        try errors.check(c.bpf_link_get_info_by_fd(c.bpf_link__fd(self.handle orelse return error.UnattachedLink), @ptrCast(&info), &size));
        return info[c.ENGWIZ_TCX_IFINDEX] == key.index;
    }
};

fn program(self: *Controller, hook: Hook) !*c.struct_bpf_program {
    return c.bpf_object__find_program_by_name(self.object, @tagName(hook).ptr) orelse error.MissingProgram;
}

fn plan(self: *Controller, hook: Hook, index: u32) !void {
    self.links.putAssumeCapacityNoClobber(.{ .hook = hook, .index = index }, .{ .program = try self.program(hook) });
}

fn cgroupRoot(self: *Controller, io: std.Io) !std.Io.Dir {
    const file = try std.Io.Dir.openFileAbsolute(io, "/proc/self/mounts", .{});
    defer file.close(io);
    var reader = file.readerStreaming(io, &.{});
    const data = reader.interface.allocRemaining(self.gpa, .unlimited) catch |err| return reader.err orelse err;
    defer self.gpa.free(data);
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        _ = fields.next() orelse continue;
        const path = fields.next() orelse continue;
        if (!std.mem.eql(u8, fields.next() orelse continue, "cgroup2")) continue;
        // procfs escapes whitespace and backslashes as octal sequences.
        var i: usize = 0;
        var n: usize = 0;
        while (i < path.len) : (n += 1) {
            if (path[i] == '\\' and path.len - i >= 4) {
                data[n] = try std.fmt.parseInt(u8, path[i + 1 ..][0..3], 8);
                i += 4;
            } else {
                data[n] = path[i];
                i += 1;
            }
        }
        return std.Io.Dir.openDirAbsolute(io, data[0..n], .{});
    }
    return error.Cgroup2NotMounted;
}

const Peer = struct {
    link: *Link,
    index: u32,

    fn attach(ctx: Peer) !void {
        ctx.link.handle = c.bpf_program__attach_tcx(ctx.link.program, @intCast(ctx.index), null) orelse return errors.last();
    }
};

fn reuse(self: *Controller, old: *const Controller, name: [:0]const u8) !void {
    try errors.check(c.bpf_map__reuse_fd(try self.map(name), c.bpf_map__fd(try old.map(name))));
}

// New attachments belong to the shadow until every retained link has switched.
pub fn commit(self: *Controller, net: *const Network, previous: ?*Controller) !void {
    for (self.links.keys(), self.links.values()) |key, *link| {
        if (link.retained) continue;
        const ctx: Peer = .{ .link = link, .index = key.index };
        switch (key.hook) {
            .peer_ingress => try net.ns.withNetns(ctx, Peer.attach),
            .host_ingress, .iface_ingress, .iface_egress => try ctx.attach(),
            else => link.handle = c.bpf_program__attach_cgroup(link.program, self.cgroup.?.handle) orelse return errors.last(),
        }
    }
    const old = previous orelse return;
    for (self.links.keys(), self.links.values(), 0..) |key, link, i| {
        if (!link.retained) continue;
        const prior = old.links.get(key).?;
        errors.check(c.bpf_link__update_program(prior.handle, link.program)) catch |err| {
            var failed = false;
            for (self.links.keys()[0..i], self.links.values()[0..i]) |changed, replacement| {
                if (!replacement.retained) continue;
                const original = old.links.get(changed).?;
                errors.check(c.bpf_link__update_program(original.handle, original.program)) catch |restore_err| {
                    log.err("rollback {t} on {d}: {t}", .{ changed.hook, changed.index, restore_err });
                    failed = true;
                };
            }
            if (failed) return error.LinkRollbackFailed;
            return err;
        };
    }
    for (self.links.keys(), self.links.values()) |key, *link| {
        if (!link.retained) continue;
        const prior = old.links.getPtr(key).?;
        link.handle = prior.handle;
        prior.handle = null;
    }
    old.detach();
    // The old links no longer produce events. Drain beyond the poll batch before the level changes.
    if (old.events) |events| errors.check(c.ring_buffer__consume(events)) catch |err|
        log.warn("drain kernel events: {t}", .{err});
    self.address_fd = old.address_fd;
    old.address_fd = -1;
    self.addresses = old.addresses;
    old.addresses = .empty;
}

fn installInterfaces(self: *Controller, io: std.Io, m: *c.struct_bpf_map, interfaces: *const network.Interfaces, first: [*c]c.struct_ifaddrs) !void {
    var installed: usize = 0;
    var it = first;
    while (it != null) : (it = it.*.ifa_next) {
        const addr = it.*.ifa_addr;
        if (addr == null or addr.*.sa_family != c.AF_PACKET) continue;
        const link: *const c.struct_sockaddr_ll = @ptrCast(@alignCast(addr));
        const index: u32 = @intCast(link.sll_ifindex);
        const role = interfaces.roles.get(index) orelse continue;
        const egress = self.links.getPtr(.{ .hook = .iface_egress, .index = index }).?;
        if (role & abi.Iface.wan == 0) {
            egress.wan_since_ns = 0;
        } else if (egress.wan_since_ns == 0) {
            egress.wan_since_ns = @intCast(std.Io.Clock.awake.now(io).toNanoseconds());
        }
        try updateMap(m, index, abi.Iface{
            .role = role,
            .ethernet = @intFromBool(link.sll_hatype == c.ARPHRD_ETHER),
            .wan_since_ns = egress.wan_since_ns,
        });
        installed += 1;
    }
    if (installed != interfaces.roles.count()) return error.ENODEV;
}

fn syncAddresses(self: *Controller, first: [*c]c.struct_ifaddrs, report: bool) !void {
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
        if (report) log.info("local addr -{f}", .{key});
    }
    if (self.addresses.count() == current.count()) return;
    for (current.keys()) |key| {
        if (self.addresses.contains(key)) continue;
        try updateMap(local, key, @as(u8, 1));
        self.addresses.putAssumeCapacityNoClobber(key, {});
        if (report) log.info("local addr +{f}", .{key});
    }
}

pub fn refreshAddresses(self: *Controller) !void {
    try rtnl.drainAddresses(self.address_fd);
    var first: [*c]c.struct_ifaddrs = null;
    if (c.getifaddrs(&first) != 0) return errors.last();
    defer c.freeifaddrs(first);
    try self.syncAddresses(first, true);
}

pub fn init(gpa: std.mem.Allocator, net: *const Network, policy: *const Policy) !Controller {
    var self = try prepare(gpa, net, &net.ifaces, policy, .{}, null);
    errdefer self.deinit();
    try self.commit(net, null);
    return self;
}

pub const Hijack = struct {
    keys: []const abi.HijackKey = &.{},
    upstream: abi.Address = std.mem.zeroes(abi.Address),
};

const Options = struct {
    dns: bool = true,
    hijack: Hijack = .{},
    trace: bool = false,
};

pub fn prepare(gpa: std.mem.Allocator, net: *const Network, interfaces: *const network.Interfaces, policy: *const Policy, options: Options, previous: ?*const Controller) !Controller {
    const hijack = options.hijack;
    var self = try open(gpa);
    errdefer self.deinit();
    self.guard = interfaces.multi_lan and policy.usesProxy();
    if (previous) |old| {
        for ([_][:0]const u8{ "engwiz_sockets", "engwiz_paths", "engwiz_routes", "engwiz_udp", "engwiz_udp_return", "engwiz_inbound", "engwiz_local", "engwiz_sk_process" }) |name|
            try self.reuse(old, name);
        if (self.guard and old.guard) try self.reuse(old, "engwiz_owners");
    } else self.address_fd = try rtnl.subscribeAddresses();

    if (interfaces.wan) {
        if (previous == null or !previous.?.links.contains(.{ .hook = .proc_create, .index = 0 }))
            self.cgroup = try self.cgroupRoot(net.io);
    } else {
        for (cgroup_hooks) |hook| try errors.check(c.bpf_program__set_autoload(try self.program(hook), false));
    }
    var first: [*c]c.struct_ifaddrs = null;
    if (c.getifaddrs(&first) != 0) return errors.last();
    defer c.freeifaddrs(first);
    const config: abi.Config = .{
        .host_index = net.host_index,
        .peer_index = net.peer_index,
        .peer_nsid = net.peer_nsid,
        .netkit = @intFromBool(net.netkit),
        .multi_lan = @intFromBool(interfaces.multi_lan),
        .has_process_rules = @intFromBool(interfaces.wan and policy.processes.count() != 0),
        .proxy_mark = network.proxy_mark,
        .bypass_mark = network.bypass_mark,
        .hijack = @intFromBool(hijack.keys.len != 0),
        .trace = @intFromBool(options.trace),
        .dns_upstream = hijack.upstream,
        .fallback = policy.fallback,
    };
    const dns = try self.map("engwiz_hijack");
    try errors.check(c.bpf_map__set_max_entries(dns, @intCast(@max(1, hijack.keys.len))));
    const ifaces = try self.map("engwiz_ifaces");
    const count = std.math.cast(u32, interfaces.roles.count()) orelse return error.TooManyInterfaces;
    try errors.check(c.bpf_map__set_max_entries(ifaces, count));
    try errors.check(c.bpf_map__set_max_entries(try self.map("engwiz_processes"), @intCast(@max(1, policy.processes.count()))));
    if (!options.dns)
        try errors.check(c.bpf_map__set_max_entries(try self.map("engwiz_domains"), 1));
    const flow_process = try self.map("engwiz_flow_process");
    const lookup_prog = c.bpf_object__find_program_by_name(self.object, "engwiz_process_lookup") orelse return error.MissingProgram;
    if (config.has_process_rules != 0) {
        if (previous) |old| if (old.processes != null) try self.reuse(old, "engwiz_flow_process");
        self.process_lookup = lookup_prog;
        self.processes = flow_process;
    } else {
        try errors.check(c.bpf_program__set_autoload(lookup_prog, false));
        try errors.check(c.bpf_map__set_max_entries(flow_process, 1));
    }
    if (!self.guard)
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
    const events = try self.map("engwiz_events");
    if (options.trace) {
        try errors.check(c.bpf_map__set_max_entries(events, 256 * 1024));
        if (previous) |old| if (old.events != null) try self.reuse(old, "engwiz_syn");
    } else try errors.check(c.bpf_map__set_autocreate(try self.map("engwiz_syn"), false));
    try errors.check(c.bpf_object__load(self.object));
    if (options.trace)
        self.events = c.ring_buffer__new(c.bpf_map__fd(events), event, null, null) orelse return errors.last();
    try self.install(policy);
    for (hijack.keys) |key| try updateMap(dns, key, @as(u8, 1));
    if (previous == null) {
        try self.syncAddresses(first, false);
        inline for (comptime std.meta.fieldNames(abi.Slot)) |name|
            try self.update("engwiz_sockets", @field(abi.Slot, name), @as(u64, @intCast(@field(net, name))));
    }
    try self.links.ensureTotalCapacity(gpa, 2 + 2 * interfaces.roles.count() + cgroup_hooks.len);
    try self.plan(.peer_ingress, config.peer_index);
    try self.plan(.host_ingress, config.host_index);
    if (interfaces.wan) for (cgroup_hooks) |hook| try self.plan(hook, 0);
    for (interfaces.roles.keys()) |index| {
        try self.plan(.iface_ingress, index);
        try self.plan(.iface_egress, index);
    }
    if (previous) |old| {
        for (self.links.keys(), self.links.values()) |key, *link| {
            const prior = old.links.get(key) orelse continue;
            if (!try prior.attached(key)) continue;
            link.retained = true;
            link.wan_since_ns = prior.wan_since_ns;
        }
    }
    try self.installInterfaces(net.io, ifaces, interfaces, first);
    return self;
}

fn detach(self: *Controller) void {
    for (self.links.values()) |link| {
        const handle = link.handle orelse continue;
        errors.check(c.bpf_link__destroy(handle)) catch |err| log.warn("detach BPF link: {t}", .{err});
    }
    self.links.clearRetainingCapacity();
}

pub fn deinit(self: *Controller) void {
    self.detach();
    if (self.cgroup) |dir| _ = linux.close(dir.handle);
    self.links.deinit(self.gpa);
    if (self.address_fd >= 0) _ = linux.close(self.address_fd);
    self.addresses.deinit(self.gpa);
    if (self.events) |events| c.ring_buffer__free(events);
    c.bpf_object__close(self.object);
}

test "libbpf opens embedded BTF and recognizes TCX hooks and maps" {
    var self = try open(std.testing.allocator);
    defer self.deinit();
    try std.testing.expect(c.bpf_object__btf(self.object) != null);
    inline for (.{ "engwiz_flow_process", "engwiz_syn", "engwiz_udp_return", "engwiz_inbound" }) |name|
        try std.testing.expectEqual(8192, c.bpf_map__max_entries(try self.map(name)));
    inline for (.{ "engwiz_paths", "engwiz_routes", "engwiz_udp" }) |name|
        try std.testing.expectEqual(65536, c.bpf_map__max_entries(try self.map(name)));
    inline for (.{ "iface_ingress", "peer_ingress", "host_ingress", "iface_egress" }, 0..) |name, i| {
        const prog = c.bpf_object__find_program_by_name(self.object, name) orelse return error.MissingProgram;
        try std.testing.expect(c.bpf_program__expected_attach_type(prog) == if (i == 3) c.BPF_TCX_EGRESS else c.BPF_TCX_INGRESS);
    }
    inline for (.{
        .{ "engwiz_events", c.BPF_MAP_TYPE_RINGBUF, void, void },
        .{ "engwiz_syn", c.BPF_MAP_TYPE_LRU_HASH, abi.Flow, u32 },
        .{ "engwiz_sockets", c.BPF_MAP_TYPE_SOCKMAP, abi.Slot, u64 },
        .{ "engwiz_routes", c.BPF_MAP_TYPE_LRU_HASH, abi.Flow, abi.CachedRoute },
        .{ "engwiz_owners", c.BPF_MAP_TYPE_HASH, abi.Flow, u32 },
        .{ "engwiz_inbound", c.BPF_MAP_TYPE_HASH, abi.Flow, u32 },
        .{ "engwiz_sk_process", c.BPF_MAP_TYPE_SK_STORAGE, u32, abi.ProcessName },
        .{ "engwiz_processes", c.BPF_MAP_TYPE_HASH, abi.ProcessName, abi.Projection },
        .{ "engwiz_flow_process", c.BPF_MAP_TYPE_LRU_HASH, abi.Flow, abi.ProcessName },
        .{ "engwiz_paths", c.BPF_MAP_TYPE_LRU_HASH, abi.Flow, abi.Path },
        .{ "engwiz_udp", c.BPF_MAP_TYPE_LRU_HASH, abi.Flow, u64 },
        .{ "engwiz_udp_return", c.BPF_MAP_TYPE_LRU_HASH, abi.UdpEndpoint, abi.UdpReturn },
        .{ "engwiz_ifaces", c.BPF_MAP_TYPE_HASH, u32, abi.Iface },
        .{ "engwiz_local", c.BPF_MAP_TYPE_HASH, abi.Address, u8 },
        .{ "engwiz_hijack", c.BPF_MAP_TYPE_HASH, abi.HijackKey, u8 },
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
