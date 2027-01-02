const std = @import("std");
const log = @import("../log.zig").scoped(.dns);
const linux = std.os.linux;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Flow = @import("../net/abi.zig").Flow;
const config = @import("../config/compile.zig");
const Cache = @import("cache.zig");
const Handler = @import("service.zig").Handler;
const wire = @import("wire.zig");
const network = @import("../net/network.zig");
const transparent = @import("../net/transparent.zig");
const descriptor = network.descriptor;
const retry = network.retry;
const errors = @import("../errors.zig");
const Server = @This();
const Transport = enum { udp, tcp };
const Listener = struct { fd: i32, address: IpAddress, transport: Transport };
const Source = enum { listen, hijack };
const Client = struct {
    transport: Transport,
    source: Source,
    limit: usize = std.math.maxInt(u16),
    src: ?IpAddress = null,
    dst: ?IpAddress = null,

    fn datagram(source: Source, ipv4: bool) Client {
        // EDNS can advertise more than fits in a single IP datagram.
        return .{ .transport = .udp, .source = source, .limit = if (ipv4) 65535 - 20 - 8 else 65535 - 8 };
    }

    fn replyLimit(self: Client, q: *const wire.Question) usize {
        return if (self.transport == .udp) @min(q.udpLimit(), self.limit) else @sizeOf(Buffer);
    }

    fn endpoints(self: *Client, flow: Flow) void {
        self.src = transparent.endpoint(flow.src, flow.version, flow.sport);
        self.dst = transparent.endpoint(flow.dst, flow.version, flow.dport);
    }

    pub fn format(self: Client, w: *Io.Writer) Io.Writer.Error!void {
        if (self.source == .hijack) try w.writeAll("hijack ");
        try w.print("{t}://", .{self.transport});
        if (self.src) |src| try w.print("{f}", .{src}) else try w.writeByte('?');
        try w.writeAll(" -> ");
        if (self.dst) |dst| try w.print("{f}", .{dst}) else try w.writeByte('?');
    }
};

const Answer = struct {
    rcode: u16,
    rr: u16,
    tc: bool,

    fn init(packet: []const u8, ext: u8, limit: usize) Answer {
        return .{
            .rcode = (@as(u16, ext) << 4) | (packet[3] & 15),
            .rr = std.mem.readInt(u16, packet[6..8], .big),
            .tc = packet.len > limit or packet[2] & 2 != 0,
        };
    }

    pub fn format(self: Answer, w: *Io.Writer) Io.Writer.Error!void {
        try w.print("rcode={d} rr={d}", .{ self.rcode, self.rr });
        if (self.tc) try w.writeAll(" tc=1");
    }
};

const Upstream = struct {
    address: *const IpAddress,
    mode: Transport,
    first: ?Answer = null,

    pub fn format(self: Upstream, w: *Io.Writer) Io.Writer.Error!void {
        if (self.first) |first| try w.print("upstream=udp://{f} {f} retry ", .{ self.address, first });
        try w.print("upstream={t}://{f}", .{ self.mode, self.address });
    }
};

const flags = linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
// Upstream queries block a worker. Keep separate UDP and TCP groups.
const workers_per_transport = 4;
// Includes Zig's 256 KiB signal stack and two 64 KiB wire buffers on Linux.
const stack_size = 512 * 1024;
// Keep the original TCP budget of 2 MiB per CPU, up to 30 MiB.
// Only backpressured clients allocate an incomplete frame.
const clients_per_cpu = 2 * 1024 * 1024 / @sizeOf(Buffer);
const max_tcp_clients = 30 * 1024 * 1024 / @sizeOf(Buffer);
// Linux resolv.conf's default retry interval; RFC 7766 §6.2.3 advises
// a few seconds of idle time, not a fresh timeout for each TCP segment.
const timeout_ms = 5 * std.time.ms_per_s;
const header_len = 12;
const Buffer = [std.math.maxInt(u16)]u8;
const ReplyBuffers = struct {
    packet: Buffer = undefined,
    records: ?*Cache.Records = null,
};

io: Io = undefined,
gpa: std.mem.Allocator = undefined,
handler: *Handler = undefined,
upstream: IpAddress = undefined,
transport: ?Transport = null,
wake: i32 = -1,
listeners: std.ArrayList(Listener) = .empty,
dns_udp: i32 = -1,
dns_tcp: i32 = -1,
pool: transparent.Pool = .{},
pool_mutex: Io.Mutex = .init,
ready: Io.Event = .unset,
active: bool = false,
threads: [2 * workers_per_transport + 1]std.Thread = undefined,
count: usize = 0,
client_warning: log.Warning = .{},
expiry_warning: log.Warning = .{},
epoll_warning: log.Warning = .{},
upstream_warning: log.Warning = .{},

pub fn init(io: Io, gpa: std.mem.Allocator, settings: *const config.Settings, conf: anyerror!Io.net.HostName.ResolvConf, stop_fd: i32) !Server {
    const dns = settings.dns orelse return .{};
    const upstream = try config.DnsEndpoint.parse(dns.upstream, .upstream);
    return .{
        .io = io,
        .gpa = gpa,
        .upstream = try @import("resolver.zig").resolve(io, gpa, upstream.address, conf, stop_fd),
        .transport = switch (upstream.transport) {
            .udp => .udp,
            .tcp => .tcp,
            .@"tcp+udp" => null,
        },
    };
}

const Budget = struct {
    workers: usize,
    tcp: usize,
    pool: usize,

    fn init(cpu_count: usize, fds: usize) !Budget {
        const workers: usize = @min(cpu_count, workers_per_transport, fds / 6);
        if (workers == 0) return error.EMFILE;
        const slots = fds / 2 - 2 * workers;
        return .{
            .workers = workers,
            .tcp = @min(slots, cpu_count *| clients_per_cpu, max_tcp_clients),
            .pool = @min(clients_per_cpu, slots / workers),
        };
    }

    fn capacity(self: Budget, index: usize) usize {
        return self.tcp / self.workers + @intFromBool(index < self.tcp % self.workers);
    }
};

test "limiting DNS workers preserves TCP capacity including uneven fd budgets" {
    const t = std.testing;
    try t.expectError(error.EMFILE, Budget.init(1, 5));
    for ([_]struct { usize, usize, usize, usize }{
        .{ 1, 4096, 1, 32 },   .{ 5, 4096, 4, 160 },  .{ 8, 4096, 4, 256 },
        .{ 15, 4096, 4, 480 }, .{ 64, 4096, 4, 480 }, .{ 5, 50, 4, 17 },
        .{ 8, 48, 4, 16 },
    }) |case| {
        const cpus, const fds, const workers, const expected = case;
        const budget = try Budget.init(cpus, fds);
        try t.expectEqual(workers, budget.workers);
        var total: usize = 0;
        for (0..workers) |i| total += budget.capacity(i);
        try t.expectEqual(expected, total);
        try t.expectEqual(@min(clients_per_cpu, total / workers), budget.pool);
        try t.expect(total + budget.pool + workers * 4 <= fds);
    }
}

pub fn prepare(self: *Server, net: ?*const network.Network, settings: *const config.Settings, handler: *Handler, old: ?*const Server) !void {
    const dns = settings.dns.?;
    self.handler = handler;
    self.wake = try descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    errdefer self.stop();
    const previous = if (old) |server| server.listeners.items else &.{};
    for (dns.listen) |spec| {
        const endpoint = try config.DnsEndpoint.parse(spec, .listen);
        const address = try IpAddress.parseLiteral(endpoint.address);
        if (endpoint.transport != .tcp) try self.listen(address, .udp, previous);
        if (endpoint.transport != .udp) try self.listen(address, .tcp, previous);
    }
    // Leave half of RLIMIT_NOFILE to the rest of the process. Each worker
    // needs an epoll fd, an upstream socket and space for accepted clients.
    const fds = (try std.posix.getrlimit(.NOFILE)).cur / 2 -| (self.listeners.items.len + 1);
    const budget = try Budget.init(try std.Thread.getCpuCount(), fds);
    for ([_]Transport{ .udp, .tcp }) |transport| {
        // The network owns these sockets across generations; each epoll only borrows them.
        const protocol: u8 = if (transport == .udp) linux.IPPROTO.UDP else linux.IPPROTO.TCP;
        const fd = for (dns.hijack) |key| {
            if (key.protocol != protocol) continue;
            const gateway = net orelse return error.MissingNetwork;
            if (transport == .tcp) {
                self.dns_tcp = gateway.dns_tcp;
                break gateway.dns_tcp;
            }
            try self.pool.start(self.io, self.gpa, gateway.ns, budget.pool);
            self.dns_udp = gateway.dns_udp;
            break gateway.dns_udp;
        } else for (self.listeners.items) |listener| {
            if (listener.transport == transport) break @as(i32, -1);
        } else continue;
        for (0..budget.workers) |i|
            try self.spawn(transport, if (transport == .tcp) budget.capacity(i) else 0, fd);
    }
    self.threads[self.count] = try std.Thread.spawn(.{ .stack_size = stack_size }, sweep, .{self});
    self.count += 1;
}

fn sweep(self: *Server) void {
    self.ready.waitUncancelable(self.io);
    var wake = [_]linux.pollfd{.{ .fd = self.wake, .events = linux.POLL.IN }};
    while (true) {
        const n = std.posix.poll(&wake, std.time.ms_per_s) catch |err| {
            network.signal(self.wake);
            self.expiry_warning.log(self.now(), "expiry", err);
            return;
        };
        if (n != 0) return;
        self.handler.table.expire();
        if (self.handler.cache) |*cache| cache.expire(self.now());
        if (self.dns_udp >= 0) {
            self.pool_mutex.lockUncancelable(self.io);
            defer self.pool_mutex.unlock(self.io);
            _ = self.pool.expire(self.now());
        }
    }
}

// SO_MARK cannot bypass a local listener, including on TCP retry.
pub fn excludeListeners(self: *const Server, conf: *Io.net.HostName.ResolvConf, local: []const @import("../net/abi.zig").Address) void {
    var n: usize = 0;
    servers: for (conf.nameservers()) |ip| {
        for (self.listeners.items) |listener| {
            const addr = listener.address;
            if (addr.getPort() != ip.getPort()) continue;
            if (addr.eql(&ip)) continue :servers;
            switch (addr) {
                inline else => |a| if (!std.mem.allEqual(u8, &a.bytes, 0)) continue,
            }
            if (std.meta.activeTag(addr) != std.meta.activeTag(ip)) continue;
            if (ip == .ip4 and ip.ip4.bytes[0] == 127) continue :servers;
            for (local) |entry| {
                const bound = transparent.endpoint(entry.ip, entry.version, std.mem.nativeToBig(u16, ip.getPort()));
                if (bound.eql(&ip)) continue :servers;
            }
        }
        conf.nameservers_buffer[n] = ip;
        n += 1;
    }
    conf.nameservers_len = n;
}

pub fn activate(self: *Server) void {
    if (self.wake < 0 or self.active) return;
    self.active = true;
    self.ready.set(self.io);
}

pub fn failureFd(self: *const Server) i32 {
    return self.wake;
}

pub fn stop(self: *Server) void {
    if (self.wake < 0) return;
    network.signal(self.wake);
    self.ready.set(self.io);
    for (self.threads[0..self.count]) |thread| thread.join();
    self.pool.stop();
    for (self.listeners.items) |listener| _ = linux.close(listener.fd);
    self.listeners.deinit(self.gpa);
    _ = linux.close(self.wake);
    self.* = .{ .io = self.io, .gpa = self.gpa, .upstream = self.upstream, .transport = self.transport };
}

fn socket(address: IpAddress, transport: Transport) !i32 {
    const kind: u32 = if (transport == .tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const fd = try descriptor(linux.socket(Io.Threaded.posixAddressFamily(&address), kind | flags, 0));
    errdefer _ = linux.close(fd);
    if (transport == .tcp) try network.noDelay(fd);
    return fd;
}

test "TCP_NODELAY on DNS sockets used for listeners and upstreams" {
    const fd = try socket(.{ .ip4 = .loopback(0) }, .tcp);
    defer _ = linux.close(fd);
    var value: i32 = undefined;
    var len: linux.socklen_t = @sizeOf(i32);
    try errors.check(linux.getsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&value), &len));
    try std.testing.expectEqual(1, value);
}

fn listen(self: *Server, address: IpAddress, transport: Transport, previous: []const Listener) !void {
    for (self.listeners.items) |listener| {
        if (listener.transport == transport and std.meta.eql(listener.address, address)) return error.EADDRINUSE;
    }
    try self.listeners.ensureUnusedCapacity(self.gpa, 1);
    const fd = for (previous) |listener| {
        if (listener.transport == transport and std.meta.eql(listener.address, address))
            break try descriptor(linux.fcntl(listener.fd, linux.F.DUPFD_CLOEXEC, 0));
    } else try bind(address, transport);
    self.listeners.appendAssumeCapacity(.{ .fd = fd, .address = address, .transport = transport });
}

fn bind(address: IpAddress, transport: Transport) !i32 {
    const fd = try socket(address, transport);
    errdefer _ = linux.close(fd);
    const yes = std.mem.asBytes(&@as(i32, 1));
    if (address == .ip6) try std.posix.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.V6ONLY, yes);
    if (transport == .tcp) try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, yes);
    if (transport == .udp) {
        // Reload can enable debug on a duplicate of this socket, including wildcard binds.
        switch (address) {
            .ip4 => try std.posix.setsockopt(fd, linux.SOL.IP, linux.IP.RECVORIGDSTADDR, yes),
            .ip6 => try std.posix.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.RECVORIGDSTADDR, yes),
        }
    }
    var addr: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&address, &addr);
    try errors.check(linux.bind(fd, &addr.any, len));
    if (transport == .tcp) try errors.check(linux.listen(fd, std.math.maxInt(i32)));
    return fd;
}

test "bootstrap ignores our exact and wildcard UDP listeners but keeps independent nameservers" {
    const t = std.testing;
    var server: Server = .{ .gpa = t.allocator };
    defer server.listeners.deinit(t.allocator);
    const ip: IpAddress = .{ .ip4 = .loopback(53) };
    const independent = try IpAddress.parse("192.0.2.2", 53);
    var conf: Io.net.HostName.ResolvConf = undefined;
    try server.listeners.append(t.allocator, .{ .fd = -1, .address = ip, .transport = .udp });
    for ([_]IpAddress{ ip, .{ .ip4 = .unspecified(53) } }) |bind_ip| {
        server.listeners.items[0].address = bind_ip;
        conf.nameservers_buffer[0..2].* = .{ ip, independent };
        conf.nameservers_len = 2;
        server.excludeListeners(&conf, &.{});
        try t.expectEqual(1, conf.nameservers().len);
        try t.expect(independent.eql(&conf.nameservers()[0]));
    }
    server.listeners.items[0].transport = .tcp;
    conf.nameservers_buffer[0] = ip;
    server.excludeListeners(&conf, &.{});
    try t.expectEqual(0, conf.nameservers().len);
}

test "DNS service cancels a pending upstream name lookup without consuming stop" {
    const t = std.testing;
    const Service = @import("service.zig").Service;
    var cfg: config.Config = undefined;
    cfg.settings.dns = .{ .upstream = "silent.test:53", .reject_qtypes = &.{} };
    const stop_fd = try network.descriptor(linux.eventfd(1, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    defer _ = linux.close(stop_fd);
    try t.expectError(error.Canceled, Service.initWithResolver(t.io, t.allocator, &cfg, error.NoNameServer, stop_fd));
    var fds = [_]linux.pollfd{.{ .fd = stop_fd, .events = linux.POLL.IN }};
    try t.expectEqual(1, try std.posix.poll(&fds, 0));
}

test "reload duplicates a live listener, gates workers and handles disabled DNS" {
    const t = std.testing;
    const Service = @import("service.zig").Service;
    const controller: @import("../net/controller.zig") = undefined;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "dns",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,direct"]}}
    );
    defer cfg.deinit();
    var disabled = try Service.init(t.io, t.allocator, &cfg);
    defer disabled.stop();
    try disabled.start(&controller);

    // Let the kernel choose a free port and keep it bound throughout the test.
    var enabled = cfg;
    var seed: Service = .{ .server = .{ .gpa = t.allocator }, .cfg = &enabled };
    defer seed.server.listeners.deinit(t.allocator);
    try seed.server.listen(.{ .ip4 = .loopback(0) }, .udp, &.{});
    const listener = &seed.server.listeners.items[0];
    defer _ = linux.close(listener.fd);
    var addr: Io.Threaded.PosixAddress = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(addr));
    try errors.check(linux.getsockname(listener.fd, &addr.any, &len));
    listener.address = Io.Threaded.addressFromPosix(&addr);
    var buf: [64]u8 = undefined;
    const spec = try std.mem.print(&buf, "udp://{f}", .{listener.address});
    enabled.settings.dns = .{ .listen = &.{spec}, .upstream = "127.0.0.1:53", .reject_qtypes = &.{1} };
    try t.expectEqual(0, enabled.settings.dns.?.cache_size);
    enabled.settings.dns.?.cache_size = 1;
    var old = try Service.init(t.io, t.allocator, &enabled);
    defer old.stop();
    try t.expectError(error.EADDRINUSE, old.prepare(null, &controller, &disabled));
    old.stop();
    try old.prepare(null, &controller, &seed);
    try old.inherit(&disabled);
    old.activate();

    const txt = "\x12\x34\x01\x00\x00\x01" ++ @as([7]u8, @splat(0)) ++ "\x00\x10\x00\x01";
    const answer = "\x12\x34\x81\x80\x00\x01\x00\x01" ++ txt[8..] ++ "\x00\x00\x10\x00\x01\x00\x00\x00\x3c\x00\x02\x01x";
    const q = try wire.query(txt);
    _ = try old.handler.forwarded(&q, answer, true);
    var records: Cache.Records = undefined;
    var cached: [answer.len]u8 = undefined;
    try t.expect(old.handler.cache.?.get(&q, txt, &cached, &records, old.server.now()) != null);

    var next = try Service.init(t.io, t.allocator, &enabled);
    defer next.stop();
    try next.prepare(null, &controller, &old);
    try t.expect(!next.server.ready.isSet());
    try t.expect(next.server.listeners.items[0].fd != old.server.listeners.items[0].fd);
    try next.inherit(&old);
    try t.expect(!old.handler.table.mutex.tryLock());
    try t.expect(next.handler.cache.?.get(&q, txt, &cached, &records, next.server.now()) == null);
    old.thaw();
    next.stop();
    try next.prepare(null, &controller, &old);
    try next.inherit(&old);
    old.thaw();
    old.stop();

    const client = try socket(listener.address, .udp);
    defer _ = linux.close(client);
    const query = "\x12\x34\x01\x00\x00\x01" ++ @as([7]u8, @splat(0)) ++ "\x00\x01\x00\x01";
    try t.expectEqual(query.len, linux.sendto(client, query, query.len, 0, &addr.any, len));
    var queued: [query.len]u8 = undefined;
    try t.expectEqual(query.len, linux.recvfrom(next.server.listeners.items[0].fd, &queued, queued.len, linux.MSG.PEEK | linux.MSG.DONTWAIT, null, null));
    try t.expectEqualSlices(u8, query, &queued);
    next.activate();
    var fds = [_]linux.pollfd{.{ .fd = client, .events = linux.POLL.IN }};
    try t.expectEqual(1, linux.poll(&fds, 1, timeout_ms));
    var reply: [query.len]u8 = undefined;
    try t.expectEqual(reply.len, linux.read(client, &reply, reply.len));
    try t.expectEqualSlices(u8, query[0..2] ++ "\x81\x80" ++ query[4..], &reply);
    try disabled.inherit(&next);
    next.stop();
}

fn watch(epoll: i32, fd: i32, op: u32, events: u32) !void {
    var event: linux.epoll_event = .{ .events = events, .data = .{ .fd = fd } };
    try errors.check(linux.epoll_ctl(epoll, op, fd, &event));
}

fn spawn(self: *Server, transport: Transport, clients: usize, inbound: i32) !void {
    const epoll = try descriptor(linux.epoll_create1(linux.EPOLL.CLOEXEC));
    errdefer _ = linux.close(epoll);
    try watch(epoll, self.wake, linux.EPOLL.CTL_ADD, linux.EPOLL.IN);
    if (inbound >= 0) try watch(epoll, inbound, linux.EPOLL.CTL_ADD, linux.EPOLL.IN | linux.EPOLL.EXCLUSIVE);
    for (self.listeners.items) |listener| {
        if (listener.transport == transport) try watch(epoll, listener.fd, linux.EPOLL.CTL_ADD, linux.EPOLL.IN | linux.EPOLL.EXCLUSIVE);
    }
    const records = if (self.handler.cache != null) try self.gpa.create(Cache.Records) else null;
    errdefer if (records) |buf| self.gpa.destroy(buf);
    const storage = try self.gpa.alloc(Session, clients);
    errdefer self.gpa.free(storage);
    self.threads[self.count] = try std.Thread.spawn(.{ .stack_size = stack_size }, run, .{ self, epoll, transport, storage, records });
    self.count += 1;
}

fn run(self: *Server, epoll: i32, transport: Transport, storage: []Session, records: ?*Cache.Records) void {
    defer _ = linux.close(epoll);
    defer self.gpa.free(storage);
    defer if (records) |buf| self.gpa.destroy(buf);
    self.ready.waitUncancelable(self.io);
    if (!self.active) return;
    self.serve(epoll, transport, storage, records) catch |err| {
        network.signal(self.wake);
        self.epoll_warning.log(self.now(), "epoll", err);
    };
}

fn clientTimeout(self: *Server, clients: *std.ArrayList(Session), time: i64) i32 {
    if (clients.items.len == 0) return -1;
    if (clients.items[0].deadline > time) return @intCast(clients.items[0].deadline - time);

    // A complete frame may have queued while this worker waited upstream.
    // Probe the expired prefix together and allow one final transfer.
    var fds: [max_tcp_clients]linux.pollfd = undefined;
    var expired: usize = 0;
    for (clients.items) |client| {
        if (client.deadline > time) break;
        fds[expired] = .{ .fd = client.fd, .events = if (client.writing) linux.POLL.OUT else linux.POLL.IN };
        expired += 1;
    }
    const n = std.posix.poll(fds[0..expired], 0) catch |err| blk: {
        self.clientError(err);
        break :blk 0;
    };
    var ready: usize = 0;
    for (clients.items[0..expired], fds[0..expired]) |client, fd| {
        if (n != 0 and fd.revents != 0) {
            clients.items[ready] = client;
            ready += 1;
        } else client.close(self.gpa);
    }
    if (expired > ready) clients.replaceRangeAssumeCapacity(ready, expired - ready, &.{});
    return if (ready == clients.items.len) -1 else @intCast(clients.items[ready].deadline - time);
}

fn addClient(self: *Server, epoll: i32, clients: *std.ArrayList(Session), accepted: i32, source: Source) void {
    watch(epoll, accepted, linux.EPOLL.CTL_ADD, linux.EPOLL.IN) catch |err| {
        _ = linux.close(accepted);
        return self.clientError(err);
    };
    if (clients.items.len == clients.capacity) clients.orderedRemove(0).close(self.gpa);
    clients.appendAssumeCapacity(.{
        .fd = accepted,
        .source = source,
        .deadline = self.now() + timeout_ms,
    });
}

fn serve(self: *Server, epoll: i32, transport: Transport, storage: []Session, records: ?*Cache.Records) !void {
    var request: Buffer = undefined;
    var reply: ReplyBuffers = .{ .records = records };
    var clients = std.ArrayList(Session).initBuffer(storage);
    defer for (clients.items) |client| client.close(self.gpa);
    while (true) {
        const time = self.now();
        const timeout = self.clientTimeout(&clients, time);
        var events: [1]linux.epoll_event = undefined;
        const rc = linux.epoll_wait(epoll, &events, 1, timeout);
        if (linux.errno(rc) == .INTR or rc == 0) continue;
        try errors.check(rc);
        const fd = events[0].data.fd;
        if (fd == self.wake) return;
        if (transport == .udp) {
            self.datagram(fd, &request, &reply) catch |err| self.clientError(err);
            continue;
        }
        for (clients.items, 0..) |*client, i| {
            if (client.fd != fd) continue;
            const requeue = self.session(epoll, client, &request, &reply) catch |err| {
                clients.orderedRemove(i).close(self.gpa);
                self.clientError(err);
                break;
            };
            // Partial transfers keep their deadline and position in the expiry queue.
            if (requeue) {
                client.deadline = self.now() + timeout_ms;
                clients.appendAssumeCapacity(clients.orderedRemove(i));
            } else if (client.deadline <= time) {
                clients.orderedRemove(i).close(self.gpa);
            }
            break;
        } else {
            const accepted = descriptor(linux.accept4(fd, null, null, flags)) catch |err| {
                self.clientError(err);
                // A resource-starved listener stays readable. Back off without delaying stop.
                switch (err) {
                    error.EMFILE, error.ENFILE, error.ENOBUFS, error.ENOMEM => {
                        var wake = [_]linux.pollfd{.{ .fd = self.wake, .events = linux.POLL.IN }};
                        if (linux.poll(&wake, 1, std.time.ms_per_s) == 1) return;
                    },
                    else => {},
                }
                continue;
            };
            self.addClient(epoll, &clients, accepted, if (fd == self.dns_tcp) .hijack else .listen);
        }
    }
}

fn clientError(self: *Server, err: anyerror) void {
    switch (err) {
        error.EAGAIN, error.EINTR, error.Stopped => {},
        error.ECONNRESET, error.ECONNABORTED, error.EPIPE, error.EndOfStream, error.Timeout => {},
        error.InvalidDns, error.ShortMessage => {},
        else => self.client_warning.log(self.now(), "client I/O", err),
    }
}

const Datagram = struct {
    fd: i32,
    client: Client,
    data: []u8,
    dest: union(enum) {
        hijack: Flow,
        listen: struct { peer: Io.Threaded.PosixAddress, len: linux.socklen_t },
    },
};

fn receive(self: *Server, fd: i32, request: *Buffer) !Datagram {
    if (fd == self.dns_udp) {
        const packet = try transparent.receive(fd, request);
        var client: Client = .datagram(.hijack, packet.flow.version == 4);
        if (log.enabled(.debug)) client.endpoints(packet.flow);
        return .{ .fd = fd, .client = client, .data = packet.data, .dest = .{ .hijack = packet.flow } };
    }
    var peer: Io.Threaded.PosixAddress = undefined;
    var control: transparent.Control align(linux.cmsg_align) = undefined;
    var iov = [_]std.posix.iovec{.{ .base = request, .len = request.len }};
    const debug = log.enabled(.debug);
    var msg: linux.msghdr = .{
        .name = &peer.any,
        .namelen = @sizeOf(@TypeOf(peer)),
        .iov = &iov,
        .iovlen = 1,
        .control = if (debug) &control else null,
        .controllen = if (debug) control.len else 0,
        .flags = 0,
    };
    const n = linux.recvmsg(fd, &msg, linux.MSG.TRUNC);
    try errors.check(n);
    if (n > request.len or msg.namelen > @sizeOf(@TypeOf(peer))) return error.InvalidLength;
    const ipv4 = peer.any.family == linux.AF.INET;
    var client: Client = .datagram(.listen, ipv4);
    if (debug) {
        client.src = Io.Threaded.addressFromPosix(&peer);
        client.dst = transparent.destinationIp(control[0..msg.controllen], msg.flags);
    }
    return .{ .fd = fd, .client = client, .data = request[0..n], .dest = .{ .listen = .{ .peer = peer, .len = msg.namelen } } };
}

fn datagram(self: *Server, fd: i32, request: *Buffer, reply: *ReplyBuffers) !void {
    const packet = try self.receive(fd, request);
    const response = try self.handle(packet.client, packet.data, reply);
    try self.respond(packet, response);
}

fn respond(self: *Server, packet: Datagram, response: []const u8) !void {
    const deadline = self.now() + timeout_ms;
    self.send(packet, response, deadline) catch |err| {
        if (err != error.EMSGSIZE or response.ptr == packet.data.ptr) return err;
        const q = try wire.query(packet.data);
        const ext = try wire.validateReply(&q, response);
        const len = wire.truncatedValidated(packet.data, &q, response, ext);
        try self.send(packet, packet.data[0..len], deadline);
    };
}

fn send(self: *Server, packet: Datagram, response: []const u8, deadline: i64) !void {
    switch (packet.dest) {
        .hijack => |flow| {
            self.pool_mutex.lockUncancelable(self.io);
            defer self.pool_mutex.unlock(self.io);
            return self.pool.send(flow, response, self.now());
        },
        .listen => |*addr| {
            const channel: Channel = .{ .server = self, .fd = packet.fd, .deadline = deadline };
            while (true) {
                const sent = linux.sendto(packet.fd, response.ptr, response.len, 0, &addr.peer.any, addr.len);
                if (!retry(sent)) return errors.check(sent);
                try channel.wait(linux.POLL.OUT);
            }
        },
    }
}

const Session = struct {
    fd: i32,
    source: Source,
    flow: ?Flow = null,
    deadline: i64,
    frame: Frame = .{},
    pending: []u8 = &.{},
    writing: bool = false,

    fn close(self: Session, gpa: std.mem.Allocator) void {
        gpa.free(self.pending);
        _ = linux.close(self.fd);
    }
};

pub const Frame = struct {
    prefix: [2]u8 = undefined,
    offset: usize = 0,

    pub fn transfer(self: *Frame, fd: i32, data: []u8, comptime mode: enum { read, write }) !bool {
        if (mode == .write and self.offset == 0) std.mem.writeInt(u16, &self.prefix, @intCast(data.len), .big);
        while (true) {
            const prefix = self.offset < 2;
            const rest = if (prefix) self.prefix[self.offset..] else blk: {
                const len = std.mem.readInt(u16, &self.prefix, .big);
                if (len < header_len) return error.ShortMessage;
                if (self.offset == 2 + @as(usize, len)) return true;
                break :blk data[self.offset - 2 .. len];
            };
            const n = if (mode == .write)
                linux.sendto(fd, rest.ptr, rest.len, linux.MSG.NOSIGNAL | (if (prefix) @as(u32, linux.MSG.MORE) else 0), null, 0)
            else
                linux.read(fd, rest.ptr, rest.len);
            if (retry(n)) return false;
            try errors.check(n);
            if (n == 0) return error.EndOfStream;
            self.offset += n;
        }
    }
};

fn session(self: *Server, epoll: i32, client: *Session, request: *Buffer, reply: *ReplyBuffers) !bool {
    const fd = client.fd;
    if (client.writing) {
        if (!try client.frame.transfer(fd, client.pending, .write)) return false;
        try watch(epoll, fd, linux.EPOLL.CTL_MOD, linux.EPOLL.IN);
    } else {
        const data = if (client.pending.len != 0) client.pending else request[0..];
        if (!try client.frame.transfer(fd, data, .read)) {
            if (client.frame.offset > 2 and client.pending.len == 0) {
                client.pending = try self.gpa.alloc(u8, std.mem.readInt(u16, &client.frame.prefix, .big));
                const n = client.frame.offset - 2;
                @memcpy(client.pending[0..n], data[0..n]);
            }
            return false;
        }
        var request_client: Client = .{ .transport = .tcp, .source = client.source };
        if (log.enabled(.debug)) {
            if (client.flow == null) client.flow = transparent.tcpFlow(fd) catch null;
            if (client.flow) |flow| request_client.endpoints(flow);
        }
        const response = try self.handle(request_client, data[0 .. client.frame.offset - 2], reply);
        client.frame = .{};
        client.writing = true;
        if (!try client.frame.transfer(fd, response, .write)) {
            try watch(epoll, fd, linux.EPOLL.CTL_MOD, linux.EPOLL.OUT);
            const saved = try self.gpa.dupe(u8, response);
            self.gpa.free(client.pending);
            client.pending = saved;
            return true;
        }
    }
    self.gpa.free(client.pending);
    client.pending = &.{};
    client.frame = .{};
    client.writing = false;
    return true;
}

test "a UDP send rejected by the kernel for size retries with matching TC" {
    const t = std.testing;
    const loopback: IpAddress = .{ .ip4 = .loopback(0) };
    const client = try bind(loopback, .udp);
    defer _ = linux.close(client);
    const fd = try socket(loopback, .udp);
    defer _ = linux.close(fd);
    var peer: Io.Threaded.PosixAddress = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(peer));
    try errors.check(linux.getsockname(client, &peer.any, &len));

    var query = ("\x12\x34\x01\x00\x00\x01" ++ @as([7]u8, @splat(0)) ++ "\x00\x10\x00\x01").*;
    var reply: Buffer = @splat(0);
    @memcpy(reply[0..query.len], &query);
    reply[2..4].* = .{ 0x81, 0x80 };
    reply[7] = 1;
    reply[query.len + 2] = 16;
    reply[query.len + 4] = 1;
    std.mem.writeInt(u16, reply[query.len + 9 ..][0..2], reply.len - query.len - 11, .big);
    var server: Server = .{ .io = t.io };
    try server.respond(.{
        .fd = fd,
        .client = .datagram(.listen, true),
        .data = &query,
        .dest = .{ .listen = .{ .peer = peer, .len = len } },
    }, &reply);
    var received: [512]u8 = undefined;
    try t.expectEqual(query.len, linux.read(client, &received, received.len));
    try t.expectEqualSlices(u8, "\x12\x34\x83\x80" ++ query[4..], received[0..query.len]);
}

test "DNS TCP expires idle clients while another fd remains ready" {
    const t = std.testing;
    var server: Server = .{ .io = t.io, .gpa = t.allocator };
    const epoll = try descriptor(linux.epoll_create1(linux.EPOLL.CLOEXEC));
    defer _ = linux.close(epoll);
    const deadlines = [_]i64{ 9, 9, 10, 10, 20 };
    var storage: [deadlines.len]Session = undefined;
    var clients = std.ArrayList(Session).initBuffer(&storage);
    defer for (clients.items) |c| c.close(t.allocator);
    var peers: [deadlines.len]i32 = @splat(-1);
    defer for (peers) |fd| {
        if (fd >= 0) _ = linux.close(fd);
    };
    for (&peers, deadlines) |*peer, deadline| {
        var pair: [2]i32 = undefined;
        try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | flags, 0, &pair));
        peer.* = pair[1];
        server.addClient(epoll, &clients, pair[0], .listen);
        clients.items[clients.items.len - 1].deadline = deadline;
    }
    const writer = clients.items[1].fd;
    const reader = clients.items[3].fd;
    const live = clients.items[4].fd;
    clients.items[1].writing = true;
    try watch(epoll, writer, linux.EPOLL.CTL_MOD, linux.EPOLL.OUT);
    try t.expectEqual(1, linux.write(peers[3], "x", 1));
    var events: [2]linux.epoll_event = undefined;
    try t.expectEqual(2, linux.epoll_wait(epoll, &events, events.len, 0));
    try t.expectEqual(10, server.clientTimeout(&clients, 10));
    try t.expectEqual(3, clients.items.len);
    try t.expectEqual(writer, clients.items[0].fd);
    try t.expectEqual(reader, clients.items[1].fd);
    try t.expectEqual(live, clients.items[2].fd);
    var byte: u8 = undefined;
    for ([_]i32{ peers[0], peers[2] }) |fd| try t.expectEqual(0, linux.read(fd, @ptrCast(&byte), 1));
    clients.orderedRemove(0).close(t.allocator);
    try t.expectEqual(-1, server.clientTimeout(&clients, 20));
    try t.expectEqual(1, clients.items.len);
    try t.expectEqual(1, linux.epoll_wait(epoll, &events, events.len, 0));
    try t.expectEqual(reader, events[0].data.fd);

    // A partial length prefix cannot buy a new idle window.
    var request: Buffer = undefined;
    var reply: ReplyBuffers = .{};
    try t.expect(!try server.session(epoll, &clients.items[0], &request, &reply));
    try t.expectEqual(-1, server.clientTimeout(&clients, 20));
    try t.expectEqual(0, clients.items.len);
}

test "DNS TCP registration failure closes only the new client at capacity" {
    const t = std.testing;
    var server: Server = .{ .io = t.io, .gpa = t.allocator };
    const epoll = try descriptor(linux.epoll_create1(linux.EPOLL.CLOEXEC));
    defer _ = linux.close(epoll);
    var storage: [1]Session = undefined;
    var clients = std.ArrayList(Session).initBuffer(&storage);
    defer for (clients.items) |c| c.close(t.allocator);
    var pair: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | flags, 0, &pair));
    defer _ = linux.close(pair[1]);
    server.addClient(epoll, &clients, pair[0], .listen);
    var rejected: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | flags, 0, &rejected));
    defer _ = linux.close(rejected[1]);
    // Force EPOLL_CTL_ADD to fail with EEXIST.
    try watch(epoll, rejected[0], linux.EPOLL.CTL_ADD, linux.EPOLL.IN);
    server.addClient(epoll, &clients, rejected[0], .listen);
    var byte: u8 = undefined;
    try t.expectEqual(0, linux.read(rejected[1], @ptrCast(&byte), 1));
    try t.expectEqual(1, clients.items.len);
    try t.expectEqual(pair[0], clients.items[0].fd);
    try t.expectEqual(1, linux.write(pair[1], "x", 1));
    var events: [1]linux.epoll_event = undefined;
    try t.expectEqual(1, linux.epoll_wait(epoll, &events, 1, 0));
    try t.expectEqual(pair[0], events[0].data.fd);
}

test "backpressured DNS client resumes on EPOLLOUT after shared buffers are reused" {
    const t = std.testing;
    var handler: Handler = .{ .table = undefined, .rejected = &.{1} };
    var server: Server = .{ .gpa = t.allocator, .handler = &handler };
    const epoll = try descriptor(linux.epoll_create1(linux.EPOLL.CLOEXEC));
    defer _ = linux.close(epoll);
    var pair: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | flags, 0, &pair));
    defer _ = linux.close(pair[1]);
    var client: Session = .{ .fd = pair[0], .source = .listen, .deadline = 0 };
    defer client.close(t.allocator);
    try watch(epoll, client.fd, linux.EPOLL.CTL_ADD, linux.EPOLL.IN);
    var request: Buffer = @splat(0);
    var reply: ReplyBuffers = .{};
    while (true) {
        const n = linux.write(client.fd, &request, request.len);
        if (linux.errno(n) == .AGAIN) break;
        try errors.check(n);
    }
    const frame = "\x00\x11\x12\x34\x01\x00\x00\x01" ++ @as([7]u8, @splat(0)) ++ "\x00\x01\x00\x01";
    try t.expectEqual(frame.len, linux.write(pair[1], frame, frame.len));
    try t.expect(try server.session(epoll, &client, &request, &reply));
    try t.expect(client.writing);
    while (true) {
        const n = linux.read(pair[1], &request, request.len);
        if (linux.errno(n) == .AGAIN) break;
        try errors.check(n);
    }
    var event: [1]linux.epoll_event = undefined;
    try t.expectEqual(1, linux.epoll_wait(epoll, &event, 1, 0));
    try t.expect(event[0].events & linux.EPOLL.OUT != 0);
    try t.expect(try server.session(epoll, &client, &request, &reply));
    try t.expect(!client.writing);
    try t.expectEqual(frame.len, linux.read(pair[1], &reply.packet, reply.packet.len));
    try t.expectEqualSlices(u8, frame[0..4] ++ "\x81\x80" ++ frame[6..], reply.packet[0..frame.len]);
}

test "reject precedes cache; UDP truncates but restores the aged binding and TCP gets the full answer" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "dns",
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,direct"]}}
    );
    defer cfg.deinit();
    const controller: @import("../net/controller.zig") = undefined;
    var handler: Handler = .{
        .table = .{ .io = t.io, .gpa = t.allocator, .controller = &controller, .policy = &cfg.policy },
        .rejected = &.{1},
        .cache = .{ .io = t.io, .gpa = t.allocator, .capacity = 2 },
    };
    defer handler.deinit();
    var server: Server = .{ .io = t.io, .handler = &handler };
    const query = "\x12\x34\x01\x00\x00\x01" ++ @as([6]u8, @splat(0)) ++ "\x01a\x04test\x00\x00\x01\x00\x01";
    const txt = "\xff" ++ @as([255]u8, @splat('x'));
    const upstream = "\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x01" ++ query[12..] ++
        "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01" ++
        "\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x02\x00" ++ txt ++ txt;
    const q = try wire.query(query);
    var info: wire.CacheInfo = .{};
    const records = (try wire.parseResponse(arena.allocator(), &q, upstream, &info)).records;
    const stored = server.now() - 20_000;
    try handler.cache.?.put(&q, upstream, &info, records, stored);
    var msg = query.*;
    var scratch: Cache.Records = undefined;
    var buf: ReplyBuffers = .{ .records = &scratch };
    try t.expectEqualSlices(u8, upstream[0..6] ++ query[6..], try server.handle(.{ .transport = .tcp, .source = .listen }, &msg, &buf));
    try t.expectEqual(0, handler.table.bindings);

    handler.rejected = &.{};
    // An unchanged kernel projection needs no BPF writes.
    try handler.table.entries.put(t.allocator, records[0].address, .{ .projected = .{} });
    msg = query.*;
    try t.expectEqualSlices(u8, "\x12\x34\x83\x80" ++ query[4..], try server.handle(.datagram(.listen, true), &msg, &buf));
    const bucket = handler.table.entries.get(records[0].address).?;
    const expires = bucket.names.get("a.test").?.expires;
    try t.expectEqual(stored + 60_000, expires);
    msg = query.*;
    const full = try server.handle(.{ .transport = .tcp, .source = .listen }, &msg, &buf);
    try t.expectEqual(upstream.len, full.len);
    try t.expectEqual(0x81, full[2]);
    try t.expect(full[query.len + 9] <= 40 and full[query.len + 9] >= 39);

    // DO creates a separate cache entry but shares the same domain binding.
    const dnssec = query[0..11] ++ "\x01" ++ query[12..] ++ "\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00";
    const do = try wire.query(dnssec);
    _ = try handler.forwarded(&do, upstream, true);
    const newer = bucket.names.get("a.test").?.expires;
    try t.expect(newer > expires);
    msg = query.*;
    const old_hit = try server.handle(.{ .transport = .tcp, .source = .listen }, &msg, &buf);
    try t.expectEqual(upstream.len, old_hit.len);
    try t.expect(old_hit[query.len + 9] > 0 and old_hit[query.len + 9] <= 40);
    try t.expectEqual(newer, bucket.names.get("a.test").?.expires);
}

fn handle(self: *Server, client: Client, msg: []u8, reply: *ReplyBuffers) ![]u8 {
    const q = wire.query(msg) catch |err| {
        log.debug("{f} err={t}", .{ client, err });
        return err;
    };
    if (std.mem.findScalar(u16, self.handler.rejected, q.qtype) != null) {
        log.debug("{f} q={f} reject", .{ client, &q });
        return msg[0..wire.nodata(msg, &q)];
    }
    var upstream: Upstream = .{ .address = &self.upstream, .mode = self.transport orelse client.transport };
    return self.exchange(client, &q, msg, reply, &upstream) catch |err| {
        log.debug("{f} q={f} {f} err={t}", .{ client, &q, upstream, err });
        if (err == error.Stopped) return err;
        self.upstream_warning.log(self.now(), "upstream", err);
        return msg[0..wire.servfail(msg, &q)];
    };
}

fn exchange(self: *Server, client: Client, q: *const wire.Question, msg: []u8, reply: *ReplyBuffers, upstream: *Upstream) ![]u8 {
    const now_ms = self.now();
    const deadline = now_ms + timeout_ms;
    const cacheable = self.handler.cache != null and q.cacheable();
    const limit = client.replyLimit(q);
    if (cacheable) {
        if (self.handler.cache.?.get(q, msg, &reply.packet, reply.records.?, now_ms)) |hit| {
            self.handler.table.remember(q.name(), hit.records, hit.stored_at_ms, .cache) catch |err|
                self.handler.table.projection_warning.log(self.now(), "projection", err);
            log.debug("{f} q={f} cache{s}", .{ client, q, if (hit.packet.len > limit) " tc=1" else "" });
            if (hit.packet.len > limit) return msg[0..wire.truncatedValidated(msg, q, hit.packet, 0)];
            return hit.packet;
        }
    }
    while (true) {
        const response = try self.forward(upstream.mode, msg, &reply.packet, deadline);
        if (client.transport == .tcp and upstream.mode == .udp and try wire.isTruncated(q, response)) {
            if (log.enabled(.debug)) upstream.first = Answer.init(response, wire.validateReply(q, response) catch 0, limit);
            upstream.mode = .tcp;
            continue;
        }
        const ext = self.handler.forwarded(q, response, cacheable) catch |err| blk: {
            // An unusable route projection need not invalidate the DNS message.
            const rcode = try wire.validateReply(q, response);
            self.handler.table.projection_warning.log(self.now(), "projection", err);
            break :blk rcode;
        };
        if (log.enabled(.debug)) log.debug("{f} q={f} {f} {f}", .{ client, q, upstream, Answer.init(response, ext, limit) });
        if (response.len > limit) return msg[0..wire.truncatedValidated(msg, q, response, ext)];
        return response;
    }
}

fn forward(self: *Server, mode: Transport, msg: []const u8, reply: *Buffer, deadline: i64) ![]u8 {
    const fd = try socket(self.upstream, mode);
    defer _ = linux.close(fd);
    try network.markBypass(fd);
    const upstream: Channel = .{ .server = self, .fd = fd, .deadline = deadline };
    try upstream.connect(self.upstream);
    if (mode == .tcp) {
        try upstream.writeFrame(msg);
        return upstream.readFrame(reply);
    }
    // A connected datagram socket only receives from the configured peer.
    if (try upstream.send(msg, 0) != msg.len) return error.ShortWrite;
    while (true) {
        try upstream.wait(linux.POLL.IN);
        const n = linux.recvfrom(fd, reply, reply.len, linux.MSG.TRUNC, null, null);
        if (retry(n)) continue;
        try errors.check(n);
        if (n < header_len or n > reply.len) return error.InvalidLength;
        return reply[0..n];
    }
}

fn now(self: *Server) i64 {
    return Io.Clock.boot.now(self.io).toMilliseconds();
}

const Channel = struct {
    server: *Server,
    fd: i32,
    deadline: i64,

    fn wait(ch: Channel, events: i16) !void {
        var fds = [_]linux.pollfd{
            .{ .fd = ch.server.wake, .events = linux.POLL.IN },
            .{ .fd = ch.fd, .events = events },
        };
        while (true) {
            const remaining = ch.deadline - ch.server.now();
            if (remaining <= 0) return error.Timeout;
            const rc = linux.poll(&fds, fds.len, @intCast(remaining));
            if (linux.errno(rc) == .INTR) continue;
            try errors.check(rc);
            if (rc == 0) return error.Timeout;
            if (fds[0].revents != 0) return error.Stopped;
            return;
        }
    }

    fn connect(ch: Channel, address: IpAddress) !void {
        var addr: Io.Threaded.PosixAddress = undefined;
        const len = Io.Threaded.addressToPosix(&address, &addr);
        const rc = linux.connect(ch.fd, &addr.any, len);
        if (linux.errno(rc) != .INPROGRESS) return errors.check(rc);
        try ch.wait(linux.POLL.OUT);
        try network.checkConnect(ch.fd);
    }

    fn readFrame(ch: Channel, buffer: *Buffer) ![]u8 {
        var prefix: [2]u8 = undefined;
        try ch.readAll(&prefix);
        const len = std.mem.readInt(u16, &prefix, .big);
        if (len < header_len) return error.ShortMessage;
        try ch.readAll(buffer[0..len]);
        return buffer[0..len];
    }

    fn readAll(ch: Channel, bytes: []u8) !void {
        var rest = bytes;
        while (rest.len != 0) {
            try ch.wait(linux.POLL.IN);
            const n = linux.read(ch.fd, rest.ptr, rest.len);
            if (retry(n)) continue;
            try errors.check(n);
            if (n == 0) return error.EndOfStream;
            rest = rest[n..];
        }
    }

    fn writeFrame(ch: Channel, msg: []const u8) !void {
        var prefix: [2]u8 = undefined;
        std.mem.writeInt(u16, &prefix, @intCast(msg.len), .big);
        var pos: usize = 0;
        while (pos < prefix.len) pos += try ch.send(prefix[pos..], linux.MSG.MORE);
        pos = 0;
        while (pos < msg.len) pos += try ch.send(msg[pos..], 0);
    }

    fn send(ch: Channel, bytes: []const u8, extra: u32) !usize {
        while (true) {
            try ch.wait(linux.POLL.OUT);
            const n = linux.sendto(ch.fd, bytes.ptr, bytes.len, linux.MSG.NOSIGNAL | extra, null, 0);
            if (retry(n)) continue;
            try errors.check(n);
            if (n == 0) return error.ShortWrite;
            return n;
        }
    }
};
