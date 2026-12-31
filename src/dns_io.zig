const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const config = @import("config.zig");
const Handler = @import("dns.zig").Handler;
const wire = @import("dns_wire.zig");
const network = @import("network.zig");
const errors = @import("errors.zig");
const Server = @This();
const Transport = enum { udp, tcp };
const Client = union(Transport) { udp: usize, tcp };
const flags = linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
// Reserve at most 32 MiB of stacks, including two 64 KiB DNS buffers per worker.
const stack_size = 1024 * 1024;
const max_workers = 32 * 1024 * 1024 / stack_size;
// At most one incomplete frame per client, allocated only on backpressure.
const max_clients = 2 * 1024 * 1024 / @sizeOf(Buffer);
// Linux resolv.conf's default retry interval; RFC 7766 §6.2.3 advises
// a few seconds of idle time, not a fresh timeout for each TCP segment.
const timeout_ms = 5 * std.time.ms_per_s;
const header_len = 12;
const Buffer = [std.math.maxInt(u16)]u8;

io: Io = undefined,
gpa: std.mem.Allocator = undefined,
handler: *Handler = undefined,
upstream: IpAddress = undefined,
transport: ?Transport = null,
wake: i32 = -1,
listeners: std.ArrayList(struct { fd: i32, transport: Transport }) = .empty,
threads: [max_workers]std.Thread = undefined,
count: usize = 0,
system_warning: errors.Warning = .{},
epoll_warning: errors.Warning = .{},
upstream_warning: errors.Warning = .{},
projection_warning: errors.Warning = .{},

pub fn init(io: Io, gpa: std.mem.Allocator, settings: *const config.Settings) !Server {
    const dns = settings.dns orelse return .{};
    const upstream = try config.DnsEndpoint.parse(dns.upstream, .upstream);
    return .{
        .io = io,
        .gpa = gpa,
        .upstream = try resolve(io, upstream.address),
        .transport = switch (upstream.transport) {
            .udp => .udp,
            .tcp => .tcp,
            .@"tcp+udp" => null,
        },
    };
}

pub fn start(self: *Server, settings: *const config.Settings, handler: *Handler) !void {
    const dns = settings.dns.?;
    self.handler = handler;
    self.wake = try descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    errdefer self.stop();
    for (dns.listen) |spec| {
        const endpoint = try config.DnsEndpoint.parse(spec, .listen);
        const address = try IpAddress.parseLiteral(endpoint.address);
        if (endpoint.transport != .tcp) try self.listen(address, .udp);
        if (endpoint.transport != .udp) try self.listen(address, .tcp);
    }
    // Leave half of RLIMIT_NOFILE to the rest of the process. Each worker
    // needs an epoll fd, an upstream socket and space for accepted clients.
    const budget = (try std.posix.getrlimit(.NOFILE)).cur / 2 -| (self.listeners.items.len + 1);
    const workers = @min(try std.Thread.getCpuCount(), max_workers / 2, budget / (2 * 3));
    if (workers == 0) return error.EMFILE;
    const clients = @min(max_clients, budget / (2 * workers) - 2);
    for ([_]Transport{ .udp, .tcp }) |transport| {
        for (self.listeners.items) |listener| {
            if (listener.transport == transport) break;
        } else continue;
        for (0..workers) |_| try self.spawn(transport, clients);
    }
}

pub fn failureFd(self: *const Server) i32 {
    return self.wake;
}

fn signal(self: *Server) void {
    // Leave eventfd readable until every epoll and socket waiter has exited.
    const one = std.mem.asBytes(&@as(u64, 1));
    while (linux.errno(linux.write(self.wake, one, one.len)) == .INTR) {}
}

pub fn stop(self: *Server) void {
    if (self.wake < 0) return;
    self.signal();
    for (self.threads[0..self.count]) |thread| thread.join();
    for (self.listeners.items) |listener| _ = linux.close(listener.fd);
    self.listeners.deinit(self.gpa);
    _ = linux.close(self.wake);
    self.* = .{};
}

fn resolve(io: Io, address: []const u8) !IpAddress {
    if (IpAddress.parseLiteral(address)) |ip| return ip else |_| {}
    const parts = std.mem.cutScalarLast(u8, address, ':').?;
    const host = try Io.net.HostName.init(parts[0]);
    const port = try std.fmt.parseInt(u16, parts[1], 10);
    var results: [16]Io.net.HostName.LookupResult = undefined;
    var queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&results);
    var lookup = try io.concurrent(Io.net.HostName.lookup, .{ host, io, &queue, .{ .port = port } });
    defer lookup.cancel(io) catch {};
    while (queue.getOne(io)) |result| {
        if (result == .address) return result.address;
    } else |err| switch (err) {
        error.Closed => {
            try lookup.await(io);
            return error.NoAddressReturned;
        },
        else => return err,
    }
}

fn descriptor(rc: usize) !i32 {
    try errors.check(rc);
    return @intCast(rc);
}

fn socket(address: IpAddress, transport: Transport) !i32 {
    const kind: u32 = if (transport == .tcp) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    return descriptor(linux.socket(Io.Threaded.posixAddressFamily(&address), kind | flags, 0));
}

fn listen(self: *Server, address: IpAddress, transport: Transport) !void {
    const fd = try socket(address, transport);
    errdefer _ = linux.close(fd);
    const yes = std.mem.asBytes(&@as(i32, 1));
    if (address == .ip6) try std.posix.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.V6ONLY, yes);
    if (transport == .tcp) try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, yes);
    var addr: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&address, &addr);
    try errors.check(linux.bind(fd, &addr.any, len));
    if (transport == .tcp) try errors.check(linux.listen(fd, std.math.maxInt(i32)));
    try self.listeners.append(self.gpa, .{ .fd = fd, .transport = transport });
}

fn watch(epoll: i32, fd: i32, op: u32, events: u32) !void {
    var event: linux.epoll_event = .{ .events = events, .data = .{ .fd = fd } };
    try errors.check(linux.epoll_ctl(epoll, op, fd, &event));
}

fn spawn(self: *Server, transport: Transport, clients: usize) !void {
    const epoll = try descriptor(linux.epoll_create1(linux.EPOLL.CLOEXEC));
    errdefer _ = linux.close(epoll);
    try watch(epoll, self.wake, linux.EPOLL.CTL_ADD, linux.EPOLL.IN);
    for (self.listeners.items) |listener| {
        if (listener.transport == transport) try watch(epoll, listener.fd, linux.EPOLL.CTL_ADD, linux.EPOLL.IN | linux.EPOLL.EXCLUSIVE);
    }
    self.threads[self.count] = try std.Thread.spawn(.{ .stack_size = stack_size }, run, .{ self, epoll, transport, clients });
    self.count += 1;
}

fn run(self: *Server, epoll: i32, transport: Transport, capacity: usize) void {
    defer _ = linux.close(epoll);
    self.serve(epoll, transport, capacity) catch |err| {
        self.signal();
        self.epoll_warning.log(self.now(), "DNS epoll", err);
    };
}

fn serve(self: *Server, epoll: i32, transport: Transport, capacity: usize) !void {
    var request: Buffer = undefined;
    var reply: Buffer = undefined;
    var storage: [max_clients]Session = undefined;
    var clients = std.ArrayList(Session).initBuffer(storage[0..capacity]);
    defer for (clients.items) |client| client.close(self.gpa);
    while (true) {
        const time = self.now();
        var expired: usize = 0;
        for (clients.items) |client| {
            if (client.deadline > time) break;
            client.close(self.gpa);
            expired += 1;
        }
        if (expired != 0) clients.replaceRangeAssumeCapacity(0, expired, &.{});
        const timeout: i32 = if (clients.items.len == 0) -1 else @intCast(clients.items[0].deadline - time);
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
            errdefer _ = linux.close(accepted);
            try watch(epoll, accepted, linux.EPOLL.CTL_ADD, linux.EPOLL.IN);
            if (clients.items.len == capacity) clients.orderedRemove(0).close(self.gpa);
            clients.appendAssumeCapacity(.{ .fd = accepted, .deadline = self.now() + timeout_ms });
        }
    }
}

fn clientError(self: *Server, err: anyerror) void {
    switch (err) {
        error.EAGAIN, error.EINTR, error.Stopped => {},
        error.ECONNRESET, error.ECONNABORTED, error.EPIPE, error.EndOfStream, error.Timeout => {},
        error.InvalidDns, error.ShortMessage => {},
        else => self.system_warning.log(self.now(), "DNS client I/O", err),
    }
}

fn datagram(self: *Server, fd: i32, request: *Buffer, reply: *Buffer) !void {
    var peer: Io.Threaded.PosixAddress = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(peer));
    const n = linux.recvfrom(fd, request, request.len, linux.MSG.TRUNC, &peer.any, &len);
    try errors.check(n);
    if (n > request.len or len > @sizeOf(@TypeOf(peer))) return;
    // EDNS can advertise more than fits in a single IP datagram.
    const payload: usize = if (peer.any.family == linux.AF.INET) 65535 - 20 - 8 else 65535 - 8;
    const response = try self.handle(.{ .udp = payload }, request[0..n], reply);
    const channel: Channel = .{ .server = self, .fd = fd, .deadline = self.now() + timeout_ms };
    while (true) {
        const sent = linux.sendto(fd, response.ptr, response.len, 0, &peer.any, len);
        if (!retry(sent)) return errors.check(sent);
        try channel.wait(linux.POLL.OUT);
    }
}

fn retry(rc: usize) bool {
    return switch (linux.errno(rc)) {
        .AGAIN, .INTR => true,
        else => false,
    };
}

const Session = struct {
    fd: i32,
    deadline: i64,
    prefix: [2]u8 = undefined,
    offset: usize = 0,
    pending: []u8 = &.{},
    writing: bool = false,

    fn close(self: Session, gpa: std.mem.Allocator) void {
        gpa.free(self.pending);
        _ = linux.close(self.fd);
    }

    fn transfer(self: *Session, data: []u8) !bool {
        while (true) {
            const prefix = self.offset < 2;
            const rest = if (prefix) self.prefix[self.offset..] else blk: {
                const len = std.mem.readInt(u16, &self.prefix, .big);
                if (len < header_len) return error.ShortMessage;
                if (self.offset == 2 + @as(usize, len)) return true;
                break :blk data[self.offset - 2 .. len];
            };
            const n = if (self.writing)
                linux.sendto(self.fd, rest.ptr, rest.len, linux.MSG.NOSIGNAL | (if (prefix) @as(u32, linux.MSG.MORE) else 0), null, 0)
            else
                linux.read(self.fd, rest.ptr, rest.len);
            if (retry(n)) return false;
            try errors.check(n);
            if (n == 0) return error.EndOfStream;
            self.offset += n;
        }
    }
};

fn session(self: *Server, epoll: i32, client: *Session, request: *Buffer, reply: *Buffer) !bool {
    const fd = client.fd;
    if (client.writing) {
        if (!try client.transfer(client.pending)) return false;
        try watch(epoll, fd, linux.EPOLL.CTL_MOD, linux.EPOLL.IN);
    } else {
        const data = if (client.pending.len != 0) client.pending else request[0..];
        if (!try client.transfer(data)) {
            if (client.offset > 2 and client.pending.len == 0) {
                client.pending = try self.gpa.alloc(u8, std.mem.readInt(u16, &client.prefix, .big));
                const n = client.offset - 2;
                @memcpy(client.pending[0..n], data[0..n]);
            }
            return false;
        }
        const response = try self.handle(.tcp, data[0 .. client.offset - 2], reply);
        client.offset = 0;
        client.writing = true;
        std.mem.writeInt(u16, &client.prefix, @intCast(response.len), .big);
        if (!try client.transfer(response)) {
            try watch(epoll, fd, linux.EPOLL.CTL_MOD, linux.EPOLL.OUT);
            const saved = try self.gpa.dupe(u8, response);
            self.gpa.free(client.pending);
            client.pending = saved;
            return true;
        }
    }
    self.gpa.free(client.pending);
    client.* = .{ .fd = fd, .deadline = client.deadline };
    return true;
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
    var client: Session = .{ .fd = pair[0], .deadline = 0 };
    defer client.close(t.allocator);
    try watch(epoll, client.fd, linux.EPOLL.CTL_ADD, linux.EPOLL.IN);
    var request: Buffer = @splat(0);
    var reply: Buffer = undefined;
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
    try t.expectEqual(frame.len, linux.read(pair[1], &reply, reply.len));
    try t.expectEqualSlices(u8, frame[0..4] ++ "\x81\x80" ++ frame[6..], reply[0..frame.len]);
}

fn handle(self: *Server, client: Client, msg: []u8, reply: *Buffer) ![]u8 {
    const q = try wire.query(msg);
    if (std.mem.findScalar(u16, self.handler.rejected, q.qtype) != null) return msg[0..wire.nodata(msg, &q)];
    return self.exchange(client, &q, msg, reply) catch |err| {
        if (err == error.Stopped) return err;
        self.upstream_warning.log(self.now(), "DNS upstream", err);
        return msg[0..wire.servfail(msg, &q)];
    };
}

fn exchange(self: *Server, client: Client, q: *const wire.Question, msg: []u8, reply: *Buffer) ![]u8 {
    var mode: Transport = self.transport orelse std.meta.activeTag(client);
    const deadline = self.now() + timeout_ms;
    while (true) {
        const response = try self.forward(mode, msg, reply, deadline);
        if (client == .udp and response.len > @min(q.udpLimit(), client.udp))
            return msg[0..wire.truncated(msg, q, response)];
        self.handler.answer(q, response) catch |err| {
            // An unusable route projection need not invalidate the DNS message.
            _ = try wire.validateReply(q, response);
            self.projection_warning.log(self.now(), "DNS projection", err);
        };
        if (client != .tcp or mode != .udp or response[2] & 0x02 == 0) return response;
        mode = .tcp;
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
        var code: i32 = undefined;
        var size: linux.socklen_t = @sizeOf(i32);
        try errors.check(linux.getsockopt(ch.fd, linux.SOL.SOCKET, linux.SO.ERROR, std.mem.asBytes(&code), &size));
        if (code != 0) return errors.fromErrno(@fromBackingInt(@intCast(code)));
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
