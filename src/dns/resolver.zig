const std = @import("std");
const log = @import("../log.zig").scoped(.dns);
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Allocator = std.mem.Allocator;
const linux = std.os.linux;
const network = @import("../net/network.zig");
const wire = @import("wire.zig");
const transparent = @import("../net/transparent.zig");
const errors = @import("../errors.zig");
const Datagram = [std.math.maxInt(u16)]u8;

// During reload the old WAN hooks are live. Use the relay's marked DNS
// transport rather than letting the system resolver route through the proxy.
pub fn resolve(io: Io, gpa: Allocator, address: []const u8, conf: anyerror!Io.net.HostName.ResolvConf, cancel: i32) !IpAddress {
    if (IpAddress.parseLiteral(address)) |literal| return literal else |_| {}
    const host, const port = std.mem.cutScalarLast(u8, address, ':') orelse return error.InvalidEndpoint;
    return resolveUntil(io, gpa, host, try std.fmt.parseInt(u16, port, 10), conf, std.math.maxInt(i64), cancel);
}

pub fn resolveUntil(io: Io, gpa: Allocator, host: []const u8, port: u16, conf: anyerror!Io.net.HostName.ResolvConf, deadline: i64, cancel: i32) !IpAddress {
    if (IpAddress.parse(host, port)) |literal| return literal else |_| {}
    const ip = resolveHost(io, gpa, host, port, conf, deadline, cancel) catch |err| return resolveError(host, err);
    log.debug("resolve host={f} -> {f}", .{ std.zig.fmtString(host), ip });
    return ip;
}

fn resolveError(host: []const u8, err: anytype) @TypeOf(err) {
    log.debug("resolve host={f} err={t}", .{ std.zig.fmtString(host), err });
    return err;
}

fn resolveHost(io: Io, gpa: Allocator, host: []const u8, port: u16, conf: anyerror!Io.net.HostName.ResolvConf, deadline: i64, cancel: i32) !IpAddress {
    try Io.net.HostName.validate(host);
    if (cancel >= 0) {
        var stop = [_]linux.pollfd{.{ .fd = cancel, .events = linux.POLL.IN }};
        if (try std.posix.poll(&stop, 0) != 0) return error.Canceled;
    }
    if (try hosts(io, gpa, host, port)) |ip| return ip;
    const rc = try conf;
    if (!std.mem.endsWith(u8, host, ".") and std.mem.countScalar(u8, host, '.') < rc.ndots) {
        var domains = std.mem.tokenizeAny(u8, rc.search_buffer[0..rc.search_len], " \t");
        while (domains.next()) |suffix| {
            var buf: [Io.net.HostName.max_len]u8 = undefined;
            const name = std.mem.print(&buf, "{s}.{s}", .{ host, suffix }) catch continue;
            Io.net.HostName.validate(name) catch continue;
            return query(io, gpa, &rc, name, port, deadline, cancel) catch |err| switch (err) {
                error.NameNotFound, error.NoAddressReturned => continue,
                else => return err,
            };
        }
    }
    return query(io, gpa, &rc, host, port, deadline, cancel);
}

fn hosts(io: Io, gpa: Allocator, host: []const u8, port: u16) !?IpAddress {
    const data = Io.Dir.cwd().readFileAlloc(io, "/etc/hosts", gpa, .unlimited) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer gpa.free(data);
    var matched = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, if (std.mem.cutScalar(u8, line, '#')) |pair| pair[0] else line, " \t\r");
        const ip = fields.next() orelse continue;
        while (fields.next()) |alias| {
            if (!std.ascii.eqlIgnoreCase(alias, std.mem.cutSuffix(u8, host, ".") orelse host)) continue;
            const candidate = IpAddress.parse(ip, port) catch continue;
            matched = true;
            if (try routed(candidate)) return candidate;
            break;
        }
    }
    if (matched) return error.NoAddressReturned;
    return null;
}

// A marked UDP connect asks the kernel for a route without sending traffic.
fn routed(ip: IpAddress) !bool {
    const fd = network.connect(ip, linux.SOCK.DGRAM) catch |err| switch (err) {
        error.ENETUNREACH, error.EHOSTUNREACH, error.EADDRNOTAVAIL, error.EAFNOSUPPORT, error.EACCES, error.EINVAL => return false,
        else => return err,
    };
    _ = linux.close(fd);
    return true;
}

const DnsRecord = Io.net.HostName.DnsRecord;
const Request = [12 + 255 + 4]u8;

fn request(io: Io, host: []const u8, kind: DnsRecord, buf: *Request) []u8 {
    buf.* = @splat(0);
    io.random(buf[0..2]);
    buf[2] = 1;
    buf[5] = 1;
    var pos: usize = 12;
    var labels = std.mem.splitScalar(u8, std.mem.cutSuffix(u8, host, ".") orelse host, '.');
    while (labels.next()) |label| {
        buf[pos] = @intCast(label.len);
        pos += 1;
        @memcpy(buf[pos..][0..label.len], label);
        pos += label.len;
    }
    const msg = buf[0 .. pos + 5];
    buf[pos + 2] = @backingInt(kind);
    buf[pos + 4] = 1;
    return msg;
}

fn send(fd: i32, msg: []const u8) !void {
    const vec = [_]std.posix.iovec_const{.{ .base = msg.ptr, .len = msg.len }};
    const header: linux.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &vec,
        .iovlen = vec.len,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    try network.sendDatagram(fd, &header, msg.len);
}

fn answer(gpa: Allocator, q: *const wire.Question, reply: []const u8, port: u16, comptime mode: enum { relay, bootstrap }) !IpAddress {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    if (try wire.isTruncated(q, reply)) return error.TruncatedDnsReply;
    const records = try wire.response(arena.allocator(), q, reply);
    switch (reply[3] & 15) {
        0 => {},
        3 => return error.NameNotFound,
        else => return error.DnsQueryFailed,
    }
    var best: ?*const wire.Record = null;
    for (records) |*record| {
        const a = record.address;
        if ((a.version == 4) != (q.qtype == @backingInt(DnsRecord.A))) continue;
        if (best) |prev| {
            if (!std.mem.lessThan(u8, &a.ip.bytes, &prev.address.ip.bytes)) continue;
        }
        const ip = transparent.endpoint(a.ip, a.version, std.mem.nativeToBig(u16, port));
        if (mode == .relay) return ip;
        if (try routed(ip)) best = record;
    }
    const a = (best orelse return error.NoAddressReturned).address;
    return transparent.endpoint(a.ip, a.version, std.mem.nativeToBig(u16, port));
}

// One poll slot per question: a slow TCP retry must not stall another family or server.
const Probe = struct {
    server: IpAddress,
    buf: Request = undefined,
    q: wire.Question = undefined,
    tcp: ?struct { frame: @import("io.zig").Frame = .{}, pending: []u8 } = null,

    fn start(self: *Probe, io: Io, host: []const u8, kind: DnsRecord) !i32 {
        const msg = request(io, host, kind, &self.buf);
        self.q = try wire.query(msg);
        const fd = try network.connect(self.server, linux.SOCK.DGRAM);
        errdefer _ = linux.close(fd);
        try send(fd, msg);
        return fd;
    }

    fn advance(self: *Probe, gpa: Allocator, item: *linux.pollfd, packet: *Datagram, port: u16) !?IpAddress {
        const reply = if (self.tcp) |*tcp| blk: {
            if (item.events == linux.POLL.OUT) {
                if (tcp.frame.offset == 0) try network.checkConnect(item.fd);
                if (!try tcp.frame.transfer(item.fd, self.buf[0..self.q.end], .write)) return null;
                tcp.frame = .{};
                item.events = linux.POLL.IN;
            }
            if (!try tcp.frame.transfer(item.fd, tcp.pending, .read)) return null;
            break :blk tcp.pending[0 .. tcp.frame.offset - 2];
        } else blk: {
            const n = linux.read(item.fd, packet, packet.len);
            if (network.retry(n)) return null;
            try errors.check(n);
            if (n < 12 or std.mem.readInt(u16, packet[0..2], .big) != self.q.id) return null;
            break :blk packet[0..n];
        };
        return answer(gpa, &self.q, reply, port, .bootstrap) catch |err| {
            if (err != error.TruncatedDnsReply or self.tcp != null) return err;
            const fd = try network.connect(self.server, linux.SOCK.STREAM);
            errdefer _ = linux.close(fd);
            self.tcp = .{ .pending = try gpa.alloc(u8, packet.len) };
            _ = linux.close(item.fd);
            item.* = .{ .fd = fd, .events = linux.POLL.OUT };
            return null;
        };
    }
};

fn pollUntil(io: Io, pollers: []linux.pollfd, deadline: i64) !bool {
    while (true) {
        const remaining = deadline - Io.Clock.boot.now(io).toMilliseconds();
        if (remaining <= 0) return false;
        const rc = linux.poll(pollers.ptr, pollers.len, @intCast(@min(remaining, std.math.maxInt(i32))));
        if (linux.errno(rc) == .INTR) continue;
        try errors.check(rc);
        if (pollers[0].revents != 0) return error.Canceled;
        if (rc != 0) return true;
    }
}

fn query(io: Io, gpa: Allocator, rc: *const Io.net.HostName.ResolvConf, host: []const u8, port: u16, until: i64, cancel: i32) !IpAddress {
    const max = 2 * Io.net.HostName.ResolvConf.max_nameservers;
    var failure: anyerror = error.NoNameServer;
    for (0..rc.attempts) |_| {
        const now = Io.Clock.boot.now(io).toMilliseconds();
        if (now >= until) return error.ETIMEDOUT;
        var deadline = @min(until, now + @as(i64, rc.timeout_seconds) * std.time.ms_per_s);
        var pollers: [max + 1]linux.pollfd = @splat(.{ .fd = -1, .events = linux.POLL.IN });
        pollers[0].fd = cancel;
        const fds = pollers[1..];
        var probes: [max]Probe = undefined;
        var count: usize = 0;
        defer for (fds[0..count], probes[0..count]) |item, probe| {
            if (item.fd >= 0) _ = linux.close(item.fd);
            if (probe.tcp) |tcp| gpa.free(tcp.pending);
        };
        // Prefer routed A, then AAAA, breaking ties by configured server order.
        for ([_]DnsRecord{ .A, .AAAA }) |kind| {
            for (rc.nameservers()) |server| {
                probes[count] = .{ .server = server };
                fds[count].fd = probes[count].start(io, host, kind) catch |err| {
                    failure = err;
                    continue;
                };
                count += 1;
            }
        }
        var best: ?IpAddress = null;
        var first: usize = 0;
        var end = count;
        var negative = [2]bool{ false, false };
        var not_found = false;
        while (first < end) {
            if (fds[first].fd < 0) {
                first += 1;
                continue;
            }
            if (!try pollUntil(io, pollers[0 .. end + 1], deadline)) {
                failure = error.ETIMEDOUT;
                break;
            }
            const active = fds[first..end];
            var packet: Datagram = undefined;
            for (active, probes[first..end], first..) |*item, *probe, i| {
                if (item.revents == 0) continue;
                const ip = probe.advance(gpa, item, &packet, port) catch |err| {
                    switch (err) {
                        error.OutOfMemory => return err,
                        error.NameNotFound, error.NoAddressReturned => {
                            negative[@intFromBool(probe.q.qtype == @backingInt(DnsRecord.AAAA))] = true;
                            if (err == error.NameNotFound) not_found = true;
                        },
                        else => failure = err,
                    }
                    _ = linux.close(item.fd);
                    item.fd = -1;
                    continue;
                };
                best = ip orelse continue;
                // Give preferred probes a short head start without waiting out a silent server.
                deadline = @min(deadline, Io.Clock.boot.now(io).toMilliseconds() + 200);
                end = i;
                break;
            }
        }
        if (best) |ip| return ip;
        if (negative[0] and negative[1]) return if (not_found) error.NameNotFound else error.NoAddressReturned;
    }
    return failure;
}

pub const Lookup = struct {
    name: [Io.net.HostName.max_len]u8 = undefined,
    len: u8,
    port: u16,
    deadline: i64,
    next: usize = 0,
    question: wire.Question = undefined,
    pending: [2]bool = .{ true, true },
    failure: ?anyerror = null,

    pub fn init(host: []const u8, port: u16, deadline: i64) !Lookup {
        try Io.net.HostName.validate(host);
        var lookup: Lookup = .{ .len = @intCast(host.len), .port = port, .deadline = deadline };
        @memcpy(lookup.name[0..host.len], host);
        return lookup;
    }

    pub fn start(self: *Lookup, io: Io, fd: i32) !void {
        const host = self.name[0..self.len];
        var buf: Request = undefined;
        const msg = request(io, host, .A, &buf);
        self.question = wire.query(msg) catch |err| return resolveError(host, err);
        send(fd, msg) catch |err| return resolveError(host, err);
        buf[1] ^= 1;
        msg[msg.len - 3] = @backingInt(DnsRecord.AAAA);
        send(fd, msg) catch |err| return resolveError(host, err);
        self.pending = .{ true, true };
        self.failure = null;
    }

    pub fn finish(self: *Lookup, gpa: Allocator, fd: i32, packet: *Datagram) !?IpAddress {
        const host = self.name[0..self.len];
        const n = linux.read(fd, packet, packet.len);
        if (network.retry(n)) return null;
        errors.check(n) catch |err| return resolveError(host, err);
        if (n < 12) return null;
        var q = self.question;
        const family = std.mem.readInt(u16, packet[0..2], .big) ^ q.id;
        if (family > 1 or !self.pending[family]) return null;
        if (family == 1) {
            q.id ^= 1;
            q.qtype = @backingInt(DnsRecord.AAAA);
        }
        const ip = answer(gpa, &q, packet[0..n], self.port, .relay) catch |err| {
            switch (err) {
                error.NoAddressReturned => {},
                error.TruncatedDnsReply, error.NameNotFound, error.DnsQueryFailed => self.failure = err,
                else => return resolveError(host, err),
            }
            self.pending[family] = false;
            if (self.pending[0] or self.pending[1]) return null;
            return resolveError(host, self.failure orelse error.NoAddressReturned);
        };
        log.debug("resolve host={f} -> {f}", .{ std.zig.fmtString(host), ip });
        return ip;
    }
};

test "DNS poll honors the deadline and prioritizes cancellation over ready probes" {
    const t = std.testing;
    const stop = try network.descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    defer _ = linux.close(stop);
    var pollers = [_]linux.pollfd{
        .{ .fd = stop, .events = linux.POLL.IN },
        .{ .fd = stop, .events = linux.POLL.OUT },
    };
    try t.expect(!try pollUntil(t.io, &pollers, 0));
    const deadline = Io.Clock.boot.now(t.io).toMilliseconds() + 2000;
    try t.expect(try pollUntil(t.io, &pollers, deadline));
    network.signal(stop);
    try t.expectError(error.Canceled, pollUntil(t.io, &pollers, deadline));
}

test "TC precedes partial records but never bypasses question validation" {
    const t = std.testing;
    const msg = "\x12\x34\x01\x00\x00\x01" ++ @as([6]u8, @splat(0)) ++ "\x01a\x04test\x00\x00\x01\x00\x01";
    const q = try wire.query(msg);
    var packet = (msg ++ "\xc0").*;
    packet[2] = 0x83;
    packet[7] = 1;
    try t.expectError(error.TruncatedDnsReply, answer(t.allocator, &q, &packet, 53, .bootstrap));
    packet[13] = 'b';
    try t.expectError(error.InvalidDns, answer(t.allocator, &q, &packet, 53, .bootstrap));
    packet[13] = 'a';
    packet[0] ^= 1;
    try t.expectError(error.InvalidDns, answer(t.allocator, &q, &packet, 53, .bootstrap));
}

test "UDP relay name resolves from matching A or AAAA reply without blocking for the other family" {
    const t = std.testing;
    for ([_]IpAddress{ .{ .ip4 = .loopback(1081) }, .{ .ip6 = .loopback(1081) } }) |relay| {
        var fds: [2]i32 = undefined;
        try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &fds));
        defer for (fds) |fd| {
            _ = linux.close(fd);
        };
        var lookup = try Lookup.init("Relay.test.", 1081, std.math.maxInt(i64));
        try lookup.start(t.io, fds[0]);
        var buf: Datagram = undefined;
        try t.expect(try lookup.finish(t.allocator, fds[0], &buf) == null);
        for ([_]u8{ 1, 28 }) |kind| {
            const n = linux.read(fds[1], &buf, buf.len);
            try errors.check(n);
            const q = try wire.query(buf[0..n]);
            try t.expectEqualStrings("relay.test", q.name());
            try t.expectEqual(kind, q.qtype);
            if ((kind == 1) != (relay == .ip4)) continue;
            const ip: []const u8 = switch (relay) {
                inline else => |*addr| &addr.bytes,
            };
            buf[2] = 0x81;
            buf[7] = 1;
            buf[n..][0..12].* = .{ 0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 60, 0, @intCast(ip.len) };
            @memcpy(buf[n + 12 ..][0..ip.len], ip);
            try errors.check(linux.write(fds[1], &buf, n + 12 + ip.len));
        }
        try t.expectEqualDeep(relay, (try lookup.finish(t.allocator, fds[0], &buf)).?);
    }
}

test "UDP relay waits for distinct replies and stops immediately on two negative answers" {
    const t = std.testing;
    var fds: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &fds));
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    var buf: Datagram = undefined;
    var packet: [512]u8 = undefined;
    var lookup = try Lookup.init("relay.test", 1081, std.math.maxInt(i64));
    for ([_]u16{ 0x8180, 0x8183, 0x8380, 0x8182 }, [_]anyerror{ error.NoAddressReturned, error.NameNotFound, error.TruncatedDnsReply, error.DnsQueryFailed }) |status, failure| {
        try lookup.start(t.io, fds[0]);
        for (0..2) |i| {
            const n = linux.read(fds[1], &packet, packet.len);
            try errors.check(n);
            std.mem.writeInt(u16, packet[2..4], status, .big);
            try errors.check(linux.write(fds[1], &packet, n));
            if (i == 0) {
                try t.expect(try lookup.finish(t.allocator, fds[0], &buf) == null);
                try errors.check(linux.write(fds[1], &packet, n));
                try t.expect(try lookup.finish(t.allocator, fds[0], &buf) == null);
            } else try t.expectError(failure, lookup.finish(t.allocator, fds[0], &buf));
        }
    }
}
