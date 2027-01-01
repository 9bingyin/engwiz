const std = @import("std");
const engwiz = @import("engwiz");
const linux = std.os.linux;
const t = std.testing;
const it = @import("support.zig");
const check = engwiz.errors.check;
const be = std.mem.nativeToBig;

pub fn addr(ip: u32, port: u16) linux.sockaddr.in {
    return .{ .addr = be(u32, ip), .port = be(u16, port) };
}

pub const Stream = struct {
    client: i32,
    server: i32,

    pub fn direct(to: linux.sockaddr.in, listener: i32) !Stream {
        const client = try it.dial(to, linux.SOCK.STREAM);
        errdefer _ = linux.close(client);
        return .{ .client = client, .server = try it.accept(listener) };
    }

    pub fn proxy(to: linux.sockaddr.in, socks: it.Socks, comptime domain: ?[]const u8, payload: []const u8) !Stream {
        const client = try it.dial(to, linux.SOCK.STREAM);
        errdefer _ = linux.close(client);
        try it.writeBytes(client, payload);
        const host = if (domain) |name|
            [_]u8{ 3, name.len } ++ name[0..name.len].*
        else
            [_]u8{1} ++ @as([4]u8, @bitCast(to.addr));
        const target = host ++ @as([2]u8, @bitCast(to.port));
        const server = try socks.handshake(&target);
        errdefer _ = linux.close(server);
        try it.expectBytes(server, payload);
        return .{ .client = client, .server = server };
    }

    pub fn exchange(self: Stream) !void {
        try it.writeBytes(self.client, "ping");
        try it.expectBytes(self.server, "ping");
        try it.writeBytes(self.server, "pong");
        try it.expectBytes(self.client, "pong");
    }

    pub fn close(self: Stream) void {
        _ = linux.close(self.client);
        _ = linux.close(self.server);
    }
};

pub fn notifySocket(comptime path: []const u8) !i32 {
    var socket: linux.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(socket.path[0..path.len], path);
    return it.bound(socket, linux.SOCK.DGRAM);
}

pub fn launch(init: std.process.Init, file: []const u8, socket_path: []const u8) !std.process.Child {
    return launchWith(init, socket_path, &.{ "/bin/engwiz", "-c", file }, .inherit);
}

pub fn launchWith(init: std.process.Init, socket_path: []const u8, argv: []const []const u8, stderr: std.process.SpawnOptions.StdIo) !std.process.Child {
    var env = try init.environ_map.clone(init.gpa);
    defer env.deinit();
    try env.put("NOTIFY_SOCKET", socket_path);
    return std.process.spawn(init.io, .{ .argv = argv, .stderr = stderr, .environ_map = &env });
}

pub fn micros() !i64 {
    var now: linux.timespec = undefined;
    try check(linux.clock_gettime(.MONOTONIC, &now));
    return now.sec * std.time.us_per_s + @divTrunc(now.nsec, std.time.ns_per_us);
}

pub const Daemon = struct {
    io: std.Io,
    pid: linux.pid_t,
    fd: i32,
    config: []const u8,

    fn message(self: Daemon, buf: []u8) ![]const u8 {
        var fds = [_]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN }};
        if (try std.posix.poll(&fds, 10000) == 0) return error.NotifyTimeout;
        const n = linux.read(self.fd, buf.ptr, buf.len);
        try check(n);
        return buf[0..n];
    }

    pub fn expect(self: Daemon, value: []const u8) !void {
        var buf: [128]u8 = undefined;
        try t.expectEqualStrings(value, try self.message(&buf));
    }

    pub fn expectRing(self: Daemon, trace: bool) !void {
        const io = self.io;
        var buf: [512]u8 = undefined;
        const path = try std.mem.print(&buf, "/proc/{d}/fdinfo", .{self.pid});
        const dir = try std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true });
        defer dir.close(io);
        var it_fd = dir.iterate();
        const ring = std.fmt.comptimePrint("map_type:\t{d}\n", .{@import("c").BPF_MAP_TYPE_RINGBUF});
        while (try it_fd.next(io)) |entry| {
            const file = dir.openFile(io, entry.name, .{}) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            defer file.close(io);
            // The daemon can close the descriptor even after fdinfo was opened.
            const n = while (true) {
                const rc = linux.read(file.handle, &buf, buf.len);
                if (linux.errno(rc) != .INTR) break rc;
            };
            if (linux.errno(n) == .NOENT) continue;
            try check(n);
            const info = buf[0..n];
            if (std.mem.find(u8, info, ring) == null) continue;
            const size = if (trace) "max_entries:\t262144\n" else "max_entries:\t4096\n";
            return t.expect(std.mem.find(u8, info, size) != null);
        }
        return error.MissingEventMap;
    }

    pub fn reload(self: Daemon, data: []const u8) !void {
        try std.Io.Dir.cwd().writeFile(self.io, .{ .sub_path = self.config, .data = data });
        const start = try micros();
        try check(linux.kill(self.pid, .HUP));
        try self.expectReload(start);
    }

    pub fn stop(self: Daemon, child: *std.process.Child, pidfd: i32) !void {
        try check(linux.kill(self.pid, .TERM));
        try self.expect("STOPPING=1");
        try it.readable(pidfd);
        try t.expect((try child.wait(self.io)).success());
    }

    pub fn expectReload(self: Daemon, start: i64) !void {
        try self.expectReloading(start);
        try self.expect("READY=1");
    }

    pub fn expectReloading(self: Daemon, start: i64) !void {
        var buf: [128]u8 = undefined;
        const msg = try self.message(&buf);
        const prefix = "RELOADING=1\nMONOTONIC_USEC=";
        try t.expect(std.mem.startsWith(u8, msg, prefix));
        const stamp = try std.fmt.parseInt(i64, msg[prefix.len..], 10);
        try t.expect(start <= stamp and stamp <= try micros());
    }
};
