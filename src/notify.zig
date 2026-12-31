const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;

fn openSocket() ?linux.fd_t {
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

pub fn send(io: std.Io, socket: ?[]const u8, state: enum { ready, reloading, stopping }) void {
    const path = socket orelse return;
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len < 2 or path.len > addr.path.len) return;
    if (path[0] != '/' and path[0] != '@') return;
    if (std.mem.findScalar(u8, path, 0) != null) return;
    @memcpy(addr.path[0..path.len], path);
    if (path[0] == '@') addr.path[0] = 0;
    const len = @offsetOf(linux.sockaddr.un, "path") + path.len;

    const fd = openSocket() orelse return;
    defer _ = linux.close(fd);
    var buf: [64]u8 = undefined;
    const msg: []const u8 = switch (state) {
        .ready => "READY=1",
        .reloading => std.mem.print(&buf, "RELOADING=1\nMONOTONIC_USEC={d}", .{
            std.Io.Timestamp.now(io, .awake).toMicroseconds(),
        }) catch return,
        .stopping => "STOPPING=1",
    };
    _ = linux.sendto(fd, msg.ptr, msg.len, 0, @ptrCast(&addr), @intCast(len));
}

fn receive(fd: linux.fd_t, buf: []u8) ![]const u8 {
    const n = linux.recvfrom(fd, buf.ptr, buf.len, 0, null, null);
    try testing.expect(n <= buf.len);
    return buf[0..n];
}

test "notify sends single datagrams to filesystem and abstract sockets" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var name: [108]u8 = undefined;
    const file = try std.mem.print(&name, "/proc/self/fd/{d}/notify", .{tmp.dir.handle});
    const abstract = "@" ++ tmp.sub_path;
    for ([_][]const u8{ file, abstract }) |path| {
        const fd = openSocket() orelse return error.SocketFailed;
        defer _ = linux.close(fd);
        var addr: linux.sockaddr.un = .{ .path = @splat(0) };
        @memcpy(addr.path[1..path.len], path[1..]);
        if (path[0] == '/') addr.path[0] = '/';
        const len = @offsetOf(linux.sockaddr.un, "path") + path.len;
        try testing.expectEqual(0, linux.bind(fd, @ptrCast(&addr), @intCast(len)));

        var buf: [128]u8 = undefined;
        send(testing.io, path, .ready);
        try testing.expectEqualStrings("READY=1", try receive(fd, &buf));
        const before = std.Io.Timestamp.now(testing.io, .awake).toMicroseconds();
        send(testing.io, path, .reloading);
        const after = std.Io.Timestamp.now(testing.io, .awake).toMicroseconds();
        const msg = try receive(fd, &buf);
        const prefix = "RELOADING=1\nMONOTONIC_USEC=";
        try testing.expect(std.mem.startsWith(u8, msg, prefix));
        const usec = try std.fmt.parseInt(i64, msg[prefix.len..], 10);
        try testing.expect(before <= usec and usec <= after);
        send(testing.io, path, .stopping);
        try testing.expectEqualStrings("STOPPING=1", try receive(fd, &buf));
    }
}

test "notify ignores missing, malformed and unreachable sockets" {
    const too_long: [109]u8 = @splat('@');
    for ([_]?[]const u8{ null, "", "@", "relative", "/bad\x00path", &too_long, "/dev/null/notify" }) |path| {
        send(testing.io, path, .ready);
    }
}
