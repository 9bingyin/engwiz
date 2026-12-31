const std = @import("std");
const linux = std.os.linux;
const c = @import("c");

pub fn fromErrno(code: linux.E) anyerror {
    inline for (comptime std.meta.fieldNames(linux.E)) |name| {
        if (code == @field(linux.E, name)) return @field(anyerror, "E" ++ name);
    }
    const number = @backingInt(code);
    var buf: [256]u8 = undefined;
    if (c.libbpf_strerror(number, &buf, buf.len) == 0)
        std.log.err("{s} ({d})", .{ std.mem.sliceTo(&buf, 0), number })
    else
        std.log.err("errno {d}", .{number});
    return error.UnknownErrno;
}

pub const Warning = struct {
    next: std.atomic.Value(i64) = .init(0),

    pub fn log(self: *Warning, now_ms: i64, comptime operation: []const u8, err: anyerror) void {
        const next = self.next.load(.monotonic);
        if (now_ms < next or self.next.cmpxchgStrong(next, now_ms + std.time.ms_per_s, .monotonic, .monotonic) != null) return;
        std.log.warn(operation ++ ": {t}", .{err});
    }
};

pub fn last() anyerror {
    return fromErrno(std.c.errno(@as(c_int, -1)));
}

pub fn check(rc: anytype) !void {
    const code = linux.errno(rc);
    if (code != .SUCCESS) return fromErrno(code);
}
