const std = @import("std");
const log = @import("log.zig").scoped(.net);
const linux = std.os.linux;
const c = @import("c");

pub fn fromErrno(code: linux.E) anyerror {
    inline for (comptime std.meta.fieldNames(linux.E)) |name| {
        if (code == @field(linux.E, name)) return @field(anyerror, "E" ++ name);
    }
    const number = @backingInt(code);
    var buf: [256]u8 = undefined;
    if (c.libbpf_strerror(number, &buf, buf.len) == 0)
        log.err("{s} errno={d}", .{ std.mem.sliceTo(&buf, 0), number })
    else
        log.err("errno {d}", .{number});
    return error.UnknownErrno;
}

pub fn last() anyerror {
    return fromErrno(std.c.errno(@as(c_int, -1)));
}

pub fn check(rc: anytype) !void {
    const code = linux.errno(rc);
    if (code != .SUCCESS) return fromErrno(code);
}
