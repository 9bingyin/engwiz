const std = @import("std");
const Fragments = @This();

pub const capacity = 16 * 1024;
pub const max_ranges = 64;
bytes: [capacity]u8 = undefined,
ranges: [max_ranges]struct { start: u16, end: u16 } = undefined,
count: usize = 0,

pub fn add(self: *Fragments, offset: u64, data: []const u8) error{Invalid}!void {
    if (offset > capacity or data.len > capacity - offset) return error.Invalid;
    if (data.len == 0) return;
    const start: usize = @intCast(offset);
    const end = start + data.len;
    for (self.ranges[0..self.count]) |part| {
        std.debug.assert(part.start < part.end and part.end <= capacity);
        const lo = @max(start, part.start);
        const hi = @min(end, part.end);
        if (lo >= hi) continue;
        if (!std.mem.eql(u8, self.bytes[lo..hi], data[lo - start .. hi - start])) return error.Invalid;
        if (lo == start and hi == end) return;
    }
    if (self.count == self.ranges.len) return error.Invalid;
    @memcpy(self.bytes[start..end], data);
    self.ranges[self.count] = .{ .start = @intCast(start), .end = @intCast(end) };
    self.count += 1;
}

pub fn contiguous(self: *const Fragments) []const u8 {
    var prefix: usize = 0;
    while (true) {
        const old = prefix;
        for (self.ranges[0..self.count]) |part| {
            if (part.start <= prefix) prefix = @max(prefix, part.end);
        }
        if (prefix == old) break;
    }
    std.debug.assert(prefix <= capacity);
    return self.bytes[0..prefix];
}
