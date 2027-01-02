const std = @import("std");
const mem = std.mem;
const ascii = std.ascii;

pub const Result = union(enum) { found: ?[]const u8, need_more, not_applicable };

pub fn domainName(raw: []const u8) error{Invalid}!?[]const u8 {
    const name = mem.cutSuffix(u8, raw, ".") orelse raw;
    if (std.Io.net.IpAddress.parse(name, 0)) |_| return null else |_| {}
    const valid = @import("../domain.zig").domainName(raw) catch return error.Invalid;
    var labels = mem.splitScalar(u8, valid, '.');
    while (labels.next()) |label| if (label[0] == '-' or label[label.len - 1] == '-') return error.Invalid;
    return valid;
}

pub fn be16(bytes: []const u8) u16 {
    return mem.readInt(u16, bytes[0..2], .big);
}

pub fn prefix(bytes: []const u8, expected: []const u8) bool {
    const len = @min(bytes.len, expected.len);
    return mem.eql(u8, bytes[0..len], expected[0..len]);
}

pub fn digits(bytes: []const u8) bool {
    for (bytes) |c| if (!ascii.isDigit(c)) return false;
    return bytes.len != 0;
}
