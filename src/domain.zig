const std = @import("std");

pub fn domainName(raw: []const u8) ![]const u8 {
    const name = std.mem.cutSuffix(u8, raw, ".") orelse raw;
    if (name.len == 0 or name.len >= std.Io.net.HostName.max_len) return error.InvalidDomain;
    var labels = std.mem.splitScalar(u8, name, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidDomain;
        for (label) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return error.InvalidDomain;
        }
    }
    return name;
}
