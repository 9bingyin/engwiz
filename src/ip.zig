const std = @import("std");

// TODO: Remove once std.Io.net.IpAddress.parse rejects zero-width "::" (accepted in Zig 0.17.1).
pub fn validCompression(text: []const u8) bool {
    if (std.mem.find(u8, text, "::") == null) return true;
    var parts = std.mem.tokenizeScalar(u8, text, ':');
    var groups: usize = 0;
    while (parts.next() != null) groups += 1;
    if (std.mem.findScalar(u8, text, '.') != null) groups += 1; // IPv4 tail occupies two groups.
    return groups < 8;
}
