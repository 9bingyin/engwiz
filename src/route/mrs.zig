const std = @import("std");
const rules = @import("rule_set.zig");
const Reader = std.Io.Reader;
const Allocator = std.mem.Allocator;
const Text = []const u8;

pub fn decompress(out: *std.Io.Writer.Allocating, data: Text, limit: usize) !void {
    if (!std.mem.startsWith(u8, data, "\x28\xb5\x2f\xfd") or data.len < 6) return error.InvalidMrs;
    const zstd = std.compress.zstd;
    var frame = Reader.fixed(data[4..]);
    const header = zstd.Decompress.Frame.Zstandard.Header.decode(&frame) catch return error.InvalidMrs;
    const window = header.windowSize() orelse return error.InvalidMrs;
    // Small MRS files may still advertise a standard streaming window.
    if (window > @max(limit, zstd.default_window_len) or window > std.math.maxInt(u32)) return error.InvalidMrs;
    // The allocating writer reserves window_len, so use the frame's actual window.
    var input = Reader.fixed(data);
    var decoder = zstd.Decompress.init(&input, &.{}, .{ .window_len = @intCast(window) });
    // Direct mode emits one complete block per call, even for compressed blocks.
    while (true) {
        _ = decoder.reader.stream(&out.writer, .unlimited) catch |err| switch (err) {
            error.WriteFailed => return error.OutOfMemory,
            else => return error.InvalidMrs,
        };
        if (out.written().len > limit) return error.StreamTooLong;
        if (decoder.state == .new_frame) break;
    }
    if (input.bufferedLen() != 0) return error.InvalidMrs;
    // Zig 0.17.1's verify_checksum option panics on nonempty blocks.
    if (header.descriptor.content_checksum_flag) {
        const sum: u32 = @truncate(std.hash.XxHash64.hash(0, out.written()));
        if (sum != std.mem.readInt(u32, data[data.len - 4 ..][0..4], .little)) return error.InvalidMrs;
    }
}

pub fn body(gpa: Allocator, behavior: rules.Behavior, data: Text, sink: anytype) !void {
    if (data.len < 30 or !std.mem.startsWith(u8, data, "MRS\x01")) return error.InvalidMrs;
    var r = Reader.fixed(data[4..]);
    if (behavior == .classical or try r.takeByte() != @backingInt(behavior)) return error.InvalidMrs;
    const count = try r.takeInt(i64, .big);
    if (count <= 0) return error.InvalidMrs;
    const extra = try r.takeInt(u64, .big);
    if (extra > r.bufferedLen()) return error.InvalidMrs;
    r.toss(@intCast(extra));
    if (try r.takeByte() != 1) return error.InvalidMrs;
    // The header counts input rules before duplicate removal and range merging.
    const entries = switch (behavior) {
        .domain => try domains(gpa, &r, sink),
        .ipcidr => try ranges(&r, sink),
        .classical => unreachable,
    };
    if (entries > count) return error.InvalidMrs;
}

fn bitmap(r: *Reader) !Text {
    const words = try r.takeInt(u64, .big);
    if (words == 0 or words > r.bufferedLen() / 8) return error.InvalidMrs;
    return r.take(@intCast(words * 8));
}

fn bit(map: Text, i: usize) bool {
    // Big-endian words, least significant bit first inside each word.
    return map[(i / 8) ^ 7] & (@as(u8, 1) << @truncate(i)) != 0;
}

fn checkBitmap(map: Text, bits: usize) !void {
    if (map.len != (bits + 63) / 64 * 8) return error.InvalidMrs;
    for (bits..map.len * 8) |i| if (bit(map, i)) return error.InvalidMrs;
}

fn domains(gpa: Allocator, r: *Reader, sink: anytype) !usize {
    const leaves = try bitmap(r);
    const louds = try bitmap(r);
    const n = try r.takeInt(u64, .big);
    const labels = r.buffered();
    if (n == 0 or n != labels.len or n > std.math.maxInt(u32)) return error.InvalidMrs;
    const nodes = labels.len + 1;
    try checkBitmap(leaves, nodes);
    try checkBitmap(louds, nodes + labels.len);
    if (bit(leaves, 0) or std.mem.findAny(u8, labels, " \t") != null) return error.InvalidMrs;

    // LOUDS lists each node's children as zero bits followed by one delimiter.
    const offsets = try gpa.alloc(u32, nodes + 1);
    defer gpa.free(offsets);
    var edge: u32 = 0;
    for (0..nodes) |node| {
        if (node > edge) return error.InvalidMrs;
        offsets[node] = edge;
        while (!bit(louds, node + edge)) : (edge += 1) {
            if (edge == n or (edge > offsets[node] and labels[edge] <= labels[edge - 1])) return error.InvalidMrs;
        }
        if (edge == offsets[node] and !bit(leaves, node)) return error.InvalidMrs;
    }
    if (edge != n) return error.InvalidMrs;
    offsets[nodes] = edge;

    const Cursor = struct { next: u32, end: u32, terminal: bool };
    var buf: [std.Io.net.HostName.max_len + 2]u8 = undefined;
    var stack: [buf.len + 1]Cursor = undefined;
    stack[0] = .{ .next = 0, .end = offsets[1], .terminal = false };
    var entries: usize = 0;
    var depth: usize = 0;
    while (true) {
        const cur = &stack[depth];
        if (cur.next < cur.end) {
            if (depth == buf.len) return error.InvalidMrs;
            const ch = labels[cur.next];
            cur.next += 1;
            const node: usize = cur.next;
            depth += 1;
            buf[buf.len - depth] = ch;
            stack[depth] = .{ .next = offsets[node], .end = offsets[node + 1], .terminal = bit(leaves, node) };
            if (ch == '+' and offsets[node] != offsets[node + 1]) return error.InvalidMrs;
            continue;
        }
        if (depth == 0) break;
        if (cur.terminal) {
            var name = buf[buf.len - depth ..];
            if (name[0] == '+') {
                if (depth < 3 or name[1] != '.') return error.InvalidMrs;
                // A second terminal at the base distinguishes +.name from .name.
                const base = &stack[depth - 2];
                if (!base.terminal) name = name[1..];
                base.terminal = false;
            } else if (name[0] == '.' or name[name.len - 1] == '.') return error.InvalidMrs;
            try rules.item(.domain, name, sink);
            entries += 1;
        }
        depth -= 1;
    }
    return entries;
}

fn ranges(r: *Reader, sink: anytype) !u64 {
    const count = try r.takeInt(u64, .big);
    if (count == 0 or r.bufferedLen() % 32 != 0 or count != r.bufferedLen() / 32) return error.InvalidMrs;
    var previous: [2]?u128 = @splat(null);
    while (r.bufferedLen() != 0) {
        const first = try r.takeInt(u128, .big);
        const last = try r.takeInt(u128, .big);
        const mapped = first >> 32 == 0xffff;
        if (first > last or mapped != (last >> 32 == 0xffff)) return error.InvalidMrs;
        const prev = &previous[@intFromBool(mapped)];
        if (prev.*) |end| {
            if (first <= end) return error.InvalidMrs;
        }
        prev.* = last;
        var range: @import("geodata.zig").Range = .{
            .width = if (mapped) 32 else 128,
            .start = if (mapped) @as(u32, @truncate(first)) else first,
            .end = @as(u129, if (mapped) @as(u32, @truncate(last)) else last) + 1,
        };
        var buf: [16]u8 = undefined;
        while (range.next(&buf)) |p| try sink.prefix(p[0], p[1]);
    }
    return count;
}
