const std = @import("std");
const Writer = std.Io.Writer;
const logging = @This();

pub const Level = enum(u8) { @"error", warn, info, debug, trace };
var threshold: std.atomic.Value(u8) = .init(@backingInt(Level.info));
var color = false;

pub fn init(process: std.process.Init) void {
    color = !process.environ_map.contains("NO_COLOR") and (std.Io.File.stderr().isTty(process.io) catch false);
}

pub fn setLevel(level: Level) void {
    threshold.store(@backingInt(level), .monotonic);
}

pub fn enabled(level: Level) bool {
    return @backingInt(level) <= threshold.load(.monotonic);
}

fn line(w: *Writer, tty: bool, comptime level: Level, comptime scope: @EnumLiteral(), comptime fmt: []const u8, args: anytype) Writer.Error!void {
    const name, const ansi = comptime switch (level) {
        .@"error" => .{ "ERROR", "31" },
        .warn => .{ "WARN", "33" },
        .info => .{ "INFO", "36" },
        .debug => .{ "DEBUG", "37" },
        .trace => .{ "TRACE", "90" },
    };
    try w.writeAll(if (tty) "\x1b[" ++ ansi ++ "m" ++ name ++ "\x1b[0m" else name);
    try w.print(" " ++ @tagName(scope) ++ ": " ++ fmt ++ "\n", args);
}

fn emit(comptime level: Level, comptime scope: @EnumLiteral(), comptime fmt: []const u8, args: anytype) void {
    if (!enabled(level)) return;
    if (@import("builtin").is_test) {
        // Preserve the test runner's failure accounting and per-test verbosity.
        if (level == .@"error") return std.log.scoped(scope).err(fmt, args);
        if (@backingInt(level) > @backingInt(std.testing.log_level)) return;
    }
    var buffer: [1024]u8 = undefined;
    const stderr = std.debug.lockStderr(&buffer);
    defer std.debug.unlockStderr();
    line(&stderr.file_writer.interface, color, level, scope, fmt, args) catch return;
}

pub fn logFn(comptime level: std.log.Level, comptime scope: @EnumLiteral(), comptime fmt: []const u8, args: anytype) void {
    emit(switch (level) {
        .err => .@"error",
        .warn => .warn,
        .info => .info,
        .debug => .debug,
    }, if (scope == .default) .main else scope, fmt, args);
}

pub fn scoped(comptime scope: @EnumLiteral()) type {
    return struct {
        pub const enabled = logging.enabled;

        pub fn err(comptime fmt: []const u8, args: anytype) void {
            emit(.@"error", scope, fmt, args);
        }
        pub fn warn(comptime fmt: []const u8, args: anytype) void {
            emit(.warn, scope, fmt, args);
        }
        pub fn info(comptime fmt: []const u8, args: anytype) void {
            emit(.info, scope, fmt, args);
        }
        pub fn debug(comptime fmt: []const u8, args: anytype) void {
            emit(.debug, scope, fmt, args);
        }
        pub fn trace(comptime fmt: []const u8, args: anytype) void {
            emit(.trace, scope, fmt, args);
        }

        pub const Warning = struct {
            next: std.atomic.Value(i64) = .init(0),

            pub fn allow(self: *@This(), now_ms: i64) bool {
                const next = self.next.load(.monotonic);
                return now_ms >= next and self.next.cmpxchgStrong(next, now_ms + std.time.ms_per_s, .monotonic, .monotonic) == null;
            }

            pub fn log(self: *@This(), now_ms: i64, comptime operation: []const u8, cause: anyerror) void {
                if (self.allow(now_ms)) warn(operation ++ ": {t}", .{cause});
            }
        };
    };
}

const Duration = struct {
    ms: i64,
    pub fn format(self: Duration, w: *Writer) Writer.Error!void {
        if (self.ms == 0) return w.writeAll("0ms");
        try std.Io.Duration.fromMilliseconds(self.ms).format(w);
    }
};

pub fn duration(ms: i64) Duration {
    return .{ .ms = ms };
}

test "log level coloring ends before scope and session durations use milliseconds or seconds" {
    var buf: [128]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try line(&w, false, .info, .proxy, "[{d} {f}] {f} {f}", .{ 42, duration(2150), duration(12), duration(0) });
    try line(&w, true, .trace, .kern, "direct", .{});
    try std.testing.expectEqualStrings("INFO proxy: [42 2.15s] 12ms 0ms\n\x1b[90mTRACE\x1b[0m kern: direct\n", w.buffered());
    var warning: scoped(.dns).Warning = .{};
    try std.testing.expect(warning.allow(0));
    try std.testing.expect(!warning.allow(999));
    try std.testing.expect(warning.allow(1000));
}
