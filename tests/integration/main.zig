const std = @import("std");
const engwiz = @import("engwiz");
const linux = std.os.linux;
const network = engwiz.network;
const check = engwiz.errors.check;
pub const engwiz_integration = true;
const it = @import("support.zig");

const Suite = enum {
    dns,
    routing,
    proxy,
    process,
    reload,
    update,

    fn run(suite: Suite, init: std.process.Init) !void {
        const io = init.io;
        try check(linux.unshare(linux.CLONE.NEWNET));
        if (suite == .reload or suite == .update) {
            // Discard daemon sockets, configs and caches even if the worker crashes.
            try check(linux.unshare(linux.CLONE.NEWNS));
            try check(linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0));
            try check(linux.mount("tmpfs", "/tmp", "tmpfs", 0, 0));
            if (suite == .reload) return @import("reload.zig").run(init);
            return @import("update.zig").run(init);
        }

        const client = try it.topology(io, "lan", "7");
        defer client.deinit();
        switch (suite) {
            .dns => try @import("dns.zig").run(init),
            .routing => try @import("routing.zig").run(init, client),
            .proxy => try @import("proxy.zig").run(init, client),
            .process => try @import("process.zig").run(init),
            .reload, .update => unreachable,
        }
    }
};

fn waitWorker(io: std.Io, child: *std.process.Child, stop_fd: i32) !std.process.Child.Term {
    const fd = try network.descriptor(linux.pidfd_open(child.id.?, 0));
    defer _ = linux.close(fd);
    var fds = [_]linux.pollfd{
        .{ .fd = stop_fd, .events = linux.POLL.IN },
        .{ .fd = fd, .events = linux.POLL.IN },
    };
    _ = try std.posix.poll(&fds, -1);
    if (fds[0].revents != 0) return error.Interrupted;
    return child.wait(io);
}

fn runChild(io: std.Io, exe: []const u8, suite: Suite, stop_fd: i32) !bool {
    var child = try std.process.spawn(io, .{ .argv = &.{ exe, "--suite", @tagName(suite) }, .pgid = 0 });
    const pid = child.id.?;
    const worker = waitWorker(io, &child, stop_fd);

    // Stop the entire group before reaping, including on interruption or wait failure.
    const rc = linux.kill(-pid, .KILL);
    child.kill(io);
    const leftover = linux.errno(rc) != .SRCH;
    if (leftover) try check(rc);
    var status: i32 = undefined;
    while (true) {
        const result = linux.waitpid(-pid, &status, 0);
        switch (linux.errno(result)) {
            .CHILD => break,
            .INTR => continue,
            else => try check(result),
        }
    }
    const term = try worker;
    if (!term.success()) std.log.err("{t}: {f}", .{ suite, term });
    if (leftover) std.log.err("{t}: cleaned up leftover processes", .{suite});
    return term.success() and !leftover;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 3 and std.mem.eql(u8, args[1], "--argv-tag")) {
        var result: anyerror!void = undefined;
        const thread = try std.Thread.spawn(.{}, @import("process.zig").argvWorker, .{ args[2], &result });
        thread.join();
        return result;
    }
    var mask = std.posix.sigemptyset();
    std.posix.sigaddset(&mask, .INT);
    std.posix.sigaddset(&mask, .TERM);
    if (args.len == 3 and std.mem.eql(u8, args[1], "--suite")) {
        std.posix.sigprocmask(std.posix.SIG.UNBLOCK, &mask, null);
        const suite = std.meta.stringToEnum(Suite, args[2]) orelse return error.UnknownSuite;
        return suite.run(init);
    }
    if (args.len == 2 and std.mem.eql(u8, args[1], "--list")) {
        inline for (comptime std.meta.fieldNames(Suite)) |name|
            try std.Io.File.stdout().writeStreamingAll(io, name ++ "\n");
        return;
    }
    const filter: []const u8 = if (args.len == 1)
        ""
    else if (args.len == 2 and std.mem.eql(u8, args[1], "--update"))
        "update"
    else if (args.len == 3 and std.mem.eql(u8, args[1], "--filter") and
        args[2].len != 0 and std.mem.findAny(u8, args[2], &std.ascii.whitespace) == null)
        args[2]
    else {
        std.log.err("usage: engwiz-integration [--list | --filter <substring> | --update]", .{});
        return error.InvalidArguments;
    };

    const exe = try std.process.executablePathAlloc(io, init.arena.allocator());
    std.posix.sigprocmask(std.posix.SIG.BLOCK, &mask, null);
    const stop_fd = try std.posix.signalfd(-1, &mask, linux.SFD.CLOEXEC);
    defer _ = linux.close(stop_fd);
    try check(linux.prctl(@backingInt(linux.PR.SET_CHILD_SUBREAPER), 1, 0, 0, 0));
    const start = std.Io.Clock.boot.now(io);
    var passed: usize = 0;
    var failed: usize = 0;
    for (std.meta.tags(Suite)) |suite| {
        if (std.mem.find(u8, @tagName(suite), filter) == null) continue;
        std.log.info("RUN {t}", .{suite});
        const before = std.Io.Clock.boot.now(io);
        const ok = try runChild(io, exe, suite, stop_fd);
        const elapsed = before.durationTo(std.Io.Clock.boot.now(io));
        std.log.info("{s} {t} ({d} ms)", .{ if (ok) "PASS" else "FAIL", suite, elapsed.toMilliseconds() });
        if (ok) passed += 1 else failed += 1;
    }
    if (passed + failed == 0) {
        std.log.err("no integration suite matches '{s}'", .{filter});
        return error.NoMatchingSuite;
    }
    const total = start.durationTo(std.Io.Clock.boot.now(io));
    std.log.info("integration: {d} passed, {d} failed ({d} ms)", .{ passed, failed, total.toMilliseconds() });
    if (failed != 0) return error.IntegrationFailed;
}
