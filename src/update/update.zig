const std = @import("std");
const log = @import("../log.zig").scoped(.update);
const config = @import("../config/compile.zig");
const download = @import("download.zig");
const network = @import("../net/network.zig");
const Generation = @import("../proxy/proxy.zig").Generation;
const linux = std.os.linux;
const Io = std.Io;
const Text = []const u8;
const Bootstrap = anyerror!Io.net.HostName.ResolvConf;
const cwd = Io.Dir.cwd();

fn fetch(io: Io, gen: *const Generation, conf: Bootstrap, remote: config.Remote, cancel: i32) !download.Result {
    const proxy: ?download.Proxy = if (remote.outbound == 0) null else .{
        .out = try gen.cfg.settings.outbound(remote.outbound),
        .node = gen.nodes[remote.outbound - 1],
    };
    return download.get(io, gen.gpa, conf, remote.url, remote.headers, remote.limit, proxy, cancel);
}

fn replace(io: Io, gen: *const Generation, remote: config.Remote, bytes: Text, elapsed_ms: i64) !void {
    var temp = try cwd.createFileAtomic(io, remote.path, .{ .make_path = true, .replace = true });
    defer temp.deinit(io);
    try temp.file.writeStreamingAll(io, bytes);
    try temp.file.sync(io);
    try temp.replace(io);
    const via = if (remote.outbound == 0) "direct" else gen.cfg.settings.outbounds.keys()[remote.outbound - 1];
    log.info("updated {f} via={f} bytes={d} {d}ms", .{ std.zig.fmtString(remote.path), std.zig.fmtString(via), bytes.len, elapsed_ms });
}

fn freeDownloads(inputs: *config.Inputs, gpa: std.mem.Allocator) void {
    for (inputs.pending.values()) |bytes| gpa.free(bytes);
    inputs.pending.deinit(gpa);
}

pub fn bootstrap(io: Io, gen: *Generation, path: Text, conf: Bootstrap, stop_fd: i32) !void {
    var inputs: config.Inputs = .{};
    defer freeDownloads(&inputs, gen.gpa);
    var plan = try config.Plan.init(gen.gpa, gen.arena.allocator(), path, &gen.cfg.settings);
    defer plan.deinit();
    try gen.resolve(io, conf, stop_fd);
    var elapsed: []i64 = &.{};
    defer gen.gpa.free(elapsed);
    const remotes = gen.cfg.settings.remotes.values();
    for (remotes, 0..) |remote, i| {
        _ = cwd.statFile(io, remote.path, .{}) catch |err| {
            if (err != error.FileNotFound) {
                log.warn("stat {f}: {t}", .{ std.zig.fmtString(remote.path), err });
                return err;
            }
            if (elapsed.len == 0) elapsed = try gen.gpa.alloc(i64, remotes.len);
            const result = fetch(io, gen, conf, remote, stop_fd) catch |e| {
                if (e != error.Canceled) log.warn("initial download {f}: {t}", .{ std.zig.fmtString(remote.path), e });
                return e;
            };
            const bytes = result.body orelse return error.MissingCache;
            errdefer gen.gpa.free(bytes);
            try inputs.pending.putNoClobber(gen.gpa, remote.path, bytes);
            elapsed[i] = result.elapsed_ms;
            continue;
        };
    }
    gen.cfg = try plan.finish(io, inputs);
    errdefer gen.cfg.deinit();
    const log_cached = gen.id == 1 and log.enabled(.debug);
    if (inputs.pending.count() == 0 and !log_cached) return;
    for (remotes, 0..) |remote, i| {
        if (inputs.pending.get(remote.path)) |bytes| {
            try replace(io, gen, remote, bytes, elapsed[i]);
        } else if (log_cached) {
            log.debug("cached {f}", .{std.zig.fmtString(remote.path)});
        }
    }
}

fn unchanged(io: Io, path: Text, bytes: Text) !bool {
    const file = cwd.openFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    defer file.close(io);
    if (try file.length(io) != bytes.len) return false;
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var reader = file.reader(io, &.{});
    var buf: [16384]u8 = undefined;
    var hash = Io.Writer.Hashing(Sha256).init(&buf);
    _ = try reader.interface.streamRemaining(&hash.writer);
    try hash.writer.flush();
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return std.mem.eql(u8, &digest, &hash.hasher.finalResult());
}

fn changed(io: Io, remote: config.Remote, body: ?Text) !bool {
    if (body) |bytes| {
        if (bytes.len > remote.limit) return error.StreamTooLong;
        if (!try unchanged(io, remote.path, bytes)) return true;
    }
    try cwd.setTimestamps(io, remote.path, .{ .modify_timestamp = .now });
    return false;
}

fn validate(io: Io, gen: *const Generation, inputs: config.Inputs) !void {
    var arena = std.heap.ArenaAllocator.init(gen.arena.child_allocator);
    defer arena.deinit();
    var cfg = try config.compile(gen.gpa, arena.allocator(), io, inputs.pending.keys()[0], &gen.cfg.settings, inputs);
    cfg.deinit();
}

fn sameSource(a: config.Remote, b: config.Remote, current: *const Generation, old: *const Generation) bool {
    const eql = std.mem.eql;
    if (!eql(u8, a.url, b.url) or a.interval_sec != b.interval_sec or a.limit != b.limit or a.headers.len != b.headers.len) return false;
    for (a.headers, b.headers) |x, y| {
        if (!eql(u8, x.name, y.name) or !eql(u8, x.value, y.value)) return false;
    }
    if (a.outbound == 0 or b.outbound == 0) return a.outbound == b.outbound;
    const x = current.cfg.settings.outbounds.values()[a.outbound - 1];
    const y = old.cfg.settings.outbounds.values()[b.outbound - 1];
    return eql(u8, x.address, y.address) and eql(u8, x.username orelse "", y.username orelse "") and
        eql(u8, x.password orelse "", y.password orelse "") and current.nodes[a.outbound - 1].eql(&old.nodes[b.outbound - 1]);
}

fn modified(io: Io, path: Text) !i64 {
    const stat = cwd.statFile(io, path, .{}) catch |err| {
        log.warn("stat {f}: {t}", .{ std.zig.fmtString(path), err });
        return err;
    };
    return stat.mtime.toMilliseconds();
}

const Schedule = struct {
    due: i64,
    failures: usize = 0,
    mtime_ms: i64 = 0,
    download_ms: i64 = 0,

    fn initial(real: i64, boot: i64, mtime: i64, interval: u32) Schedule {
        const age = @max(0, real -| mtime);
        const period = @as(i64, interval) * std.time.ms_per_s;
        return .{ .due = boot + @max(0, period - age), .mtime_ms = mtime };
    }

    fn fail(self: *Schedule, now: i64, interval: u32) void {
        const delays = [_]u32{ 60, 300, 900 };
        const retry = if (self.failures < delays.len) delays[self.failures] else interval;
        self.failures +|= 1;
        self.due = now + @as(i64, @min(interval, retry)) * std.time.ms_per_s;
    }
};

pub const Worker = struct {
    io: Io,
    gen: *Generation,
    schedule: []Schedule = &.{},
    changed: i32 = -1,
    cancel: i32 = -1,
    thread: ?std.Thread = null,
    ready: Io.Event = .unset,
    reload_due: i64 = std.math.maxInt(i64),

    pub fn prepare(self: *Worker, io: Io, gen: *Generation, old: ?*const Worker) !void {
        self.* = .{ .io = io, .gen = gen };
        const remotes = gen.cfg.settings.remotes.values();
        if (remotes.len == 0) return;
        self.schedule = try gen.arena.allocator().alloc(Schedule, remotes.len);
        const real = Io.Clock.real.now(io).toMilliseconds();
        const boot = Io.Clock.boot.now(io).toMilliseconds();
        for (remotes, self.schedule) |remote, *s| {
            const mtime = try modified(io, remote.path);
            const previous = if (old) |prev| prev.scheduleFor(gen, remote, mtime) else null;
            s.* = previous orelse Schedule.initial(real, boot, mtime, remote.interval_sec);
        }
        errdefer self.deinit();
        self.changed = try network.descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
        self.cancel = try network.descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
        try self.start();
    }

    fn scheduleFor(self: *const Worker, gen: *const Generation, remote: config.Remote, mtime: i64) ?Schedule {
        const sources = self.gen.cfg.settings.remotes;
        const i = sources.getIndex(remote.path) orelse return null;
        if (self.schedule[i].mtime_ms != mtime or !sameSource(remote, sources.values()[i], gen, self.gen)) return null;
        return self.schedule[i];
    }

    pub fn start(self: *Worker) !void {
        if (self.cancel >= 0) self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    pub fn activate(self: *Worker) void {
        self.ready.set(self.io);
    }

    // Join before reading the next configuration, so old URLs cannot overwrite new caches.
    pub fn stop(self: *Worker) void {
        const thread = self.thread orelse return;
        network.signal(self.cancel);
        self.activate();
        thread.join();
        self.thread = null;
        for ([_]i32{ self.cancel, self.changed }) |fd| {
            var value: u64 = undefined;
            while (linux.errno(linux.read(fd, std.mem.asBytes(&value), 8)) == .INTR) {}
        }
    }

    pub fn deinit(self: *Worker) void {
        self.stop();
        if (self.cancel >= 0) _ = linux.close(self.cancel);
        if (self.changed >= 0) _ = linux.close(self.changed);
    }

    fn stopped(self: *Worker, timeout: i32) !bool {
        var fds = [_]linux.pollfd{.{ .fd = self.cancel, .events = linux.POLL.IN }};
        if (try std.posix.poll(&fds, timeout) == 0) return false;
        if (fds[0].revents & linux.POLL.IN == 0) return error.UpdatePollFailed;
        return true;
    }

    fn finish(self: *Worker, index: usize, failure: ?anyerror) void {
        const remote = self.gen.cfg.settings.remotes.values()[index];
        const now = Io.Clock.boot.now(self.io).toMilliseconds();
        if (failure) |err| {
            log.warn("refresh {f} failed: {t}; keeping cache", .{ std.zig.fmtString(remote.path), err });
            self.schedule[index].fail(now, remote.interval_sec);
        } else {
            const mtime = modified(self.io, remote.path) catch {
                self.schedule[index].fail(now, remote.interval_sec);
                return;
            };
            self.schedule[index] = .{ .due = now + @as(i64, remote.interval_sec) * std.time.ms_per_s, .mtime_ms = mtime };
        }
    }

    fn collect(self: *Worker, inputs: *config.Inputs, index: usize) !void {
        const gen = self.gen;
        const remote = gen.cfg.settings.remotes.values()[index];
        const result = try fetch(self.io, gen, gen.resolver, remote, self.cancel);
        const body = result.body;
        errdefer if (body) |bytes| gen.gpa.free(bytes);
        if (try self.stopped(0)) return error.Canceled;
        if (try changed(self.io, remote, body)) {
            try inputs.pending.putNoClobber(gen.gpa, remote.path, body.?);
            self.schedule[index].download_ms = result.elapsed_ms;
        } else {
            if (body) |bytes| {
                gen.gpa.free(bytes);
            } else {
                log.debug("unchanged {f} status=304", .{std.zig.fmtString(remote.path)});
            }
            self.finish(index, null);
        }
    }

    fn publish(self: *Worker, inputs: config.Inputs) !void {
        if (inputs.pending.count() == 0 or try self.stopped(0)) return;
        // A classical set and its GeoData can change selectors together.
        const failure: ?anyerror = if (validate(self.io, self.gen, inputs)) |_| null else |err| err;
        var single: config.Inputs = .{};
        defer single.pending.deinit(self.gen.gpa);
        if (try self.stopped(0)) return;
        for (inputs.pending.keys(), inputs.pending.values()) |path, bytes| {
            const index = self.gen.cfg.settings.remotes.getIndex(path).?;
            if (failure) |err| {
                if (inputs.pending.count() == 1) return self.finish(index, err);
                // A broken file must not prevent unrelated updates.
                single.pending.clearRetainingCapacity();
                try single.pending.put(self.gen.gpa, path, bytes);
                validate(self.io, self.gen, single) catch |e| {
                    self.finish(index, e);
                    continue;
                };
            }
            const remote = self.gen.cfg.settings.remotes.values()[index];
            replace(self.io, self.gen, remote, bytes, self.schedule[index].download_ms) catch |err| {
                self.finish(index, err);
                continue;
            };
            self.finish(index, null);
            if (self.reload_due == std.math.maxInt(i64)) self.reload_due = 0;
        }
    }

    fn refresh(self: *Worker) !void {
        var inputs: config.Inputs = .{};
        defer freeDownloads(&inputs, self.gen.gpa);
        for (self.schedule, 0..) |s, i| {
            if (s.due > Io.Clock.boot.now(self.io).toMilliseconds()) continue;
            self.collect(&inputs, i) catch |err| {
                if (try self.stopped(0)) return;
                self.finish(i, err);
            };
        }
        try self.publish(inputs);
    }

    fn notifyIfDue(self: *Worker, now: i64) bool {
        if (self.reload_due > now) return false;
        // A failed shadow load restarts this same worker.
        self.reload_due = now + std.time.ms_per_min;
        network.signal(self.changed);
        return true;
    }

    fn loop(self: *Worker) !void {
        var timeout: i32 = 0;
        while (!try self.stopped(timeout)) {
            var failed = false;
            self.refresh() catch |err| {
                log.warn("batch failed: {t}", .{err});
                failed = true;
            };
            const now = Io.Clock.boot.now(self.io).toMilliseconds();
            if (self.notifyIfDue(now)) return;
            var due = self.reload_due;
            if (failed) {
                due = @min(due, now + std.time.ms_per_min);
            } else {
                for (self.schedule) |s| due = @min(due, s.due);
            }
            timeout = @intCast(std.math.clamp(due - now, 0, std.math.maxInt(i32)));
        }
    }

    fn run(self: *Worker) void {
        self.ready.waitUncancelable(self.io);
        self.loop() catch |err| {
            log.err("worker exited: {t}", .{err});
            _ = self.notifyIfDue(Io.Clock.boot.now(self.io).toMilliseconds());
        };
    }
};

test "publish only validated data; identical bodies and 304 only refresh mtime" {
    const t = std.testing;
    t.log_level = .err;
    defer t.log_level = .warn;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const data =
        \\{"gateway":{"wan":["eth"],"data_dir":"state","geoip":{"path":"a/geo.dat","url":"https://example.org/geo","size_limit":17}},
        \\ "route":{"rules":["GEOIP,X,block","MATCH,direct"]}}
    ;
    try tmp.dir.writeFile(t.io, .{ .sub_path = "test", .data = data });
    const path = try tmp.dir.realPathFileAlloc(t.io, "test", arena.allocator());
    const gen = try Generation.load(t.io, t.allocator, 1, path, null);
    defer gen.release();
    const remote = gen.cfg.settings.remotes.values()[0];
    var schedule = [_]Schedule{.{ .due = 0 }};
    var worker: Worker = .{ .io = t.io, .gen = gen, .schedule = &schedule };
    var inputs: config.Inputs = .{};
    defer inputs.pending.deinit(t.allocator);
    try t.expectError(error.FileNotFound, tmp.dir.statFile(t.io, "state", .{}));
    const valid = "\x0a\x0d\x0a\x01X\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18";
    try t.expect(try changed(t.io, remote, valid));
    try inputs.pending.put(t.allocator, remote.path, valid);
    try worker.publish(inputs);
    const before = try cwd.statFile(t.io, remote.path, .{});
    for ([_]?Text{ valid, null }) |body| {
        try cwd.setTimestamps(t.io, remote.path, .{ .modify_timestamp = .{ .new = .fromNanoseconds(0) } });
        try t.expect(!try changed(t.io, remote, body));
        const after = try cwd.statFile(t.io, remote.path, .{});
        try t.expectEqual(before.inode, after.inode);
        try t.expect(after.mtime.toSeconds() > 0);
    }
    try inputs.pending.put(t.allocator, remote.path, valid[0..14]);
    try t.expectError(error.TruncatedGeoData, validate(t.io, gen, inputs));
    try worker.publish(inputs);
    try t.expectEqual(1, schedule[0].failures);
    try t.expectError(error.StreamTooLong, changed(t.io, remote, valid ++ "abc"));
    const saved = try tmp.dir.readFileAlloc(t.io, "state/a/geo.dat", arena.allocator(), .unlimited);
    try t.expectEqualStrings(valid, saved);
    try inputs.pending.put(t.allocator, remote.path, valid[0..14] ++ "\x19");
    try worker.publish(inputs);
    try t.expectEqual(0, schedule[0].failures);
    try t.expect(before.inode != (try cwd.statFile(t.io, remote.path, .{})).inode);
}

test "polling an invalid cancellation descriptor is not a shutdown" {
    var worker: Worker = .{ .io = std.testing.io, .gen = undefined, .cancel = std.math.maxInt(i32) };
    try std.testing.expectError(error.UpdatePollFailed, worker.stopped(0));
}

test "update retry backoff is capped by the configured interval" {
    var s: Schedule = .{ .due = 0 };
    for ([_]i64{ 60, 300, 900, 3600, 3600 }) |delay| {
        s.fail(42, 3600);
        try std.testing.expectEqual(42 + delay * 1000, s.due);
    }
    s = .{ .due = 0 };
    s.fail(42, 2);
    try std.testing.expectEqual(2042, s.due);
}

test "batch migrates GeoSite selectors, isolates bad files and carries backoff by source" {
    const t = std.testing;
    t.log_level = .err;
    defer t.log_level = .warn;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const header =
        \\{"gateway":{"wan":["eth"],"geosite":{"path":"site","url":"https://example.org/site"}},
        \\ "route":{"rules":["RULE-SET,s,block","MATCH,direct"]},"rule_sets":{
    ;
    const rules =
        \\"s":{"type":"http","behavior":"classical","format":"text","path":"set","url":"https://example.org/set"}
    ;
    const other =
        \\"d":{"type":"http","behavior":"domain","format":"text","path":"other","url":"https://example.org/d"}
    ;
    const old_site = "\x0a\x0f\x0a\x03OLD\x12\x08\x08\x03\x12\x04test";
    const new_site = "\x0a\x0f\x0a\x03NEW\x12\x08\x08\x03\x12\x04test";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "site", .data = old_site });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "set", .data = "GEOSITE,OLD" });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "other", .data = "old.test" });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "cfg", .data = header ++ rules ++ "," ++ other ++ "}}" });
    const path = try tmp.dir.realPathFileAlloc(t.io, "cfg", t.allocator);
    defer t.allocator.free(path);
    const gen = try Generation.load(t.io, t.allocator, 1, path, null);
    defer gen.release();
    const names = gen.cfg.settings.remotes.keys();
    var worker: Worker = undefined;
    try worker.prepare(t.io, gen, null);
    defer worker.deinit();
    worker.stop();

    var inputs: config.Inputs = .{};
    defer inputs.pending.deinit(t.allocator);
    try inputs.pending.put(t.allocator, names[0], new_site);
    try t.expectError(error.MissingGeoTag, validate(t.io, gen, inputs));
    try inputs.pending.put(t.allocator, names[1], "GEOSITE,NEW");
    const due = worker.schedule[0].due;
    network.signal(worker.cancel);
    try worker.publish(inputs);
    var buf: [64]u8 = undefined;
    try t.expectEqualStrings(old_site, try tmp.dir.readFile(t.io, "site", &buf));
    try t.expectEqual(due, worker.schedule[0].due);
    try worker.start();
    worker.stop();
    try worker.publish(inputs);
    try t.expectEqualStrings(new_site, try tmp.dir.readFile(t.io, "site", &buf));
    try t.expectEqualStrings("GEOSITE,NEW", try tmp.dir.readFile(t.io, "set", &buf));

    inputs.pending.clearRetainingCapacity();
    try inputs.pending.put(t.allocator, names[1], "GEOSITE,NEW\nDOMAIN,new.test");
    try inputs.pending.put(t.allocator, names[2], "bad..test");
    try worker.publish(inputs);
    try t.expectEqualStrings("old.test", try tmp.dir.readFile(t.io, "other", &buf));
    try t.expectEqualStrings("GEOSITE,NEW\nDOMAIN,new.test", try tmp.dir.readFile(t.io, "set", &buf));
    try t.expectEqual(1, worker.schedule[2].failures);

    const next = try Generation.load(t.io, t.allocator, 2, path, header ++ other ++ "," ++ rules ++ "}}");
    defer next.release();
    var replacement: Worker = undefined;
    try replacement.prepare(t.io, next, &worker);
    defer replacement.deinit();
    try t.expectEqualDeep(worker.schedule[2], replacement.schedule[1]);
    try t.expectEqualDeep(worker.schedule[1], replacement.schedule[2]);
    try t.expect(worker.scheduleFor(next, next.cfg.settings.remotes.values()[2], worker.schedule[1].mtime_ms - 1) == null);
    var different = next.cfg.settings.remotes.values()[1];
    different.headers = &.{.{ .name = "X-Source", .value = "changed" }};
    try t.expect(worker.scheduleFor(next, different, worker.schedule[2].mtime_ms) == null);
}

test "bootstrap validates static rules before resolving nodes or downloading missing data" {
    const t = std.testing;
    t.log_level = .err;
    defer t.log_level = .warn;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const stop = try network.descriptor(linux.eventfd(1, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    defer _ = linux.close(stop);
    const start =
        \\{"gateway":{"wan":["eth"],"geoip":{"path":"ip.dat","url":"https://example.org/db"}},
        \\ "outbounds":{"p":{"address":"127.0.0.1:1080"}},
    ;
    for ([_]struct { anyerror, Text }{
        .{ error.MissingMatch, start ++ "\"route\":{\"rules\":[]}}" },
        .{ error.UnknownRuleSet, start ++ "\"route\":{\"rules\":[\"RULE-SET,missing,p\",\"MATCH,block\"]}}" },
        .{ error.UnknownOutbound, start ++ "\"route\":{\"rules\":[\"MATCH,missing\"]}}" },
        .{ error.InvalidSkip, start ++ "\"route\":{\"rules\":[\"MATCH,p\"]},\"sniffing\":{\"skip\":[\"NETWORK,tcp\"]}}" },
    }) |case| {
        const gen = try Generation.create(t.allocator, 1);
        defer t.allocator.destroy(gen);
        defer gen.arena.deinit();
        try tmp.dir.writeFile(t.io, .{ .sub_path = "cfg", .data = case[1] });
        const path = try tmp.dir.realPathFileAlloc(t.io, "cfg", gen.arena.allocator());
        gen.cfg.settings = try config.readSettings(&gen.arena, t.io, path);
        try t.expectError(case[0], bootstrap(t.io, gen, path, error.NoNameServer, stop));
        try t.expectEqual(0, gen.nodes.len);
    }
}

test "cache age translates to boot time and saturates for future and stale files" {
    const t = std.testing;
    try t.expectEqual(45000, Schedule.initial(100000, 5000, 80000, 60).due);
    try t.expectEqual(65000, Schedule.initial(100000, 5000, 110000, 60).due);
    try t.expectEqual(5000, Schedule.initial(100000, 5000, std.math.minInt(i64), 60).due);
}

test "reload notification requires a published change and advances the retry deadline before restart" {
    const t = std.testing;
    const fd = try network.descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    defer _ = linux.close(fd);
    var worker: Worker = .{ .io = t.io, .gen = undefined, .changed = fd };
    try t.expect(!worker.notifyIfDue(10));
    worker.reload_due = 0;
    try t.expect(worker.notifyIfDue(20));
    try t.expect(!worker.notifyIfDue(21));
    var count: u64 = undefined;
    try t.expectEqual(8, linux.read(fd, std.mem.asBytes(&count), 8));
    try t.expectEqual(1, count);
    try t.expect(worker.notifyIfDue(20 + std.time.ms_per_min));
}
