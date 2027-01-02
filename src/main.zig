const std = @import("std");
const engwiz = @import("engwiz");

const logging = engwiz.log;
const log = logging.scoped(.main);
const Level = logging.Level;
pub const std_options: std.Options = .{ .log_level = .debug, .logFn = logging.logFn };

const help =
    \\engwiz is a Linux eBPF TCX transparent proxy gateway.
    \\
    \\Usage: engwiz [command] [flags] [config]
    \\
    \\Commands:
    \\  run       config.json          Run the transparent proxy gateway (default)
    \\  check     config.json          Validate configuration and rules without loading eBPF
    \\
    \\Flags:
    \\  -c, --config <path>            Path to configuration file (default: config.json)
    \\      --check                    Alias for `check`
    \\  -l, --log-level <level>        Log level: error, warn, info, debug, trace (default: info)
    \\  -h, --help                     Print help and exit
    \\
;

const Command = enum { run, check };
const Cli = union(enum) {
    help,
    invalid: struct { reason: []const u8, arg: []const u8 },
    options: Options,

    const Options = struct {
        command: Command,
        path: []const u8,
        level: ?Level,

        fn effective(self: Options, configured: Level) Level {
            return self.level orelse configured;
        }
    };

    fn fail(reason: []const u8, arg: []const u8) Cli {
        return .{ .invalid = .{ .reason = reason, .arg = arg } };
    }

    fn parse(args: []const [:0]const u8) Cli {
        const eql = std.mem.eql;
        for (args) |arg| {
            if (eql(u8, arg, "--")) break;
            if (eql(u8, arg, "-h") or eql(u8, arg, "--help")) return .help;
        }

        var command: ?Command = null;
        var path: ?[]const u8 = null;
        var level: ?Level = null;
        var positional = false;
        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (!positional and eql(u8, arg, "--")) {
                positional = true;
                continue;
            }
            const cmd = if (positional) null else if (eql(u8, arg, "--check")) Command.check else std.meta.stringToEnum(Command, arg);
            if (cmd) |c| {
                if (command != null) return fail("multiple commands", arg);
                command = c;
                continue;
            }
            if (positional or !std.mem.startsWith(u8, arg, "-")) {
                if (arg.len == 0) return fail("empty configuration path", arg);
                if (path != null) return fail("unexpected extra configuration path", arg);
                path = arg;
                continue;
            }

            const pair = std.mem.cutScalar(u8, arg, '=');
            const flag = if (pair) |p| p[0] else arg;
            const config = eql(u8, flag, "-c") or eql(u8, flag, "--config");
            if (!config and !eql(u8, flag, "-l") and !eql(u8, flag, "--log-level"))
                return fail("unknown option", arg);
            const value = if (pair) |p| p[1] else blk: {
                i += 1;
                if (i == args.len or std.mem.startsWith(u8, args[i], "-")) return fail("missing value for", flag);
                break :blk args[i];
            };
            if (value.len == 0) return fail("missing value for", flag);
            if (config) {
                if (path != null) return fail("configuration path specified twice", value);
                path = value;
            } else {
                if (level != null) return fail("log level specified twice", flag);
                level = std.meta.stringToEnum(Level, value) orelse return fail("invalid log level (expected error, warn, info, debug or trace)", value);
            }
        }
        return .{ .options = .{ .command = command orelse .run, .path = path orelse "config.json", .level = level } };
    }
};

fn signalFd(signals: []const std.posix.SIG) !i32 {
    var mask = std.posix.sigemptyset();
    for (signals) |sig| std.posix.sigaddset(&mask, sig);
    std.posix.sigprocmask(std.posix.SIG.BLOCK, &mask, null);
    return std.posix.signalfd(-1, &mask, linux.SFD.CLOEXEC | linux.SFD.NONBLOCK);
}

fn readHup(fd: i32, revents: i16) !bool {
    if (revents == 0) return false;
    if (revents & linux.POLL.IN == 0) return error.SignalReadFailed;
    var info: linux.signalfd_siginfo = undefined;
    const n = std.posix.read(fd, std.mem.asBytes(&info)) catch |err| switch (err) {
        error.WouldBlock => return false,
        else => return err,
    };
    if (n != @sizeOf(linux.signalfd_siginfo)) return error.SignalReadFailed;
    return info.signo == @backingInt(linux.SIG.HUP);
}

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const options = switch (Cli.parse(args[@min(1, args.len)..])) {
        .help => {
            try std.Io.File.stdout().writeStreamingAll(init.io, help);
            return 0;
        },
        .invalid => |err| {
            std.debug.print("error: {s} '{f}'\nRun 'engwiz --help' for usage.\n", .{ err.reason, std.zig.fmtString(err.arg) });
            return 2;
        },
        .options => |options| options,
    };
    logging.init(init);
    logging.setLevel(options.effective(.info));
    return execute(init, options) catch |err| {
        if (err == error.Canceled and options.command == .run) return 0;
        log.err("{t}", .{err});
        return 1;
    };
}

fn execute(init: std.process.Init, options: Cli.Options) !u8 {
    const check = options.command == .check;
    const file = options.path;
    // Only termination interrupts synchronous DNS and cache bootstrap. HUP stays queued.
    const stop_fd = if (check) -1 else try signalFd(&.{ .INT, .TERM });
    defer if (stop_fd >= 0) {
        _ = linux.close(stop_fd);
    };
    const signal_fd = if (check) -1 else try signalFd(&.{.HUP});
    defer if (signal_fd >= 0) {
        _ = linux.close(signal_fd);
    };
    const gpa = if (@import("builtin").mode == .debug) init.gpa else std.heap.c_allocator;
    const socket = init.environ_map.get("NOTIFY_SOCKET");
    var stopped = false;
    defer if (stopped) log.info("stopped", .{});
    var net: Network = undefined;
    var live = blk: {
        const bootstrap: Bootstrap = if (check) error.NoNameServer else std.Io.net.HostName.ResolvConf.init(init.io);
        const gen = Live.load(init.io, gpa, options, null, bootstrap, stop_fd) catch |err| {
            if (err == error.Canceled and !check) return err;
            log.err("{f}: {t}", .{ std.zig.fmtString(file), err });
            return 2;
        };
        errdefer gen.release();
        if (check) {
            const policy = &gen.cfg.policy;
            log.info("configuration valid: {d} slots, {d} prefixes, {d} domains, {d} regex", .{ policy.actions.items.len, policy.prefixes.items.len, policy.domain_count, policy.regexes.count() });
            gen.release();
            return 0;
        }
        const g = gen.cfg.settings.gateway;
        net = try Network.init(init.io, gpa, g.lan, g.wan, g.link_mode);
        errdefer net.deinit(init.io);
        break :blk try Live.prepare(&net, &net.ifaces, gen, null, stop_fd);
    };
    defer net.deinit(init.io);
    defer live.deinit();
    var proxy = engwiz.Proxy.init(init.io, gpa, &net, live.gen);
    defer proxy.stop();
    try live.switchTo(&net, &proxy, null);
    {
        const cfg = &live.gen.cfg;
        const g = cfg.settings.gateway;
        const dns = cfg.settings.dns;
        const mode: []const u8 = if (dns) |v|
            if (v.listen.len == 0) "hijack" else if (v.hijack.len == 0) "listen" else "listen+hijack"
        else
            "off";
        log.info("TCX active: started lan={f} wan={f} link={s} fallback={t} slots={d} prefixes={d} dns={s} cache={d} sniff={s}", .{
            std.json.fmt(g.lan, .{}),                          std.json.fmt(g.wan, .{}),      if (net.netkit) "netkit" else "veth", cfg.policy.fallback.action,
            cfg.policy.actions.items.len,                      cfg.policy.prefixes.items.len, mode,                                 if (dns) |v| v.cache_size else 0,
            if (cfg.settings.sniffing.enable) "on" else "off",
        });
    }
    notify.send(init.io, socket, .ready);
    defer notify.send(init.io, socket, .stopping);
    var retry_at: ?i64 = null;
    while (true) {
        var fds = [_]linux.pollfd{
            .{ .fd = signal_fd, .events = linux.POLL.IN },
            .{ .fd = live.controller.address_fd, .events = linux.POLL.IN },
            .{ .fd = live.dns.server.failureFd(), .events = linux.POLL.IN },
            .{ .fd = proxy.failureFd(), .events = linux.POLL.IN },
            // A pre-switch SYN may finish its handshake after the relay drained.
            .{ .fd = if (proxy.failureFd() < 0) net.tcp else -1, .events = linux.POLL.IN },
            .{ .fd = if (proxy.failureFd() < 0) net.udp else -1, .events = linux.POLL.IN },
            .{ .fd = live.updates.changed, .events = linux.POLL.IN },
            .{ .fd = stop_fd, .events = linux.POLL.IN },
            .{ .fd = live.controller.eventFd(), .events = linux.POLL.IN },
        };
        const timeout: i32 = if (retry_at) |at| @intCast(@max(0, at - std.Io.Clock.boot.now(init.io).toMilliseconds())) else -1;
        _ = try std.posix.poll(&fds, timeout);
        if (fds[7].revents != 0) break;
        if (fds[8].revents != 0) try live.controller.consumeEvents();
        if (fds[2].revents != 0) return 1;
        if (fds[3].revents != 0 and !proxy.reap()) return 1;
        if (fds[4].revents != 0 or fds[5].revents != 0) try proxy.start();
        const hup = try readHup(signal_fd, fds[0].revents);
        if (hup or fds[6].revents != 0) {
            notify.send(init.io, socket, .reloading);
            live.updates.stop();
            const next = live.reload(&net, &proxy, options, stop_fd) catch |err| {
                if (err == error.Canceled) break;
                if (err == error.ProxyFailed or err == error.LinkRollbackFailed) {
                    log.err("reload cannot restore the active service: {t}", .{err});
                    return 1;
                }
                log.warn("reload {f}: {t}; keeping generation {d}", .{ std.zig.fmtString(file), err, live.gen.id });
                try live.updates.start();
                notify.send(init.io, socket, .ready);
                continue;
            };
            live.deinit();
            live = next;
            notify.send(init.io, socket, .ready);
            log.info("reloaded generation {d} trigger={s} kept={d} closed={d}", .{ live.gen.id, if (hup) "sighup" else "update", proxy.kept, proxy.closed });
        }
        if (fds[1].revents == 0) {
            const at = retry_at orelse continue;
            if (std.Io.Clock.boot.now(init.io).toMilliseconds() < at) continue;
        }
        live.controller.refreshAddresses() catch |err| {
            if (retry_at == null) log.warn("refresh local addresses: {t}; retrying", .{err});
            retry_at = std.Io.Clock.boot.now(init.io).toMilliseconds() + std.time.ms_per_s;
            continue;
        };
        retry_at = null;
    }
    stopped = true;
    return 0;
}

const linux = std.os.linux;
const notify = engwiz.notify;
const Generation = engwiz.Proxy.Generation;
const Network = engwiz.network.Network;

const Bootstrap = anyerror!std.Io.net.HostName.ResolvConf;
const Live = struct {
    gen: *Generation,
    controller: engwiz.Controller,
    dns: engwiz.dns.Service,
    updates: engwiz.update.Worker,

    fn load(io: std.Io, gpa: std.mem.Allocator, options: Cli.Options, old: ?*Live, conf: Bootstrap, stop_fd: i32) !*Generation {
        const gen = try Generation.create(gpa, if (old) |prev| prev.gen.id + 1 else 1);
        errdefer gpa.destroy(gen);
        errdefer gen.arena.deinit();
        const path = options.path;
        gen.cfg.settings = try engwiz.config.readSettings(&gen.arena, io, path);
        gen.cfg.settings.log_level = options.effective(gen.cfg.settings.log_level);
        if (old == null) logging.setLevel(gen.cfg.settings.log_level);
        if (options.command == .check) {
            gen.cfg = try engwiz.config.compile(gpa, gen.arena.allocator(), io, path, &gen.cfg.settings, .{ .check = true });
            return gen;
        }
        if (old) |prev| {
            if (gen.cfg.settings.gateway.link_mode != prev.gen.cfg.settings.gateway.link_mode) return error.LinkModeChanged;
        }
        gen.resolver = conf;
        const bootstrap = bootstrapResolver(conf, old);
        try engwiz.update.bootstrap(io, gen, path, bootstrap, stop_fd);
        gen.enabled = gen.cfg.policy.usesProxy();
        return gen;
    }

    fn bootstrapResolver(conf: Bootstrap, old: ?*Live) Bootstrap {
        var bootstrap = conf;
        if (old) |prev| {
            if (bootstrap) |*rc| prev.dns.server.excludeListeners(rc, prev.controller.addresses.keys()) else |_| {}
        }
        return bootstrap;
    }

    fn prepare(net: *Network, ifaces: *const engwiz.network.Interfaces, gen: *Generation, old: ?*Live, stop_fd: i32) !*Live {
        const self = try gen.arena.allocator().create(Live);
        self.gen = gen;
        const bootstrap = bootstrapResolver(gen.resolver, old);
        try self.updates.prepare(net.io, gen, if (old) |prev| &prev.updates else null);
        errdefer self.updates.deinit();
        self.dns = try .initWithResolver(net.io, net.gpa, &gen.cfg, bootstrap, stop_fd);
        errdefer self.dns.stop();
        self.controller = try engwiz.Controller.prepare(net.gpa, net, ifaces, &gen.cfg.policy, .{
            .dns = gen.cfg.settings.dns != null,
            .hijack = self.dns.hijack(),
            .trace = gen.cfg.settings.log_level == .trace,
        }, if (old) |prev| &prev.controller else null);
        errdefer self.controller.deinit();
        try self.dns.prepare(net, &self.controller, if (old) |prev| &prev.dns else null);
        gen.controller = &self.controller;
        gen.table = if (gen.cfg.settings.dns != null) &self.dns.handler.table else null;
        return self;
    }

    fn switchTo(self: *Live, net: *Network, proxy: *engwiz.Proxy, old: ?*Live) !void {
        try proxy.stage(self.gen);
        errdefer proxy.publish(null);
        if (old) |prev| try self.dns.inherit(&prev.dns);
        errdefer if (old) |prev| prev.dns.thaw();
        try self.controller.commit(net, if (old) |prev| &prev.controller else null);
        logging.setLevel(self.gen.cfg.settings.log_level);
        proxy.publish(self.gen);
        if (old) |prev| prev.dns.retire(self.gen.table);
        self.dns.activate();
        self.updates.activate();
    }

    fn reload(self: *Live, net: *Network, proxy: *engwiz.Proxy, options: Cli.Options, stop_fd: i32) !*Live {
        var ifaces: engwiz.network.Interfaces = undefined;
        const next = blk: {
            const conf: Bootstrap = std.Io.net.HostName.ResolvConf.init(net.io);
            const gen = try load(net.io, net.gpa, options, self, conf, stop_fd);
            errdefer gen.release();
            const g = gen.cfg.settings.gateway;
            ifaces = try .init(net.gpa, g.lan, g.wan);
            errdefer ifaces.deinit(net.gpa);
            break :blk try prepare(net, &ifaces, gen, self, stop_fd);
        };
        errdefer ifaces.deinit(net.gpa);
        errdefer next.deinit();
        try next.switchTo(net, proxy, self);
        net.ifaces.deinit(net.gpa);
        net.ifaces = ifaces;
        return next;
    }

    fn deinit(self: *Live) void {
        self.updates.deinit();
        self.dns.stop();
        self.controller.deinit();
        self.gen.release();
    }
};

test "SIGHUP signalfd is nonblocking and consumes each pending reload once" {
    const t = std.testing;
    var previous: std.posix.sigset_t = undefined;
    std.posix.sigprocmask(std.posix.SIG.BLOCK, null, &previous);
    defer std.posix.sigprocmask(std.posix.SIG.SETMASK, &previous, null);
    const fd = try signalFd(&.{.HUP});
    defer _ = linux.close(fd);
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);
    try engwiz.errors.check(flags);
    try t.expect(flags & linux.SFD.NONBLOCK != 0);
    try t.expect(!try readHup(fd, linux.POLL.IN));
    try std.posix.raise(.HUP);
    try t.expect(try readHup(fd, linux.POLL.IN));
    try t.expect(!try readHup(fd, linux.POLL.IN));
    try t.expectError(error.SignalReadFailed, readHup(fd, linux.POLL.ERR));
}

test "CLI commands, default config, flags and literal paths" {
    const t = std.testing;
    const Case = struct {
        args: []const [:0]const u8,
        command: Command = .run,
        path: []const u8 = "config.json",
        level: ?Level = null,
    };
    for ([_]Case{
        .{ .args = &.{} },
        .{ .args = &.{"run"} },
        .{ .args = &.{"check"}, .command = .check },
        .{ .args = &.{"--check"}, .command = .check },
        .{ .args = &.{"a.json"}, .path = "a.json" },
        .{ .args = &.{ "-c", "a.json" }, .path = "a.json" },
        .{ .args = &.{ "--check", "a.json" }, .path = "a.json", .command = .check },
        .{ .args = &.{ "a.json", "--check" }, .path = "a.json", .command = .check },
        .{ .args = &.{ "check", "--config=a=b", "--log-level=debug" }, .path = "a=b", .command = .check, .level = .debug },
        .{ .args = &.{ "-l", "warn", "run", "--config", "b" }, .path = "b", .level = .warn },
        .{ .args = &.{ "--log-level", "error", "--", "-h" }, .path = "-h", .level = .@"error" },
        .{ .args = &.{"-l=trace"}, .path = "config.json", .level = .trace },
        .{ .args = &.{ "check", "-l", "info", "--", "run" }, .path = "run", .command = .check, .level = .info },
    }) |case| {
        const parsed = Cli.parse(case.args);
        try t.expect(parsed == .options);
        try t.expectEqual(case.command, parsed.options.command);
        try t.expectEqualStrings(case.path, parsed.options.path);
        try t.expectEqual(case.level, parsed.options.level);
    }
}

test "CLI help precedes errors and invalid arguments are rejected" {
    const t = std.testing;
    for ([_][]const [:0]const u8{
        &.{"-h"}, &.{"--help"}, &.{ "check", "-h" }, &.{ "run", "--help" }, &.{ "--bad", "-h" },
    }) |args| try t.expect(Cli.parse(args) == .help);
    for ([_][]const [:0]const u8{
        &.{"--bad"},          &.{"-x"},                      &.{"-c"},               &.{"--config="},           &.{ "--config", "--check" },
        &.{"-l"},             &.{"--log-level="},            &.{ "-l", "err" },      &.{"--log-level=verbose"}, &.{ "check", "a", "b" },
        &.{ "a", "-c", "b" }, &.{ "-c", "a", "--config=b" }, &.{ "run", "--check" }, &.{ "--check", "check" },  &.{ "-l", "info", "-l", "warn" },
        &.{""},               &.{ "--", "-c", "a" },
    }) |args| try t.expect(Cli.parse(args) == .invalid);
}

test "CLI runtime log level filters before formatting" {
    const t = std.testing;
    try t.expect(logging.enabled(.info) and !logging.enabled(.debug));
    const Probe = struct {
        formatted: *bool,

        pub fn format(self: @This(), _: *std.Io.Writer) std.Io.Writer.Error!void {
            self.formatted.* = true;
        }
    };
    const previous = t.log_level;
    defer t.log_level = previous;
    t.log_level = .debug;
    var formatted = false;
    logging.logFn(.debug, .default, "{f}", .{Probe{ .formatted = &formatted }});
    try t.expect(!formatted);
    defer logging.setLevel(.info);
    const levels = [_]Level{ .@"error", .warn, .info, .debug, .trace };
    try t.expectEqual(std.meta.tags(Level).len, levels.len);
    for (levels, 0..) |threshold, i| {
        logging.setLevel(threshold);
        for (levels, 0..) |level, j| try t.expectEqual(j <= i, logging.enabled(level));
    }
}

test "CLI level overrides configured level even when explicitly set to info" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const body =
        \\"gateway":{"lan":["eth0"]},"route":{"rules":["MATCH,direct"]}}
    ;
    const parse = engwiz.config.parseSettings;
    const settings = try parse(&arena, std.testing.io, "config.json", "{\"log_level\":\"trace\"," ++ body);
    try std.testing.expectEqual(.trace, Cli.parse(&.{}).options.effective(settings.log_level));
    try std.testing.expectEqual(.info, Cli.parse(&.{ "-l", "info" }).options.effective(settings.log_level));
    try std.testing.expectEqual(.info, (try parse(&arena, std.testing.io, "config.json", "{" ++ body)).log_level);
    try std.testing.expectError(error.InvalidLogLevel, parse(&arena, std.testing.io, "config.json", "{\"log_level\":\"err\"," ++ body));
}
