const std = @import("std");
const engwiz = @import("engwiz");

fn usage() u8 {
    std.debug.print("Usage: engwiz [--check] [-c] <config.json|config.jsonc>\n", .{});
    return 2;
}

fn signalFd(signals: []const std.posix.SIG) !i32 {
    var mask = std.posix.sigemptyset();
    for (signals) |sig| std.posix.sigaddset(&mask, sig);
    std.posix.sigprocmask(std.posix.SIG.BLOCK, &mask, null);
    return std.posix.signalfd(-1, &mask, linux.SFD.CLOEXEC);
}

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var check = false;
    var path: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (!check and std.mem.eql(u8, args[i], "--check")) {
            check = true;
            continue;
        }
        if (path != null) return usage();
        if (std.mem.eql(u8, args[i], "-c")) {
            i += 1;
            if (i == args.len) return usage();
        } else if (std.mem.startsWith(u8, args[i], "-")) return usage();
        path = args[i];
    }
    const file = path orelse return usage();
    // Only termination interrupts synchronous DNS and cache bootstrap. HUP stays queued.
    const stop_fd = if (check) -1 else try signalFd(&.{ .INT, .TERM });
    defer if (stop_fd >= 0) {
        _ = linux.close(stop_fd);
    };
    const signal_fd = if (check) -1 else try signalFd(&.{.HUP});
    defer if (signal_fd >= 0) {
        _ = linux.close(signal_fd);
    };
    const socket = init.environ_map.get("NOTIFY_SOCKET");
    var net: Network = undefined;
    var live = blk: {
        const bootstrap: Bootstrap = if (check) error.NoNameServer else std.Io.net.HostName.ResolvConf.init(init.io);
        const gen = (if (check) Generation.load(init.io, init.gpa, 1, file, null) else Live.load(init.io, init.gpa, file, null, bootstrap, stop_fd)) catch |err| {
            if (err == error.Canceled and !check) return 0;
            std.log.err("{s}: {t}", .{ file, err });
            return 2;
        };
        errdefer gen.release();
        if (check) {
            const policy = &gen.cfg.policy;
            std.log.info("configuration valid: {d} slots, {d} prefixes", .{ policy.actions.items.len, policy.prefixes.items.len });
            gen.release();
            return 0;
        }
        const g = gen.cfg.settings.gateway;
        net = try Network.init(init.io, init.gpa, g.lan, g.wan, g.link_mode);
        errdefer net.deinit(init.io);
        break :blk try Live.prepare(&net, &net.ifaces, gen, null);
    };
    defer net.deinit(init.io);
    defer live.deinit();
    var proxy = engwiz.Proxy.init(init.io, init.gpa, &net, live.gen);
    defer proxy.stop();
    try live.switchTo(&net, &proxy, null);
    const g = live.gen.cfg.settings.gateway;
    std.log.info("TCX active: LAN={f} WAN={f} link={s} fallback={t}", .{
        std.json.fmt(g.lan, .{}), std.json.fmt(g.wan, .{}), if (net.netkit) "netkit" else "veth", live.gen.cfg.policy.fallback.action,
    });
    notify.send(init.io, socket, .ready);
    defer notify.send(init.io, socket, .stopping);
    var retry = false;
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
        };
        _ = try std.posix.poll(&fds, if (retry) std.time.ms_per_s else -1);
        if (fds[7].revents != 0) return 0;
        if (fds[2].revents != 0) return 1;
        if (fds[3].revents != 0 and !proxy.reap()) return 1;
        if (fds[4].revents != 0 or fds[5].revents != 0) try proxy.start();
        if (fds[0].revents != 0) {
            var signal: linux.signalfd_siginfo = undefined;
            const n = linux.read(signal_fd, std.mem.asBytes(&signal), @sizeOf(linux.signalfd_siginfo));
            if (linux.errno(n) == .INTR) continue;
            if (n != @sizeOf(linux.signalfd_siginfo)) return error.SignalReadFailed;
        }
        if (fds[0].revents != 0 or fds[6].revents != 0) {
            notify.send(init.io, socket, .reloading);
            live.updates.stop();
            const next = live.reload(&net, &proxy, file, stop_fd) catch |err| {
                if (err == error.Canceled) return 0;
                if (err == error.ProxyFailed or err == error.LinkRollbackFailed) {
                    std.log.err("reload cannot restore the active service: {t}", .{err});
                    return 1;
                }
                std.log.warn("reload {s}: {t}; keeping generation {d}", .{ file, err, live.gen.id });
                try live.updates.start();
                notify.send(init.io, socket, .ready);
                continue;
            };
            live.deinit();
            live = next;
            notify.send(init.io, socket, .ready);
            std.log.info("reloaded generation {d}", .{live.gen.id});
        }
        if (fds[1].revents == 0 and !retry) continue;
        live.controller.refreshAddresses() catch |err| {
            if (!retry) std.log.warn("refresh local addresses: {t}; retrying", .{err});
            retry = true;
            continue;
        };
        retry = false;
    }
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

    fn load(io: std.Io, gpa: std.mem.Allocator, path: []const u8, old: ?*Live, conf: Bootstrap, stop_fd: i32) !*Generation {
        const gen = try Generation.create(gpa, if (old) |prev| prev.gen.id + 1 else 1);
        errdefer gpa.destroy(gen);
        errdefer gen.arena.deinit();
        gen.cfg.settings = try engwiz.config.readSettings(&gen.arena, io, path);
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

    fn prepare(net: *Network, ifaces: *const engwiz.network.Interfaces, gen: *Generation, old: ?*Live) !*Live {
        const self = try gen.arena.allocator().create(Live);
        self.gen = gen;
        const bootstrap = bootstrapResolver(gen.resolver, old);
        try self.updates.prepare(net.io, gen, if (old) |prev| &prev.updates else null);
        errdefer self.updates.deinit();
        self.dns = try .initWithResolver(net.io, net.gpa, &gen.cfg, bootstrap);
        errdefer self.dns.stop();
        self.controller = try .prepare(net.gpa, net, ifaces, &gen.cfg.policy, self.dns.hijack(), if (old) |prev| &prev.controller else null);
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
        proxy.publish(self.gen);
        if (old) |prev| prev.dns.retire(self.gen.table);
        self.dns.activate();
        self.updates.activate();
    }

    fn reload(self: *Live, net: *Network, proxy: *engwiz.Proxy, path: []const u8, stop_fd: i32) !*Live {
        var ifaces: engwiz.network.Interfaces = undefined;
        const next = blk: {
            const conf: Bootstrap = std.Io.net.HostName.ResolvConf.init(net.io);
            const gen = try load(net.io, net.gpa, path, self, conf, stop_fd);
            errdefer gen.release();
            const g = gen.cfg.settings.gateway;
            ifaces = try .init(net.gpa, g.lan, g.wan);
            errdefer ifaces.deinit(net.gpa);
            break :blk try prepare(net, &ifaces, gen, self);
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
