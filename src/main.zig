const std = @import("std");
const engwiz = @import("engwiz");

fn usage() u8 {
    std.debug.print("Usage: engwiz [--check] [-c] <config.json|config.jsonc>\n", .{});
    return 2;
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
    var config = engwiz.config.load(init.arena, init.io, file) catch |err| {
        std.log.err("{s}: {t}", .{ file, err });
        return 2;
    };
    defer config.deinit();
    if (check) {
        std.log.info("configuration valid: {d} slots, {d} prefixes", .{ config.policy.actions.items.len, config.policy.prefixes.items.len });
        return 0;
    }
    const g = config.settings.gateway;
    var signals = std.posix.sigemptyset();
    std.posix.sigaddset(&signals, .INT);
    std.posix.sigaddset(&signals, .TERM);
    std.posix.sigprocmask(std.posix.SIG.BLOCK, &signals, null);

    const linux = std.os.linux;
    const signal_fd = try std.posix.signalfd(-1, &signals, linux.SFD.CLOEXEC);
    defer _ = linux.close(signal_fd);
    // Bootstrap the system resolver before installing WAN interception.
    var dns = try engwiz.dns.Service.init(init.io, init.gpa, &config);
    var proxy = try engwiz.Proxy.init(init.io, init.gpa, &config);
    defer proxy.deinit();
    var net = try engwiz.network.Network.init(init.io, init.gpa, g.lan, g.wan, config.link_mode);
    defer net.deinit(init.io);
    var controller = try engwiz.Controller.init(init.gpa, &net, &config.policy);
    defer controller.deinit();
    try dns.start(&controller);
    defer dns.stop();
    try proxy.start(&net, &controller, if (config.settings.dns != null) &dns.handler.table else null);
    defer proxy.stop();
    std.log.info("TCX active: LAN={f} WAN={f} link={s} fallback={t}", .{
        std.json.fmt(g.lan, .{}), std.json.fmt(g.wan, .{}), if (net.netkit) "netkit" else "veth", config.policy.fallback.action,
    });
    var fds = [_]linux.pollfd{
        .{ .fd = signal_fd, .events = linux.POLL.IN },
        .{ .fd = controller.address_fd, .events = linux.POLL.IN },
        .{ .fd = dns.server.failureFd(), .events = linux.POLL.IN },
        .{ .fd = proxy.failureFd(), .events = linux.POLL.IN },
    };
    var retry = false;
    while (true) {
        // A failed refresh may have already drained the only address notification.
        _ = try std.posix.poll(&fds, if (retry) std.time.ms_per_s else -1);
        if (fds[0].revents != 0) return 0;
        if (fds[2].revents != 0 or fds[3].revents != 0) return 1;
        controller.refreshAddresses() catch |err| {
            if (!retry) std.log.warn("refresh local addresses: {t}; retrying", .{err});
            retry = true;
            continue;
        };
        retry = false;
    }
}
