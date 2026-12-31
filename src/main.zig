const std = @import("std");
const engwiz = @import("engwiz");

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const veth = args.len == 4 and std.mem.eql(u8, args[3], "--veth");
    if (args.len != 3 and !veth) {
        std.debug.print("Usage: engwiz <LAN> <WAN> [--veth]\n", .{});
        return 2;
    }

    var signals = std.posix.sigemptyset();
    std.posix.sigaddset(&signals, .INT);
    std.posix.sigaddset(&signals, .TERM);
    std.posix.sigprocmask(std.posix.SIG.BLOCK, &signals, null);

    const linux = std.os.linux;
    const signal_fd = try std.posix.signalfd(-1, &signals, linux.SFD.CLOEXEC);
    defer _ = linux.close(signal_fd);
    const net = try engwiz.network.Network.init(init.io, args[1], args[2], if (veth) .veth else .auto);
    defer net.deinit(init.io);
    var controller = try engwiz.Controller.init(init.gpa, &net, .{});
    defer controller.deinit();
    std.log.info("TCX active: LAN={s} WAN={s} link={s} default=direct", .{
        args[1], args[2], if (net.netkit) "netkit" else "veth",
    });
    var fds = [_]linux.pollfd{
        .{ .fd = signal_fd, .events = linux.POLL.IN },
        .{ .fd = controller.address_fd, .events = linux.POLL.IN },
    };
    var retry = false;
    while (true) {
        // A failed refresh may have already drained the only address notification.
        _ = try std.posix.poll(&fds, if (retry) std.time.ms_per_s else -1);
        if (fds[0].revents != 0) return 0;
        controller.refreshAddresses() catch |err| {
            if (!retry) std.log.warn("refresh local addresses: {t}; retrying", .{err});
            retry = true;
            continue;
        };
        retry = false;
    }
}
