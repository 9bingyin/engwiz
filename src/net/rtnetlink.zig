const std = @import("std");
const native_endian = @import("builtin").cpu.arch.endian();
const linux = std.os.linux;
const c = @import("c");
const errors = @import("../errors.zig");

pub const host = "engwiz-host";
pub const peer = "engwiz-peer";
pub const host_mac = mac: {
    const m = c.engwiz_host_mac;
    break :mac std.fmt.comptimePrint("{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}", .{ m[0], m[1], m[2], m[3], m[4], m[5] });
};

fn socket(groups: u32) !i32 {
    const rc = linux.socket(linux.AF.NETLINK, linux.SOCK.RAW | linux.SOCK.CLOEXEC, linux.NETLINK.ROUTE);
    try errors.check(rc);
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    const addr: linux.sockaddr.nl = .{ .pid = 0, .groups = groups };
    try errors.check(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.nl)));
    return fd;
}

const Header = linux.nlmsghdr;
const Info = linux.ifinfomsg;
const Attr = c.struct_rtattr;

fn start(w: *std.Io.Writer, kind: u16) !usize {
    const offset = w.end;
    try w.writeAll(std.mem.asBytes(&Attr{ .rta_type = kind }));
    return offset;
}

fn finish(w: *std.Io.Writer, offset: usize) !void {
    const len = w.end - offset;
    std.mem.writeInt(u16, w.buffer[offset..][0..2], @intCast(len), native_endian);
    try w.splatByteAll(0, std.mem.alignForward(usize, len, 4) - len);
}

fn attr(w: *std.Io.Writer, kind: u16, bytes: []const u8) !void {
    const offset = try start(w, kind);
    try w.writeAll(bytes);
    try finish(w, offset);
}

fn request(w: *std.Io.Writer, response: []u8) ![]const u8 {
    const fd = try socket(0);
    defer _ = linux.close(fd);
    const kernel: linux.sockaddr.nl = .{ .pid = 0, .groups = 0 };
    std.mem.writeInt(u32, w.buffer[0..4], @intCast(w.end), native_endian);
    while (true) {
        const sent = linux.sendto(fd, w.buffer.ptr, w.end, 0, @ptrCast(&kernel), @sizeOf(linux.sockaddr.nl));
        if (linux.errno(sent) == .INTR) continue;
        try errors.check(sent);
        break;
    }
    var sender: linux.sockaddr.nl = undefined;
    const n = while (true) {
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.nl);
        const received = linux.recvfrom(fd, response.ptr, response.len, linux.MSG.TRUNC, @ptrCast(&sender), &len);
        if (linux.errno(received) == .INTR) continue;
        try errors.check(received);
        break received;
    };
    if (n > response.len or n < @sizeOf(Header) or sender.pid != 0) return error.InvalidNetlinkReply;
    const msg = std.mem.bytesToValue(Header, response[0..@sizeOf(Header)]);
    if (msg.len < @sizeOf(Header) or msg.len > n or msg.seq != 1) return error.InvalidNetlinkReply;
    const payload = response[@sizeOf(Header)..msg.len];
    if (msg.type == .ERROR) {
        if (payload.len < 4) return error.InvalidNetlinkReply;
        try errors.check(std.mem.bytesToValue(i32, payload[0..4]));
        return &.{};
    }
    if (msg.type != .RTM_NEWLINK) return error.InvalidNetlinkReply;
    return payload;
}

pub fn createLink(io: std.Io, ns_fd: i32, netkit: bool) !void {
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const hdr: Header = .{
        .type = .RTM_NEWLINK,
        .flags = linux.NLM_F_REQUEST | linux.NLM_F_ACK | linux.NLM_F_CREATE | linux.NLM_F_EXCL,
        .seq = 1,
        .pid = 0,
        .len = 0,
    };
    const info = std.mem.zeroes(Info);
    try w.writeAll(std.mem.asBytes(&hdr));
    try w.writeAll(std.mem.asBytes(&info));
    try attr(&w, c.IFLA_IFNAME, host ++ "\x00");
    try attr(&w, c.IFLA_ADDRESS, &c.engwiz_host_mac);
    const link = try start(&w, c.IFLA_LINKINFO);
    try attr(&w, c.IFLA_INFO_KIND, if (netkit) "netkit\x00" else "veth\x00");
    const data = try start(&w, c.IFLA_INFO_DATA);
    if (netkit) {
        try attr(&w, c.IFLA_NETKIT_MODE, std.mem.asBytes(&c.NETKIT_L2));
        try attr(&w, c.IFLA_NETKIT_SCRUB, std.mem.asBytes(&c.NETKIT_SCRUB_NONE));
        try attr(&w, c.IFLA_NETKIT_PEER_SCRUB, std.mem.asBytes(&c.NETKIT_SCRUB_NONE));
    }
    const other = try start(&w, if (netkit) c.IFLA_NETKIT_PEER_INFO else c.VETH_INFO_PEER);
    try w.writeAll(std.mem.asBytes(&info));
    try attr(&w, c.IFLA_IFNAME, peer ++ "\x00");
    try attr(&w, c.IFLA_ADDRESS, &c.engwiz_peer_mac);
    try attr(&w, c.IFLA_NET_NS_FD, std.mem.asBytes(&ns_fd));
    try finish(&w, other);
    try finish(&w, data);
    try finish(&w, link);
    var ack: [1024]u8 = undefined;
    // After SIGKILL the old netns may still own the name. Keep EXCL and
    // allow up to 50 ms of backoff; never delete a link we did not create.
    var retries: usize = 0;
    while (true) {
        _ = request(&w, &ack) catch |err| {
            if (err != error.EEXIST or retries == 5) return err;
            retries += 1;
            try std.Io.sleep(io, .fromMilliseconds(10), .boot);
            continue;
        };
        return;
    }
}

// Socket lookup helpers take a network namespace ID relative to the host, not a cookie.
pub fn peerNsid(index: u32) !u32 {
    var buf: [@sizeOf(Header) + @sizeOf(Info)]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const hdr: Header = .{ .type = .RTM_GETLINK, .flags = linux.NLM_F_REQUEST, .seq = 1, .pid = 0, .len = 0 };
    var info = std.mem.zeroes(Info);
    info.index = @intCast(index);
    try w.writeAll(std.mem.asBytes(&hdr));
    try w.writeAll(std.mem.asBytes(&info));
    var response: [16384]u8 = undefined;
    const payload = try request(&w, &response);
    if (payload.len < @sizeOf(Info)) return error.InvalidNetlinkReply;
    var attrs = payload[@sizeOf(Info)..];
    while (attrs.len >= @sizeOf(Attr)) {
        const a = std.mem.bytesToValue(Attr, attrs[0..@sizeOf(Attr)]);
        const size = std.mem.alignForward(usize, a.rta_len, 4);
        if (a.rta_len < @sizeOf(Attr) or size > attrs.len) return error.InvalidNetlinkReply;
        if (a.rta_type == c.IFLA_LINK_NETNSID and a.rta_len == 8) {
            const id = std.mem.bytesToValue(i32, attrs[4..8]);
            if (id >= 0) return @intCast(id);
        }
        attrs = attrs[size..];
    }
    return error.MissingPeerNsid;
}

pub fn subscribeAddresses() !i32 {
    return socket(c.RTMGRP_IPV4_IFADDR | c.RTMGRP_IPV6_IFADDR);
}

// Notifications are invalidations. Resnapshot on overflow too, so shared addresses survive deletes.
pub fn drainAddresses(fd: i32) !void {
    var byte: [1]u8 = undefined;
    while (true) {
        const n = linux.recvfrom(fd, &byte, 1, linux.MSG.DONTWAIT | linux.MSG.TRUNC, null, null);
        switch (linux.errno(n)) {
            .SUCCESS, .INTR, .NOBUFS => continue,
            .AGAIN => return,
            else => |err| return errors.fromErrno(err),
        }
    }
}
