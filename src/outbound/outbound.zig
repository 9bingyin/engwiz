const std = @import("std");
const socks5 = @import("socks5.zig");

pub const Target = struct {
    ip: std.Io.net.IpAddress,
    domain: ?[]const u8 = null,
};

pub const max_udp_header = socks5.max_udp_header;
pub const Datagram = struct { target: Target, data: []const u8 };

pub const Config = union(enum) {
    socks5: socks5.Config,

    pub fn server(self: *const Config) []const u8 {
        return switch (self.*) {
            inline else => |*out| out.server,
        };
    }

    pub fn port(self: *const Config) u16 {
        return switch (self.*) {
            inline else => |*out| out.port,
        };
    }

    pub fn supportsUdp(self: *const Config) bool {
        return switch (self.*) {
            .socks5 => |*out| out.udp,
        };
    }

    pub fn validate(self: *const Config) !void {
        switch (self.*) {
            inline else => |*out| try out.validate(),
        }
    }

    pub fn sameCredentials(self: *const Config, other: *const Config) bool {
        return switch (self.*) {
            .socks5 => |*out| other.* == .socks5 and out.sameCredentials(&other.socks5),
        };
    }

    pub fn sameUdpPeer(self: *const Config, other: *const Config) bool {
        return self.supportsUdp() and other.supportsUdp() and self.sameCredentials(other);
    }

    pub fn encodeUdp(self: *const Config, buf: []u8, target: Target) !usize {
        return switch (self.*) {
            .socks5 => socks5.udpHeader(buf, target),
        };
    }

    pub fn decodeUdp(self: *const Config, packet: []const u8) !Datagram {
        return switch (self.*) {
            .socks5 => socks5.parseUdp(packet),
        };
    }
};

pub const Command = enum { connect, associate };

pub const Handshake = union(enum) {
    socks5: socks5.Handshake,

    pub fn create(gpa: std.mem.Allocator, out: *const Config, command: Command, target: Target) !*Handshake {
        const value = try init(out, command, target);
        const self = try gpa.create(Handshake);
        self.* = value;
        return self;
    }

    pub fn init(out: *const Config, command: Command, target: Target) !Handshake {
        return switch (out.*) {
            .socks5 => |*cfg| .{ .socks5 = try socks5.Handshake.init(cfg, command, target) },
        };
    }

    pub fn events(self: *const Handshake) i16 {
        return switch (self.*) {
            inline else => |*hs| hs.events(),
        };
    }

    /// A returned domain borrows this handshake's buffer.
    pub fn advance(self: *Handshake, fd: i32) !?Target {
        return switch (self.*) {
            inline else => |*hs| hs.advance(fd),
        };
    }
};
