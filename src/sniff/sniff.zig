const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const HostName = std.Io.net.HostName;
const tcp = std.os.linux.IPPROTO.TCP;
const udp = std.os.linux.IPPROTO.UDP;
const Quic = @import("quic.zig");
const parse = @import("parse.zig");
const tls = @import("tls.zig");
const http = @import("http.zig");
const bittorrent = @import("bittorrent.zig");
const datagram = @import("datagram.zig");

pub const Protocol = enum {
    tls,
    http,
    quic,
    dtls,
    bittorrent,
    stun,
    ntp,

    pub fn supports(self: Protocol, l4: u8) bool {
        return switch (self) {
            .tls, .http => l4 == tcp,
            .quic, .dtls, .ntp => l4 == udp,
            .bittorrent, .stun => l4 == tcp or l4 == udp,
        };
    }

    pub fn hasDomain(self: Protocol) bool {
        return switch (self) {
            .tls, .http, .quic, .dtls => true,
            .bittorrent, .stun, .ntp => false,
        };
    }

    pub fn supportsDestinationSniff(self: Protocol) bool {
        return switch (self) {
            .tls, .http, .quic => true,
            .dtls, .bittorrent, .stun, .ntp => false,
        };
    }
};

pub const PortRange = struct { first: u16, last: u16 };
pub const Entry = struct {
    protocol: Protocol,
    ports: []const PortRange = &.{},

    pub fn accepts(self: Entry, l4: u8, port: u16) bool {
        if (!self.protocol.supports(l4)) return false;
        for (self.ports) |range| {
            if (port >= range.first and port <= range.last) return true;
        }
        return self.ports.len == 0;
    }
};

pub const Result = union(enum) {
    found: struct { protocol: Protocol, domain: ?[]const u8 },
    need_more,
    not_applicable,
};

pub fn clientHello(body: []const u8) Result {
    const domain = tls.clientHello(body) catch return .not_applicable;
    return .{ .found = .{ .protocol = .tls, .domain = domain } };
}

pub const Session = struct {
    entries: []const Entry,
    l4: u8,
    port: u16,
    deadline_ms: i64,
    engine: Engine = .{},

    pub fn deinit(self: *Session, gpa: Allocator) void {
        self.engine.deinit(gpa);
    }

    pub fn feed(self: *Session, gpa: Allocator, now_ms: i64, bytes: []const u8) !Result {
        return self.feedLimited(gpa, now_ms, bytes, std.math.maxInt(usize));
    }

    pub fn feedLimited(self: *Session, gpa: Allocator, now_ms: i64, bytes: []const u8, room: usize) !Result {
        if (now_ms >= self.deadline_ms) return .not_applicable;
        return self.engine.feedLimited(gpa, self.entries, self.l4, self.port, bytes, room);
    }
};

pub const Engine = struct {
    const Datagram = union(enum) { none, quic: *Quic, dtls: *tls.Dtls };

    datagram: Datagram = .none,
    name: [HostName.max_len]u8 = undefined,

    pub fn bufferedBytes(self: *const Engine) usize {
        return switch (self.datagram) {
            .none => 0,
            inline else => |state| @sizeOf(@TypeOf(state.*)),
        };
    }

    pub fn deinit(self: *Engine, gpa: Allocator) void {
        switch (self.datagram) {
            .none => {},
            inline else => |state| gpa.destroy(state),
        }
        self.datagram = .none;
    }

    fn reassemble(self: *Engine, comptime protocol: Protocol, gpa: Allocator, bytes: []const u8, room: usize) !parse.Result {
        const tag = @tagName(protocol);
        const State = std.meta.Child(@FieldType(Datagram, tag));
        var first: State = if (State == Quic) .{} else .init();
        const state = switch (self.datagram) {
            .none => &first,
            inline else => |saved| if (@TypeOf(saved) == *State) saved else return .not_applicable,
        };
        const result: parse.Result = switch (State) {
            Quic => switch (state.feed(bytes)) {
                .hello => |body| tls.datagramHello(.quic, body, &self.name) catch .not_applicable,
                .need_more => .need_more,
                .not_applicable => .not_applicable,
            },
            tls.Dtls => state.feed(bytes, &self.name) catch .not_applicable,
            else => @compileError("unsupported reassembly state"),
        };
        if (result == .need_more and state == &first) {
            std.debug.assert(self.datagram == .none);
            if (room < @sizeOf(State)) return error.ReassemblyLimit;
            const saved = try gpa.create(State);
            saved.* = first;
            self.datagram = @unionInit(Datagram, tag, saved);
        }
        return result;
    }

    // Feed the cumulative TCP prefix or one UDP datagram. A domain borrows
    // the input or this flow's state until the next feed.
    pub fn feed(self: *Engine, gpa: Allocator, entries: []const Entry, l4: u8, port: u16, bytes: []const u8) !Result {
        return self.feedLimited(gpa, entries, l4, port, bytes, std.math.maxInt(usize));
    }

    fn feedLimited(self: *Engine, gpa: Allocator, entries: []const Entry, l4: u8, port: u16, bytes: []const u8, room: usize) !Result {
        for (entries) |entry| {
            if (!entry.accepts(l4, port)) continue;
            const result: parse.Result = switch (entry.protocol) {
                .tls => tls.detect(bytes, &self.name),
                inline .quic, .dtls => |protocol| self.reassemble(protocol, gpa, bytes, room) catch |err| switch (err) {
                    error.ReassemblyLimit => return .not_applicable,
                    error.OutOfMemory => return err,
                },
                .http => http.detect(bytes),
                .bittorrent => bittorrent.detect(l4, bytes),
                .stun => datagram.stun(l4, bytes),
                .ntp => datagram.ntp(bytes),
            };
            switch (result) {
                .found => |domain| {
                    std.debug.assert(domain == null or entry.protocol.hasDomain());
                    return .{ .found = .{ .protocol = entry.protocol, .domain = domain } };
                },
                .need_more => return .need_more,
                .not_applicable => continue,
            }
        }
        return .not_applicable;
    }
};

test {
    _ = @import("sniff_test.zig");
}
