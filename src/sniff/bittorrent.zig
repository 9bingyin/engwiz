const std = @import("std");
const mem = std.mem;
const parse = @import("parse.zig");
const Result = parse.Result;
const prefix = parse.prefix;
const udp = std.os.linux.IPPROTO.UDP;
const digits = parse.digits;

pub fn detect(l4: u8, bytes: []const u8) Result {
    if (l4 == udp) return if (utp(bytes) or dht(bytes)) .{ .found = null } else .not_applicable;
    const expected = "\x13BitTorrent protocol";
    if (!prefix(bytes, expected)) return .not_applicable;
    return if (bytes.len < expected.len) .need_more else .{ .found = null };
}

fn utp(b: []const u8) bool {
    if (b.len < 20 or b[0] != 0x41) return false;
    var kind = b[1];
    var rest = b[20..];
    while (kind != 0) {
        if (rest.len < 2 or rest[1] > rest.len - 2) return false;
        if (kind == 1 and (rest[1] == 0 or rest[1] % 4 != 0)) return false;
        kind = rest[0];
        rest = rest[2..][rest[1]..];
    }
    return rest.len == 0;
}

const Bencode = struct {
    rest: []const u8,

    fn string(self: *Bencode) ?[]const u8 {
        const size, const tail = mem.cutScalar(u8, self.rest, ':') orelse return null;
        if (!digits(size) or (size.len > 1 and size[0] == '0')) return null;
        const len = std.fmt.parseUnsigned(usize, size, 10) catch return null;
        if (len > tail.len) return null;
        self.rest = tail[len..];
        return tail[0..len];
    }

    fn node(self: *Bencode) bool {
        self.rest = mem.cutPrefix(u8, self.rest, "d") orelse return false;
        var seen_id = false;
        while (self.rest.len != 0 and self.rest[0] != 'e') {
            const key = self.string() orelse return false;
            if (mem.eql(u8, key, "id")) {
                if (seen_id or (self.string() orelse return false).len != 20) return false;
                seen_id = true;
            } else if (!self.skip(15)) return false;
        }
        self.rest = mem.cutPrefix(u8, self.rest, "e") orelse return false;
        return seen_id;
    }

    fn errorList(self: *Bencode) bool {
        self.rest = mem.cutPrefix(u8, self.rest, "l") orelse return false;
        if (!self.integer() or self.string() == null) return false;
        self.rest = mem.cutPrefix(u8, self.rest, "e") orelse return false;
        return true;
    }

    fn integer(self: *Bencode) bool {
        const body = mem.cutPrefix(u8, self.rest, "i") orelse return false;
        const number, const tail = mem.cutScalar(u8, body, 'e') orelse return false;
        self.rest = tail;
        const magnitude = mem.cutPrefix(u8, number, "-") orelse number;
        return digits(magnitude) and (magnitude[0] != '0' or number.len == 1);
    }

    fn skip(self: *Bencode, depth: u8) bool {
        if (self.rest.len == 0 or depth == 0) return false;
        const kind = self.rest[0];
        switch (kind) {
            'i' => return self.integer(),
            'd', 'l' => {
                self.rest = self.rest[1..];
                while (self.rest.len > 0) {
                    if (self.rest[0] == 'e') {
                        self.rest = self.rest[1..];
                        return true;
                    }
                    if (kind == 'd' and self.string() == null) return false;
                    if (!self.skip(depth - 1)) return false;
                }
                return false;
            },
            else => return self.string() != null,
        }
    }
};

fn dht(b: []const u8) bool {
    var decoder = Bencode{ .rest = mem.cutPrefix(u8, b, "d") orelse return false };
    var transaction = false;
    var message: u8 = 0;
    var payload: u8 = 0;
    var args = false;
    while (decoder.rest.len != 0 and decoder.rest[0] != 'e') {
        const key = decoder.string() orelse return false;
        const field = if (key.len == 1) key[0] else 0;
        switch (field) {
            't' => {
                if (transaction or (decoder.string() orelse return false).len == 0) return false;
                transaction = true;
            },
            'y' => {
                const value = decoder.string() orelse return false;
                if (message != 0 or value.len != 1 or value[0] == 0) return false;
                message = value[0];
            },
            'q', 'r', 'e' => {
                if (payload != 0) return false;
                payload = field;
                const valid = switch (field) {
                    'q' => (decoder.string() orelse return false).len != 0,
                    'r' => decoder.node(),
                    else => decoder.errorList(),
                };
                if (!valid) return false;
            },
            'a' => {
                if (args or !decoder.node()) return false;
                args = true;
            },
            else => if (!decoder.skip(16)) return false,
        }
    }
    return transaction and message == payload and payload != 0 and
        (message == 'q') == args and mem.eql(u8, decoder.rest, "e");
}
