const std = @import("std");
const routing = @import("policy.zig");
const mrs = @import("mrs.zig");
const Text = []const u8;

pub const Behavior = enum { domain, ipcidr, classical };
pub const Format = enum { text, yaml, mrs };

pub fn parse(gpa: std.mem.Allocator, behavior: Behavior, format: Format, data: Text, limit: usize, sink: anytype) !void {
    if (data.len > limit) return error.StreamTooLong;
    if (format == .mrs) {
        if (behavior == .classical) return error.InvalidMrs;
        var out = std.Io.Writer.Allocating.init(gpa);
        defer out.deinit();
        try mrs.decompress(&out, data, limit);
        return mrs.body(gpa, behavior, out.written(), sink);
    }
    if (!std.unicode.utf8ValidateSlice(data)) return error.InvalidEncoding;
    var lines = std.mem.splitScalar(u8, data, '\n');
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(gpa);
    var payload = false;
    var indent: ?usize = null;
    var found = false;
    while (lines.next()) |raw| {
        const line = std.mem.cutSuffix(u8, raw, "\r") orelse raw;
        const start = std.mem.trimStart(u8, line, " \t");
        if (start.len == 0 or start[0] == '#') continue;
        if (format == .text) {
            if (std.mem.startsWith(u8, start, "//")) continue;
            try item(behavior, start, sink);
        } else {
            const spaces = line.len - start.len;
            if (std.mem.findScalar(u8, line[0..spaces], '\t') != null) return error.InvalidYaml;
            if (!payload) {
                if (spaces != 0 or !std.mem.eql(u8, plain(start), "payload:")) return error.InvalidYaml;
                payload = true;
                continue;
            }
            if (spaces != (indent orelse spaces) or start.len < 2 or start[0] != '-' or !space(start[1])) return error.InvalidYaml;
            indent = spaces;
            const value = std.mem.trimStart(u8, start[1..], " \t");
            if (value.len == 0 or value[0] == '#') return error.InvalidYaml;
            if (value[0] == '\'' or value[0] == '"') {
                try scratch.ensureTotalCapacity(gpa, value.len);
                try item(behavior, try quoted(value, scratch.allocatedSlice()), sink);
            } else {
                try item(behavior, plain(value), sink);
            }
        }
        found = true;
    }
    if (!found) return error.EmptyRuleSet;
}

fn space(c: u8) bool {
    return c == ' ' or c == '\t';
}

fn plain(value: Text) Text {
    for (value, 0..) |c, i| {
        if (c == '#' and i > 0 and space(value[i - 1])) return std.mem.trimEnd(u8, value[0..i], " \t");
    }
    return std.mem.trimEnd(u8, value, " \t");
}

fn quoted(value: Text, buf: []u8) !Text {
    const quote = value[0];
    var i: usize = 1;
    var n: usize = 0;
    while (i < value.len) {
        const c = value[i];
        i += 1;
        if (c == quote) {
            if (quote == '\'' and i < value.len and value[i] == '\'') {
                i += 1;
            } else {
                if (plain(value[i..]).len != 0) return error.InvalidYaml;
                return buf[0..n];
            }
        } else if (c == '\\' and quote == '"') {
            if (i == value.len) return error.InvalidYaml;
            const esc = value[i];
            i += 1;
            switch (esc) {
                'x', 'u', 'U' => {
                    const size: usize = if (esc == 'x') 2 else if (esc == 'u') 4 else 8;
                    if (size > value.len - i) return error.InvalidYaml;
                    const digits = value[i..][0..size];
                    for (digits) |d| if (!std.ascii.isHex(d)) return error.InvalidYaml;
                    const cp = std.fmt.parseInt(u21, digits, 16) catch return error.InvalidYaml;
                    n += std.unicode.utf8Encode(cp, buf[n..]) catch return error.InvalidYaml;
                    i += size;
                    continue;
                },
                '"', '/', '\\', ' ' => buf[n] = esc,
                't' => buf[n] = '\t',
                else => return error.InvalidYaml,
            }
            n += 1;
            continue;
        }
        buf[n] = c;
        n += 1;
    }
    return error.InvalidYaml;
}

pub fn item(behavior: Behavior, line: Text, sink: anytype) !void {
    const value = std.mem.trim(u8, line, " \t");
    if (value.len == 0 or std.mem.findAny(u8, line, "\r\n\x00") != null) return error.InvalidRule;
    switch (behavior) {
        .domain => try domain(value, sink),
        .ipcidr => try cidr(value, false, sink),
        .classical => {
            if (std.mem.findScalar(u8, value, ',') == null) return error.InvalidRule;
            try sink.classical(std.mem.trimStart(u8, line, " \t"));
        },
    }
}

pub fn cidr(value: Text, require_v6: bool, sink: anytype) !void {
    const pair = std.mem.cutScalar(u8, value, '/') orelse return error.InvalidCidr;
    for (pair[1]) |c| if (!std.ascii.isDigit(c)) return error.InvalidCidr;
    const len = std.fmt.parseInt(u8, pair[1], 10) catch return error.InvalidCidr;
    const ip = try std.Io.net.IpAddress.parse(pair[0], 0);
    if (require_v6 and ip != .ip6) return error.InvalidCidr;
    if (ip == .ip6 and !@import("../ip.zig").validCompression(pair[0])) return error.InvalidCidr;
    switch (ip) {
        inline else => |addr| {
            if (len > addr.bytes.len * 8) return error.InvalidCidr;
            if (addr.bytes.len == 16 and len >= 96) {
                if (std.Io.net.Ip4Address.fromIp6(addr)) |v4| return sink.prefix(&v4.bytes, len - 96);
            }
            try sink.prefix(&addr.bytes, len);
        },
    }
}

fn wildcardPart(w: *std.Io.Writer, part: Text) !void {
    for (part) |ch| switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '_' => try w.writeByte(std.ascii.toLower(ch)),
        '.' => try w.writeAll("\\."),
        '?' => try w.writeByte('.'),
        else => return error.InvalidDomain,
    };
}

// Unlike domain providers, DOMAIN-WILDCARD spans label boundaries.
pub fn wildcard(raw: Text, sink: anytype) !void {
    const name = std.mem.cutSuffix(u8, raw, ".") orelse raw;
    if (name.len == 0 or name.len >= std.Io.net.HostName.max_len or
        name[0] == '.' or name[name.len - 1] == '.' or std.mem.find(u8, name, "..") != null)
        return error.InvalidDomain;

    var buf: [std.Io.net.HostName.max_len * 5 + 4]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try w.writeAll("\\A");
    var parts = std.mem.splitScalar(u8, name, '*');
    try wildcardPart(&w, parts.first());
    while (parts.next()) |part| {
        if (parts.peek() == null) {
            try w.writeAll(".*");
            try wildcardPart(&w, part);
        } else if (part.len != 0) {
            // Between stars the earliest match always suffices. Commit to it
            // so later failures cannot backtrack across all previous stars.
            try w.writeAll("(?>.*?");
            try wildcardPart(&w, part);
            try w.writeByte(')');
        }
    }
    try w.writeAll("\\z");
    try sink.domain(.regex, w.buffered());
}

fn domain(value: Text, sink: anytype) !void {
    const kind: routing.DomainKind, const raw: Text = if (std.mem.startsWith(u8, value, "+."))
        .{ .suffix, value[2..] }
    else if (value[0] == '.')
        .{ .subdomain, value[1..] }
    else
        .{ .exact, value };
    if (std.mem.findScalar(u8, raw, '*') == null) return sink.domain(kind, try routing.domainName(.exact, raw));

    var check: [std.Io.net.HostName.max_len]u8 = undefined;
    if (raw.len > check.len) return error.InvalidDomain;
    @memcpy(check[0..raw.len], raw);
    std.mem.replaceScalar(u8, check[0..raw.len], '*', 'x');
    const name = try routing.domainName(.exact, check[0..raw.len]);
    var buf: [std.Io.net.HostName.max_len * 5 + 16]u8 = undefined;
    var pattern = std.Io.Writer.fixed(&buf);
    try pattern.writeAll(switch (kind) {
        .suffix => "\\A(?:[^.]+\\.)*",
        .subdomain => "\\A(?:[^.]+\\.)+",
        else => "\\A",
    });
    var labels = std.mem.splitScalar(u8, raw[0..name.len], '.');
    while (labels.next()) |label| {
        if (std.mem.eql(u8, label, "*")) {
            try pattern.writeAll("[^.]+");
        } else {
            if (std.mem.findScalar(u8, label, '*') != null) return error.InvalidDomain;
            try pattern.writeAll(label);
        }
        if (labels.peek() != null) try pattern.writeAll("\\.");
    }
    try pattern.writeAll("\\z");
    try sink.domain(.regex, pattern.buffered());
}

const t = std.testing;
const domain_mrs = @embedFile("domain.mrs");
const ip_mrs = @embedFile("ipcidr.mrs");
const mixed_mrs = @embedFile("mixed.mrs");

const TestSink = struct {
    arena: ?std.mem.Allocator = null,
    policy: routing.Policy = .init(t.allocator),
    count: usize = 0,
    expected: []const Text = &.{},

    pub fn domain(self: *TestSink, kind: routing.DomainKind, value: Text) !void {
        if (self.arena) |a| try self.policy.addDomain(a, kind, value, .{ .skip = true });
        self.count += 1;
    }

    pub fn prefix(self: *TestSink, bytes: Text, len: u64) !void {
        if (self.arena) |a| try self.policy.addPrefix(a, bytes, len, .{ .skip = true });
        if (self.expected.len != 0) {
            const pair = std.mem.cutScalar(u8, self.expected[self.count], '/').?;
            const ip = try std.Io.net.IpAddress.parse(pair[0], 0);
            switch (ip) {
                inline else => |addr| try t.expectEqualSlices(u8, &addr.bytes, bytes),
            }
            try t.expectEqual(try std.fmt.parseInt(u64, pair[1], 10), len);
        }
        self.count += 1;
    }

    pub fn classical(self: *TestSink, value: Text) !void {
        try t.expectEqualStrings(self.expected[self.count], value);
        self.count += 1;
    }
};

test "rule set domain behavior agrees across formats" {
    const lines = "exact.example.test\n+.suffix.example.test\n.sub.example.test\n*.a.*.example.test\n";
    const yaml =
        \\payload: # domains
        \\  - "exact\u002eexample.test"
        \\  - '+.suffix.example.test' # base too
        \\  - .sub.example.test
        \\  - '*.a.*.example.test'
    ;
    for ([_]Format{ .text, .yaml, .mrs }, [_]Text{ lines, yaml, domain_mrs }) |format, data| {
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        var sink: TestSink = .{ .arena = arena.allocator() };
        defer sink.policy.deinit();
        try parse(t.allocator, .domain, format, data, 1024, &sink);
        try sink.policy.finish(arena.allocator());
        try t.expectEqual(4, sink.count);
        for ([_]Text{ "EXACT.example.test", "suffix.example.test", "a.b.suffix.example.test", "b.c.sub.example.test", "x.a.y.example.test" }) |host|
            try t.expect((try sink.policy.domainHits(host)).skip);
        for ([_]Text{ "a.exact.example.test", "sub.example.test", "a.y.example.test", "x.a.y.z.example.test", "x.a..example.test" }) |host|
            try t.expect(!(try sink.policy.domainHits(host)).skip);
    }
}

test "rule set IP closed ranges produce minimal prefixes" {
    const lines = "192.0.2.0/24\n198.51.100.1/32\n198.51.100.2/31\n::2/128\n2001:db8::/32\nffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128\n";
    const yaml = "payload:\n- 192.0.2.0/24\n- '198.51.100.1/32'\n- 198.51.100.2/31\n- ::2/128\n- \"2001:db8::/32\"\n- ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128";
    for ([_]Format{ .text, .yaml, .mrs }, [_]Text{ lines, yaml, ip_mrs }) |format, data| {
        var sink: TestSink = .{ .expected = &.{ "192.0.2.0/24", "198.51.100.1/32", "198.51.100.2/31", "::2/128", "2001:db8::/32", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128" } };
        try parse(t.allocator, .ipcidr, format, data, 1024, &sink);
        try t.expectEqual(sink.expected.len, sink.count);
    }
}

test "Mihomo mixed IP ranges and mapped CIDRs agree across formats" {
    const lines = "::1/128\n::ffff:192.0.2.0/120\n2001:db8::/32\n";
    const yaml = "payload:\n- ::1/128\n- '::ffff:c000:200/120'\n- 2001:db8::/32";
    for ([_]Format{ .text, .yaml, .mrs }, [_]Text{ lines, yaml, mixed_mrs }) |format, data| {
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        var sink: TestSink = .{ .arena = arena.allocator(), .expected = &.{ "::1/128", "192.0.2.0/24", "2001:db8::/32" } };
        defer sink.policy.deinit();
        try parse(t.allocator, .ipcidr, format, data, 512, &sink);
        try t.expectEqual(sink.expected.len, sink.count);
        try sink.policy.finish(arena.allocator());
        try t.expect(sink.policy.matchIp(.{ .version = 4, .ip = .{ .bytes = .{ 192, 0, 2, 7 } ++ @as([12]u8, @splat(0)) } }).skip);
        try t.expect(!sink.policy.matchIp(.{ .version = 4, .ip = .{ .bytes = .{ 192, 0, 3, 7 } ++ @as([12]u8, @splat(0)) } }).skip);
    }
}

test "mapped CIDRs convert only within the IPv4 address space" {
    var sink: TestSink = .{ .expected = &.{ "::ffff:0:0/95", "0.0.0.0/0", "192.0.2.1/32" } };
    try parse(t.allocator, .ipcidr, .text, "::ffff:0:0/95\n::ffff:0:0/96\n::ffff:192.0.2.1/128", 512, &sink);
    try t.expectEqual(sink.expected.len, sink.count);
}

test "rule set preserves process names and quoted scalars" {
    var sink: TestSink = .{ .expected = &.{ "PROCESS-NAME, a,b  ", "PROCESS-NAME,it’s' ", "PROCESS-NAME,a\"b\\c", "DOMAIN,x.test" } };
    try parse(t.allocator, .classical, .text, " // comment\r\n\t# ignored\n \n  PROCESS-NAME, a,b  \r\n", 256, &sink);
    const yaml =
        \\payload:
        \\ - 'PROCESS-NAME,it’s'' ' # comment
        \\ - "PROCESS-NAME,a\"b\\c"
        \\ - DOMAIN,x.test # comment
    ;
    try parse(t.allocator, .classical, .yaml, yaml, 256, &sink);
    try t.expectEqual(sink.expected.len, sink.count);
}

test "rule set rejects empty updates, broken scalars and invalid items" {
    var sink: TestSink = .{};
    try t.expectError(error.EmptyRuleSet, parse(t.allocator, .domain, .text, " \n# none\n// none", 256, &sink));
    try t.expectError(error.EmptyRuleSet, parse(t.allocator, .domain, .yaml, "payload:\n # none", 256, &sink));
    for ([_]Text{ "- foo", "payload:\n -", "payload:\n - 'abc", "payload:\n - 'abc'x", "payload:\n - \"\\uD800\"", "payload:\n - \"\\q\"", "payload:\n - a\n  - b" }) |data|
        try t.expectError(error.InvalidYaml, parse(t.allocator, .domain, .yaml, data, 256, &sink));
    for ([_]Text{ "+.", "..example", "+..example", "a*b.example", "a.*b.test", "x..test" }) |line|
        try t.expectError(error.InvalidDomain, item(.domain, line, &sink));
    for ([_]Text{ "1.2.3.4", "1.2.3.4/33", "::/129", "::/1_0", "::/-1", "0:0::0:0:0:ffff:c000:201/96" }) |line|
        try t.expectError(error.InvalidCidr, item(.ipcidr, line, &sink));
}

test "mrs checks frame boundary, checksum and output limit" {
    var sink: TestSink = .{};
    for (0..domain_mrs.len) |i|
        try t.expectError(error.InvalidMrs, parse(t.allocator, .domain, .mrs, domain_mrs[0..i], 512, &sink));
    var damaged = domain_mrs.*;
    damaged[damaged.len - 1] ^= 1;
    try t.expectError(error.InvalidMrs, parse(t.allocator, .domain, .mrs, &damaged, 512, &sink));
    try t.expectError(error.InvalidMrs, parse(t.allocator, .domain, .mrs, domain_mrs ++ domain_mrs, 512, &sink));
    try t.expectError(error.InvalidMrs, parse(t.allocator, .ipcidr, .mrs, domain_mrs, 512, &sink));
    try t.expectError(error.InvalidMrs, parse(t.allocator, .classical, .mrs, domain_mrs, 512, &sink));
    try t.expectError(error.StreamTooLong, parse(t.allocator, .domain, .mrs, domain_mrs, domain_mrs.len - 1, &sink));
    try t.expectError(error.StreamTooLong, parse(t.allocator, .ipcidr, .mrs, ip_mrs, 189, &sink));
    try t.expectEqual(0, sink.count);
    try parse(t.allocator, .ipcidr, .mrs, ip_mrs, 190, &sink);
}

test "mrs bounds the Zstd window independently of actual output length" {
    var frame = ip_mrs.*;
    var sink: TestSink = .{};
    frame[5] = (24 - 10) << 3; // 16 MiB window, 190 bytes of output.
    try parse(t.allocator, .ipcidr, .mrs, &frame, 16 * 1024 * 1024, &sink);
    frame[5] += 1;
    try t.expectError(error.InvalidMrs, parse(t.allocator, .ipcidr, .mrs, &frame, 16 * 1024 * 1024, &sink));
    frame[5] = (27 - 10) << 3;
    try t.expectError(error.InvalidMrs, parse(t.allocator, .ipcidr, .mrs, &frame, 64 * 1024 * 1024, &sink));
}

test "mrs rejects malformed LOUDS and impossible lengths" {
    var out = std.Io.Writer.Allocating.init(t.allocator);
    defer out.deinit();
    try mrs.decompress(&out, domain_mrs, 512);
    const data = out.written();
    var sink: TestSink = .{};
    // Header, reserved size, bitmap lengths, root terminal, root delimiter, padding and edge count.
    for ([_]usize{ 3, 5, 13, 22, 37, 38, 53, 54, 62 }) |i| {
        const mask: u8 = if (i == 5) 0x80 else 1;
        data[i] ^= mask;
        defer data[i] ^= mask;
        try t.expectError(error.InvalidMrs, mrs.body(t.allocator, .domain, data, &sink));
    }
}

test "mrs checks range order within each family across intervening ranges" {
    var out = std.Io.Writer.Allocating.init(t.allocator);
    defer out.deinit();
    try mrs.decompress(&out, mixed_mrs, 512);
    const data = out.written();
    const first = data[30..62];
    const second = data[62..94];
    const third = data[94..126];
    var sink: TestSink = .{};
    @memcpy(third, first);
    try t.expectError(error.InvalidMrs, mrs.body(t.allocator, .ipcidr, data, &sink));
    @memset(third, 0);
    try t.expectError(error.InvalidMrs, mrs.body(t.allocator, .ipcidr, data, &sink));
    std.mem.swap([32]u8, first, second);
    @memcpy(third, first);
    try t.expectError(error.InvalidMrs, mrs.body(t.allocator, .ipcidr, data, &sink));
}

test "mrs IPv6 full space and invalid intervals" {
    var out = std.Io.Writer.Allocating.init(t.allocator);
    defer out.deinit();
    try mrs.decompress(&out, ip_mrs, 512);
    const data = out.written()[0..62];
    data[29] = 1;
    @memset(data[30..46], 0);
    @memset(data[46..], 0xff);
    var sink: TestSink = .{ .expected = &.{"::/0"} };
    try mrs.body(t.allocator, .ipcidr, data, &sink);
    try t.expectEqual(1, sink.count);
    data[40] = 0xff;
    data[41] = 0xff;
    try t.expectError(error.InvalidMrs, mrs.body(t.allocator, .ipcidr, data, &sink));
    @memset(data[46..], 0);
    try t.expectError(error.InvalidMrs, mrs.body(t.allocator, .ipcidr, data, &sink));
    data[40] = 0;
    data[41] = 0;
    data[45] = 1;
    try t.expectError(error.InvalidMrs, mrs.body(t.allocator, .ipcidr, data, &sink));
}

test "digit-leading domains parse and match in yaml rule sets (dae #602)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var sink: TestSink = .{ .arena = arena.allocator() };
    defer sink.policy.deinit();
    try parse(t.allocator, .domain, .yaml, "payload:\n  - 163.com\n  - +.360.test\n", 1024, &sink);
    try sink.policy.finish(arena.allocator());
    try t.expectEqual(2, sink.count);
    for ([_]Text{ "163.com", "360.test", "a.360.test" }) |host|
        try t.expect((try sink.policy.domainHits(host)).skip);
    for ([_]Text{ "a.163.com", "not360.test" }) |host|
        try t.expect(!(try sink.policy.domainHits(host)).skip);
}

test "fuzz mrs" {
    var domains = std.Io.Writer.Allocating.init(t.allocator);
    defer domains.deinit();
    var ips = std.Io.Writer.Allocating.init(t.allocator);
    defer ips.deinit();
    try mrs.decompress(&domains, domain_mrs, 512);
    try mrs.decompress(&ips, ip_mrs, 512);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var seeds: [4]Text = undefined;
    for (&seeds, [_]Text{ domain_mrs, ip_mrs, domains.written(), ips.written() }) |*seed, bytes|
        seed.* = try std.mem.concat(arena.allocator(), u8, &.{ "\xff\xff\xff\xff", bytes });
    try t.fuzz({}, fuzzMrs, .{ .corpus = &seeds });
}

fn fuzzMrs(_: void, smith: *t.Smith) !void {
    var buf: [65535]u8 = undefined;
    const data = buf[0..smith.slice(&buf)];
    var sink: TestSink = .{};
    var out = std.Io.Writer.Allocating.init(t.allocator);
    defer out.deinit();
    const raw = if (std.mem.startsWith(u8, data, "MRS")) data else blk: {
        mrs.decompress(&out, data, buf.len) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return,
        };
        break :blk out.written();
    };
    const behavior: Behavior = if (raw.len > 4 and raw[4] == 1) .ipcidr else .domain;
    mrs.body(t.allocator, behavior, raw, &sink) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    };
}
