const std = @import("std");
const t = std.testing;
const routing = @import("policy.zig");
const Match = routing.Match;
const Bitmap = @import("../net/abi.zig").Bitmap;
const Text = []const u8;

const Rule = struct {
    kind: routing.DomainKind,
    value: Text,
    hits: Match,

    fn matches(self: Rule, name: Text) bool {
        const key = self.value;
        if (self.kind == .keyword) return std.ascii.findIgnoreCase(name, key) != null;
        if (std.ascii.eqlIgnoreCase(name, key)) return self.kind != .subdomain;
        return self.kind != .exact and name.len > key.len and name[name.len - key.len - 1] == '.' and std.ascii.endsWithIgnoreCase(name, key);
    }
};

fn check(gpa: std.mem.Allocator, rules: []const Rule, hosts: []const Text) !void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var policy = routing.Policy.init(gpa);
    defer policy.deinit();
    for (rules) |rule| try policy.addDomain(arena.allocator(), rule.kind, rule.value, rule.hits);
    try policy.finish(arena.allocator());
    try t.expect(policy.building == null);
    for (hosts) |host| {
        const name = std.mem.trimEnd(u8, host, ".");
        var expected: Match = .{};
        for (rules) |rule| {
            if (!rule.matches(name)) continue;
            for (&expected.bits.words, rule.hits.bits.words) |*word, bits| word.* |= bits;
            expected.skip = expected.skip or rule.hits.skip;
        }
        try t.expectEqualDeep(expected, try policy.domainHits(host));
    }
}

fn slot(i: usize) Match {
    return .{ .bits = Bitmap.single(i) };
}

test "radix splits inside labels, merging only at label boundaries" {
    const rules = [_]Rule{
        .{ .kind = .exact, .value = "a.b.com", .hits = slot(0) },
        .{ .kind = .suffix, .value = "b.com", .hits = slot(65) },
        .{ .kind = .subdomain, .value = "b.com", .hits = .{ .skip = true } },
        .{ .kind = .suffix, .value = "COM", .hits = slot(255) },
        .{ .kind = .exact, .value = "A.B.COM", .hits = slot(129) },
        .{ .kind = .exact, .value = "xa.b.com", .hits = slot(2) },
        .{ .kind = .suffix, .value = "example.com", .hits = slot(3) },
        .{ .kind = .subdomain, .value = "example.com", .hits = slot(4) },
        .{ .kind = .exact, .value = "google.com", .hits = slot(5) },
        .{ .kind = .suffix, .value = "apple.com", .hits = slot(6) },
        .{ .kind = .subdomain, .value = "ab.com", .hits = slot(7) },
    };
    try check(t.allocator, &rules, &.{ "", "COM.", "a.B.CoM..", "b.com", "ab.com", "x.ab.com", "xa.b.com", "x.a.b.com", "x.example.com", "example.com", "notexample.com", "google.com", "APPLE.com", "le.com", "apple.co", "x.google.com", "pineapple.com" });
}

test "Aho-Corasick merges overlapping matches and transitive failure outputs" {
    const keys = [_]Text{ "ab", "BC", "abc", "b", "he", "SHE", "his", "hers", "e", "ushe", "bC", "aab", "aaab" };
    var rules: [keys.len]Rule = undefined;
    for (keys, &rules, 0..) |key, *r, i| r.* = .{ .kind = .keyword, .value = key, .hits = if (i == 8) .{ .skip = true } else slot(i) };
    try check(t.allocator, &rules, &.{ "aBc.", "uSHErs", "HisHe", "b", "e", "aaaabc", "aaaaa", ".", "" });
    try check(t.allocator, &.{}, &.{ "abc", "e", "" });
}

test "domain builder releases temporary storage on allocation failure" {
    const rules = [_]Rule{
        .{ .kind = .suffix, .value = "example.com", .hits = slot(2) },
        .{ .kind = .keyword, .value = "abc", .hits = slot(0) },
        .{ .kind = .keyword, .value = "bc", .hits = slot(1) },
    };
    try t.checkAllAllocationFailures(t.allocator, check, .{ &rules, &.{"ABC.example.com"} });
}

test "large buckets preserve terminals, duplicates and shared domain and keyword outputs" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var policy = routing.Policy.init(t.allocator);
    defer policy.deinit();
    var buf: [32]u8 = undefined;
    for (0..600) |i| {
        const name = try std.mem.print(&buf, "x{d}.test", .{i});
        try policy.addDomain(a, .suffix, name, slot(0));
        try policy.addDomain(a, .suffix, name, slot(255));
        const keyword = try std.mem.print(&buf, "k{d}.test", .{i});
        try policy.addDomain(a, .keyword, keyword, slot(0));
        try policy.addDomain(a, .keyword, keyword, slot(255));
    }
    try policy.addDomain(a, .subdomain, "test", .{ .skip = true });
    try policy.addDomain(a, .keyword, "k", .{ .skip = true });
    try policy.finish(a);
    try t.expectEqual(2, policy.names.?.outputs.len);
    var both = slot(0);
    both.bits.merge(Bitmap.single(255));
    both.skip = true;
    for (0..600) |i| {
        const name = try std.mem.print(&buf, "x{d}.test", .{i});
        try t.expectEqualDeep(both, try policy.domainHits(name));
        try t.expectEqualDeep(both, try policy.domainHits(try std.mem.print(&buf, "k{d}.test.invalid", .{i})));
    }
}

test "unreferenced classical domains validate without installing an index" {
    const config = @import("../config/compile.zig");
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const prefix =
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["MATCH,direct"]},
        \\"rule_sets":{"unused":{"type":"inline","behavior":"classical","payload":["DOMAIN-KEYWORD,abc","DOMAIN,
    ;
    const suffix = "\"]}}}";
    var cfg = try config.parse(t.allocator, &arena, t.io, "cfg", prefix ++ "example.com" ++ suffix);
    defer cfg.deinit();
    try t.expectEqual(0, cfg.policy.names.?.nodes.len);
    try t.expectEqual(0, cfg.policy.names.?.states.len);
    const level = t.log_level;
    t.log_level = .err;
    defer t.log_level = level;
    try t.expectError(error.InvalidDomain, config.parse(t.allocator, &arena, t.io, "cfg", prefix ++ "x..test" ++ suffix));
}

test "domain queries cannot observe a half-built policy" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var policy = routing.Policy.init(t.allocator);
    defer policy.deinit();
    const a = arena.allocator();
    try policy.addDomain(a, .regex, "^example", slot(0));
    try policy.addDomain(a, .exact, "example.com", slot(1));
    try t.expectError(error.PolicyNotFinished, policy.domainHits("example.com"));
    try policy.finish(a);
    try t.expectEqual(3, (try policy.domainHits("example.com")).bits.words[0]);
    try t.expectError(error.PolicyNotBuilding, policy.addDomain(a, .keyword, "other", slot(2)));
}

test "failed freeze cannot publish a regex-only policy" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var policy = routing.Policy.init(t.allocator);
    defer policy.deinit();
    try policy.addDomain(arena.allocator(), .regex, "^example", slot(0));
    try policy.addDomain(arena.allocator(), .suffix, "example.com", slot(1));
    try t.expectError(error.OutOfMemory, policy.finish(t.failing_allocator));
    try t.expect(policy.building == null);
    try t.expectError(error.PolicyNotFinished, policy.domainHits("example.com"));
}

test "interleaved duplicates share storage and retain distinct match kinds" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var policy = routing.Policy.init(t.allocator);
    defer policy.deinit();
    const a = arena.allocator();
    for (0..1000) |i| {
        const key = if (i % 2 == 0) "Test" else "TEST";
        try policy.addDomain(a, .exact, key, slot(i % 2));
        try policy.addDomain(a, .suffix, key, slot(2));
        try policy.addDomain(a, .subdomain, key, slot(3));
        try policy.addDomain(a, .keyword, key, .{ .skip = true });
    }
    try t.expect(policy.building.?.bytes.items.len <= 4 * "test".len);
    try policy.finish(a);
    try t.expectEqualDeep(Match{ .bits = .{ .words = .{ 7, 0, 0, 0 } }, .skip = true }, try policy.domainHits("test"));
    try t.expectEqualDeep(Match{ .bits = .{ .words = .{ 12, 0, 0, 0 } }, .skip = true }, try policy.domainHits("a.test"));
    try t.expectEqualDeep(Match{ .skip = true }, try policy.domainHits("notest"));
}

fn largeCase(gpa: std.mem.Allocator, count: usize, kind: routing.DomainKind, seed: u16) !void {
    var names: [512][24]u8 = undefined;
    var rules: [names.len + 1]Rule = undefined;
    for (rules[0..count], 0..) |*rule, i| {
        // One outlier leaves a large second-level bucket; the odd multiplier permutes the rest.
        const n = (i * (@as(usize, seed) | 1) + seed) % names.len;
        const key = switch (i) {
            0 => "z",
            1 => if (kind == .keyword) "a." else "test",
            else => try std.mem.print(&names[i], "a.{d}.test", .{n}),
        };
        var hits = slot(n % Bitmap.capacity);
        hits.skip = n >= Bitmap.capacity;
        rule.* = .{ .kind = kind, .value = key, .hits = hits };
    }
    const pick = seed % count;
    rules[count] = .{ .kind = kind, .value = rules[pick].value, .hits = slot(129) };
    var buf: [32]u8 = undefined;
    const sub = try std.mem.print(&buf, "X.{s}.", .{rules[pick].value});
    try check(gpa, rules[0 .. count + 1], &.{ sub, rules[pick].value, rules[1].value, rules[2].value, rules[count - 1].value, "a.missing.test" });
}

test "both sides of the radix sorting threshold and large allocation rollback" {
    for ([_]routing.DomainKind{ .suffix, .keyword }) |kind| {
        for ([_]usize{ 255, 256, 257 }) |n| try largeCase(t.allocator, n, kind, 17);
        try t.checkAllAllocationFailures(t.allocator, largeCase, .{ 258, kind, 31 });
    }
}

fn fuzzIndex(_: void, smith: *t.Smith) !void {
    if (smith.boolWeighted(127, 1)) {
        const count = smith.valueRangeAtMost(u16, 255, 512);
        const kind: routing.DomainKind = if (smith.value(bool)) .keyword else .suffix;
        return largeCase(t.allocator, count, kind, smith.value(u16));
    }

    // Shared substrings produce hits, collisions and split edges even on short inputs.
    var buf: [48]u8 = undefined;
    const host = buf[0..smith.valueRangeAtMost(u8, 1, buf.len)];
    for (host, 0..) |*ch, i| {
        const alphabet = if (i != 0 and i + 1 < host.len and host[i - 1] != '.') "aAbc." else "aAbc";
        ch.* = alphabet[smith.value(u8) % alphabet.len];
    }
    var buf_rules: [24]Rule = undefined;
    const rules = buf_rules[0..smith.valueRangeAtMost(u8, 1, buf_rules.len)];
    for (rules) |*rule| {
        const kinds = [_]routing.DomainKind{ .keyword, .subdomain, .suffix, .exact };
        const kind = kinds[smith.value(u2)];
        var start = smith.valueRangeLessThan(u8, 0, @intCast(host.len));
        if (kind != .keyword and host[start] == '.') start += 1;
        var end: usize = if (smith.value(bool)) host.len else smith.valueRangeAtMost(u8, start + 1, @intCast(host.len));
        if (kind != .keyword and host[end - 1] == '.') end -= 1;
        rule.* = .{ .kind = kind, .value = host[start..end], .hits = .{ .bits = Bitmap.single(smith.value(u8)), .skip = smith.value(u3) == 0 } };
    }
    var expanded: [buf.len + 3]u8 = undefined;
    const sub = try std.mem.print(&expanded, "Z.{s}.", .{host});
    try check(t.allocator, rules, &.{ host, sub, rules[0].value, "a.b.c" });
}

test "fuzz domain radix and Aho-Corasick against linear rules" {
    try t.fuzz({}, fuzzIndex, .{});
}
