const std = @import("std");
const routing = @import("routing.zig");
const Match = routing.Match;
const Kind = routing.DomainKind;
const Allocator = std.mem.Allocator;
const Text = []const u8;

// Siblings are contiguous, sorted by the first byte of the edge.
const Branch = struct {
    first: u32 = 0,
    count: u16 = 0,
    byte: u8 = 0,
    tail_len: u8 = 0,

    fn child(self: Branch, nodes: anytype, byte: u8) ?u32 {
        const T = @TypeOf(nodes[0]);
        const children = nodes[self.first..][0..self.count];
        const offset = std.sort.binarySearch(T, children, byte, struct {
            fn order(ch: u8, node: T) std.math.Order {
                return std.math.order(ch, node.branch.byte);
            }
        }.order) orelse return null;
        return self.first + @as(u32, @intCast(offset));
    }
};

const Domain = struct {
    branch: Branch = .{},
    offset: u32 = 0,
    output: u32 = 0,
    below: u32 = 0,
};

const State = struct {
    branch: Branch = .{},
    fail: u32 = 0,
    output: u32 = 0,

    fn advance(states: []const State, from: u32, byte: u8) u32 {
        var i = from;
        while (true) {
            if (states[i].branch.child(states, byte)) |next| return next;
            if (i == 0) return 0;
            i = states[i].fail;
        }
    }
};

pub const Index = struct {
    nodes: []const Domain = &.{},
    tails: Text = "",
    states: []const State = &.{},
    outputs: []const Match = &.{},

    pub fn lookup(self: Index, name: Text) Match {
        var result: Match = .{};
        if (self.nodes.len != 0) {
            var node = self.nodes[0];
            var rest = name;
            while (rest.len != 0) {
                const i = node.branch.child(self.nodes, rest[rest.len - 1]) orelse break;
                node = self.nodes[i];
                const tail = self.tails[node.offset..][0..node.branch.tail_len];
                rest = std.mem.cutSuffix(u8, rest[0 .. rest.len - 1], tail) orelse break;
                if (rest.len == 0) {
                    if (node.output != 0) result.merge(self.outputs[node.output - 1]);
                } else if (rest[rest.len - 1] == '.' and node.below != 0) result.merge(self.outputs[node.below - 1]);
            }
        }
        if (self.states.len != 0) {
            var i: u32 = 0;
            for (name) |byte| {
                i = State.advance(self.states, i, byte);
                const id = self.states[i].output;
                if (id != 0) result.merge(self.outputs[id - 1]);
            }
        }
        return result;
    }
};

const Entry = struct {
    start: u32,
    id: u32,
    len: u8,
    kind: Kind,

    fn key(self: Entry, bytes: Text) Text {
        return bytes[self.start..][0..self.len];
    }

    const alphabet = 256;

    // Validation excludes NUL, so bucket zero sorts terminals before children.
    fn bucket(self: Entry, bytes: Text, depth: usize) u8 {
        return if (depth == self.len) 0 else self.key(bytes)[depth];
    }

    fn sort(bytes: Text, input: []Entry, scratch: []Entry, offset: usize) void {
        var entries = input;
        var depth = offset;
        while (entries.len > alphabet) {
            var shared = entries[0].key(bytes)[depth..];
            for (entries[1..]) |e| {
                if (shared.len == 0) break;
                if (std.mem.findDiff(u8, shared, e.key(bytes)[depth..])) |n| shared = shared[0..n];
            }
            const split = depth + shared.len;
            var ends: [alphabet]u32 = @splat(0);
            for (entries) |e| ends[e.bucket(bytes, split)] += 1;
            var start: u32 = 0;
            for (&ends) |*n| {
                const count = n.*;
                n.* = start;
                start += count;
            }
            for (entries) |e| {
                const i = e.bucket(bytes, split);
                scratch[ends[i]] = e;
                ends[i] += 1;
            }
            @memcpy(entries, scratch[0..entries.len]);
            depth = split + 1;
            // Recurse only on buckets at most half the size of this range.
            var largest: []Entry = &.{};
            for (ends[0 .. ends.len - 1], ends[1..]) |a, b| {
                if (b - a <= 1) continue;
                var child = entries[a..b];
                if (child.len > largest.len) std.mem.swap([]Entry, &child, &largest);
                if (child.len != 0) sort(bytes, child, scratch, depth);
            }
            entries = largest;
        }
        const context = .{ .bytes = bytes, .depth = depth };
        std.mem.sortUnstable(Entry, entries, context, struct {
            fn less(ctx: @TypeOf(context), a: Entry, b: Entry) bool {
                return std.mem.lessThan(u8, a.key(ctx.bytes)[ctx.depth..], b.key(ctx.bytes)[ctx.depth..]);
            }
        }.less);
    }
};

test "radix sort handles a 255-byte chain with a skewed final bucket" {
    const t = std.testing;
    const keys = try t.allocator.alloc([255]u8, 257);
    defer t.allocator.free(keys);
    var entries: [511]Entry = undefined;
    var scratch: [entries.len]Entry = undefined;
    // Every prefix is a terminal; the last 256 keys keep the chain above the radix cutoff.
    keys[0] = @splat('a');
    for (entries[0..255], 1..) |*e, len| {
        e.* = .{ .start = 0, .len = @intCast(len), .kind = .keyword, .id = 0 };
    }
    for (entries[255..], keys[1..], 0..) |*e, *key, i| {
        key.* = keys[0];
        key[253] = 'b' + @as(u8, @intCast(i / 16));
        key[254] = 'b' + @as(u8, @intCast(i % 16));
        e.* = .{ .start = @intCast((i + 1) * key.len), .len = key.len, .kind = .keyword, .id = 0 };
    }
    std.mem.reverse(Entry, &entries);
    const bytes = std.mem.sliceAsBytes(keys);
    Entry.sort(bytes, &entries, &scratch, 0);
    for (entries[0 .. entries.len - 1], entries[1..]) |a, b| {
        try t.expect(std.mem.lessThan(u8, a.key(bytes), b.key(bytes)));
    }
}

// Temporary keys are indices, not slices: both arrays can move during insertion.
const EntryContext = struct {
    bytes: Text,
    entries: []const Entry,

    pub fn hash(ctx: EntryContext, i: u32) u64 {
        const e = ctx.entries[i];
        return std.hash.Wyhash.hash(@backingInt(e.kind), e.key(ctx.bytes));
    }

    pub fn eql(ctx: EntryContext, i: u32, j: u32) bool {
        const a = ctx.entries[i];
        const b = ctx.entries[j];
        return a.kind == b.kind and std.mem.eql(u8, a.key(ctx.bytes), b.key(ctx.bytes));
    }
};

const Seen = std.HashMapUnmanaged(u32, void, EntryContext, std.hash_map.default_max_load_percentage);

pub const Builder = struct {
    gpa: Allocator,
    bytes: std.ArrayList(u8) = .empty,
    domains: std.ArrayList(Entry) = .empty,
    keywords: std.ArrayList(Entry) = .empty,
    domain_ids: Seen = .empty,
    keyword_ids: Seen = .empty,
    outputs: std.array_hash_map.Auto(Match, u32) = .empty,

    pub fn deinit(self: *Builder) void {
        self.domain_ids.deinit(self.gpa);
        self.keyword_ids.deinit(self.gpa);
        self.bytes.deinit(self.gpa);
        self.domains.deinit(self.gpa);
        self.keywords.deinit(self.gpa);
        self.outputs.deinit(self.gpa);
    }

    fn intern(self: *Builder, hits: Match) !u32 {
        const result = try self.outputs.getOrPut(self.gpa, hits);
        return @intCast(result.index + 1);
    }

    fn merge(self: *Builder, a: u32, b: u32) !u32 {
        if (a == 0) return b;
        if (b == 0 or a == b) return a;
        var hits = self.outputs.keys()[a - 1];
        hits.merge(self.outputs.keys()[b - 1]);
        return self.intern(hits);
    }

    pub fn add(self: *Builder, kind: Kind, name: Text, hits: Match) !void {
        // A longer keyword cannot occur in any accepted query.
        if (name.len > std.Io.net.HostName.max_len) return;
        const start = self.bytes.items.len;
        if (start + name.len > std.math.maxInt(u32)) return error.DomainIndexTooLarge;
        const key = try self.bytes.addManyAsSlice(self.gpa, name.len);
        errdefer self.bytes.shrinkRetainingCapacity(start);
        _ = std.ascii.lowerString(key, name);
        if (kind != .keyword) std.mem.reverse(u8, key);
        const entries, const seen = if (kind == .keyword)
            .{ &self.keywords, &self.keyword_ids }
        else
            .{ &self.domains, &self.domain_ids };
        const i: u32 = @intCast(entries.items.len);
        try entries.append(self.gpa, .{ .start = @intCast(start), .len = @intCast(name.len), .kind = kind, .id = 0 });
        errdefer entries.shrinkRetainingCapacity(i);
        const found = try seen.getOrPutContext(self.gpa, i, .{ .entries = entries.items, .bytes = self.bytes.items });
        errdefer if (!found.found_existing) seen.removeByPtr(found.key_ptr);
        const entry = &entries.items[found.key_ptr.*];
        var combined = hits;
        if (found.found_existing) {
            _ = entries.pop();
            self.bytes.shrinkRetainingCapacity(start);
            combined.merge(self.outputs.keys()[entry.id - 1]);
        }
        entry.id = try self.intern(combined);
    }

    pub fn finish(self: *Builder, arena: Allocator) !Index {
        self.domain_ids.clearAndFree(self.gpa);
        self.keyword_ids.clearAndFree(self.gpa);
        var tails: std.ArrayList(u8) = .empty;
        const nodes = try self.build(Domain, arena, self.domains.items, &tails);
        self.domains.clearAndFree(self.gpa);
        const states = try self.build(State, arena, self.keywords.items, &tails);
        self.keywords.clearAndFree(self.gpa);
        self.bytes.clearAndFree(self.gpa);
        if (states.len != 0) try self.link(states);
        return .{
            .nodes = nodes,
            .tails = tails.items,
            .states = states,
            .outputs = try self.freezeOutputs(arena, nodes, states),
        };
    }

    // Intermediate unions used during construction need not survive the freeze.
    fn freezeOutputs(self: *Builder, arena: Allocator, nodes: []Domain, states: []State) ![]const Match {
        const ids = self.outputs.values();
        const keys = self.outputs.keys();
        if (ids.len <= 1) return arena.dupe(Match, keys);
        @memset(ids, 0);
        var count: u32 = 0;
        for (nodes) |*node| {
            remap(&node.output, ids, &count);
            remap(&node.below, ids, &count);
        }
        for (states) |*state| remap(&state.output, ids, &count);
        const live = try arena.alloc(Match, count);
        for (ids, keys) |id, hits| {
            if (id != 0) live[id - 1] = hits;
        }
        return live;
    }

    fn remap(id: *u32, ids: []u32, count: *u32) void {
        if (id.* == 0) return;
        const mapped = &ids[id.* - 1];
        if (mapped.* == 0) {
            count.* += 1;
            mapped.* = count.*;
        }
        id.* = mapped.*;
    }

    fn build(self: *Builder, comptime T: type, arena: Allocator, entries: []Entry, tails: *std.ArrayList(u8)) ![]T {
        if (entries.len == 0) return &.{};
        {
            const scratch: []Entry = if (entries.len > Entry.alphabet) try self.gpa.alloc(Entry, entries.len) else &.{};
            defer self.gpa.free(scratch);
            Entry.sort(self.bytes.items, entries, scratch, 0);
        }
        // Count each new edge once. A radix split adds a node only when
        // the common prefix is not already a terminal or branch on the path.
        var depths: [std.Io.net.HostName.max_len + 1]u8 = undefined;
        depths[0] = 0;
        var top: usize = 0;
        var edge_bytes: usize = 0;
        var node_count: usize = 1;
        var prev: Text = "";
        for (entries) |e| {
            const key = e.key(self.bytes.items);
            const shared = std.mem.findDiff(u8, prev, key) orelse continue;
            edge_bytes += key.len - shared;
            if (T == Domain) {
                while (depths[top] > shared) top -= 1;
                if (depths[top] != shared) {
                    top += 1;
                    depths[top] = @intCast(shared);
                    node_count += 1;
                }
                top += 1;
                depths[top] = e.len;
                node_count += 1;
            }
            prev = key;
        }
        if (T == Domain) {
            tails.* = .initBuffer(try arena.alloc(u8, edge_bytes + 1 - node_count));
        } else node_count = edge_bytes + 1;
        if (node_count > std.math.maxInt(u32)) return error.DomainIndexTooLarge;
        var nodes = std.ArrayList(T).initBuffer(try arena.alloc(T, node_count));
        nodes.appendAssumeCapacity(.{});
        try self.fill(T, &nodes, 0, entries, 0, tails);
        std.debug.assert(nodes.items.len == node_count);
        return nodes.items;
    }

    // All keys in a range share the path to 'at'. Terminals precede children.
    fn fill(self: *Builder, comptime T: type, nodes: *std.ArrayList(T), at: u32, entries: []const Entry, depth: usize, tails: *std.ArrayList(u8)) !void {
        const bytes = self.bytes.items;
        var pos: usize = 0;
        while (pos < entries.len and entries[pos].len == depth) : (pos += 1) {
            const e = entries[pos];
            const node = &nodes.items[at];
            if (e.kind != .subdomain) node.output = try self.merge(node.output, e.id);
            if (T == Domain and e.kind != .exact) node.below = try self.merge(node.below, e.id);
        }
        const first = nodes.items.len;
        var i = pos;
        while (i < entries.len) {
            const byte = entries[i].key(bytes)[depth];
            i += 1;
            while (i < entries.len and entries[i].key(bytes)[depth] == byte) i += 1;
            // Until fill visits this child, first holds the end of its input range.
            nodes.appendAssumeCapacity(.{ .branch = .{ .byte = byte, .first = @intCast(i) } });
        }
        const limit = nodes.items.len;
        nodes.items[at].branch.first = @intCast(first);
        nodes.items[at].branch.count = @intCast(limit - first);
        for (first..limit) |child| {
            const key = entries[pos].key(bytes);
            const end = nodes.items[child].branch.first;
            var next = depth + 1;
            if (T == Domain) {
                // First and last sorted keys bound the common edge of the entire range.
                next = std.mem.findDiff(u8, key, entries[end - 1].key(bytes)) orelse key.len;
                nodes.items[child].branch.tail_len = @intCast(next - depth - 1);
                nodes.items[child].offset = @intCast(tails.items.len);
                const tail = tails.addManyAsSliceAssumeCapacity(next - depth - 1);
                @memcpy(tail, key[depth + 1 .. next]);
                std.mem.reverse(u8, tail);
            }
            try self.fill(T, nodes, @intCast(child), entries[pos..end], next, tails);
            pos = end;
        }
    }

    fn link(self: *Builder, states: []State) !void {
        const queue = try self.gpa.alloc(u32, states.len);
        defer self.gpa.free(queue);
        queue[0] = 0;
        var end: usize = 1;
        for (queue) |parent| {
            const branch = states[parent].branch;
            for (branch.first..branch.first + branch.count) |i| {
                const s = &states[i];
                if (parent != 0) {
                    s.fail = State.advance(states, states[parent].fail, s.branch.byte);
                    s.output = try self.merge(s.output, states[s.fail].output);
                }
                queue[end] = @intCast(i);
                end += 1;
            }
        }
    }
};
