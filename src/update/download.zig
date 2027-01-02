const std = @import("std");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const HostName = Io.net.HostName;
const Allocator = std.mem.Allocator;
const linux = std.os.linux;
const Tls = std.crypto.tls.Client;
const eql = std.ascii.eqlIgnoreCase;
const network = @import("../net/network.zig");
const resolver = @import("../dns/resolver.zig");
const outbound = @import("../outbound/outbound.zig");
const errors = @import("../errors.zig");

pub const Header = struct { name: []const u8, value: []const u8 };
pub const Proxy = struct { node: IpAddress, out: *const outbound.Config };

const max_head = 16 * 1024;
const max_redirects = 5;
const max_interim_responses = 8;

fn digits(s: []const u8) bool {
    for (s) |c| if (!std.ascii.isDigit(c)) return false;
    return s.len != 0;
}

fn checkText(text: []const u8) !void {
    if (text.len == 0 or text.len > max_head) return error.InvalidUrl;
    for (text, 0..) |c, i| {
        if (c <= ' ' or c >= 127 or std.mem.findScalar(u8, "\"<>\\^`{|}", c) != null) return error.InvalidUrl;
        if (c == '%' and (i + 2 >= text.len or !std.ascii.isHex(text[i + 1]) or !std.ascii.isHex(text[i + 2]))) return error.InvalidUrl;
    }
}

const Url = struct {
    uri: std.Uri,
    host: []const u8,
    port: u16,
    tls: bool,

    fn parse(text: []const u8) !Url {
        try checkText(text);
        const uri = std.Uri.parse(text) catch return error.InvalidUrl;
        try checkAuthority(text[uri.scheme.len + 1 ..], uri);
        return init(uri);
    }

    fn checkAuthority(rest: []const u8, uri: std.Uri) !void {
        if (!std.mem.startsWith(u8, rest, "//") or uri.user != null) return error.InvalidUrl;
        const host = uri.host orelse return error.InvalidUrl;
        const tail = rest[2 + host.percent_encoded.len ..];
        const suffix = tail[0 .. std.mem.findAny(u8, tail, "/?#") orelse tail.len];
        if (suffix.len != 0 and (suffix[0] != ':' or !digits(suffix[1..]))) return error.InvalidUrl;
    }

    fn init(uri: std.Uri) !Url {
        const tls = eql(uri.scheme, "https");
        if (!tls and !eql(uri.scheme, "http")) return error.InvalidUrl;
        const raw = (uri.host orelse return error.InvalidUrl).percent_encoded;
        if (uri.user != null or uri.port == 0 or raw.len == 0) return error.InvalidUrl;
        const host = if (raw[0] == '[') blk: {
            const ip = raw[1 .. raw.len - 1];
            _ = IpAddress.parseIp6(ip, 0) catch return error.InvalidUrl;
            break :blk ip;
        } else blk: {
            HostName.validate(raw) catch return error.InvalidUrl;
            break :blk raw;
        };
        return .{ .uri = uri, .host = host, .port = uri.port orelse if (tls) @as(u16, 443) else 80, .tls = tls };
    }

    fn target(self: Url) outbound.Target {
        const ip = IpAddress.parse(self.host, self.port) catch return .{
            .ip = .{ .ip4 = .unspecified(self.port) },
            .domain = self.host,
        };
        return .{ .ip = ip };
    }
};

const Request = struct {
    url: Url,
    headers: []const Header,
    redirects: usize = 0,

    fn redirect(self: *Request, arena: Allocator, location: []const u8) !void {
        if (self.redirects == max_redirects) return error.TooManyRedirects;
        try checkText(location);
        if (std.mem.startsWith(u8, location, "//")) {
            try Url.checkAuthority(location, try std.Uri.parseAfterScheme("", location));
        } else if (std.mem.findAny(u8, location, ":/?#")) |i| {
            if (location[i] == ':') _ = try Url.parse(location);
        }
        var buf = try arena.alloc(u8, location.len * 2 + self.url.uri.path.percent_encoded.len + 1);
        @memcpy(buf[0..location.len], location);
        const next = try Url.init(try self.url.uri.resolveInPlace(location.len, &buf));
        if (self.url.tls and !next.tls) return error.InsecureRedirect;
        // Arbitrary custom fields can carry credentials. Never restore them after an origin change.
        if (next.tls != self.url.tls or next.port != self.url.port or !eql(next.host, self.url.host))
            self.headers = &.{};
        self.url = next;
        self.redirects += 1;
    }

    fn send(self: Request, w: *Io.Writer) !void {
        try w.writeAll("GET ");
        try self.url.uri.writeToStream(w, .{ .path = true, .query = true });
        try w.writeAll(" HTTP/1.1\r\nHost: ");
        try self.url.uri.writeToStream(w, .{ .authority = true });
        try w.writeAll("\r\nConnection: close\r\nAccept-Encoding: identity\r\n");
        for (self.headers) |h| try w.print("{s}: {s}\r\n", .{ h.name, h.value });
        try w.writeAll("\r\n");
        try w.flush();
    }
};

fn checkHeader(h: Header) !void {
    if (h.name.len == 0) return error.InvalidHeader;
    for (h.name) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return error.InvalidHeader;
    }
    for (h.value) |c| if (std.ascii.isControl(c) and c != '\t') return error.InvalidHeader;
}

fn request(url: []const u8, headers: []const Header) !Request {
    for (headers) |h| {
        try checkHeader(h);
        for ([_][]const u8{ "Host", "Connection", "Content-Length", "Transfer-Encoding", "Accept-Encoding", "Trailer", "Upgrade", "TE", "Expect", "Keep-Alive", "Proxy-Connection", "Proxy-Authorization" }) |name| {
            if (eql(h.name, name)) return error.InvalidHeader;
        }
    }
    return .{ .url = try Url.parse(url), .headers = headers };
}

pub fn validate(url: []const u8, headers: []const Header) !void {
    _ = try request(url, headers);
}

const Response = union(enum) {
    redirect: []const u8,
    done: ?[]u8,
};

fn field(line: []const u8) !Header {
    const parts = std.mem.cutScalar(u8, line, ':') orelse return error.InvalidHeader;
    const h: Header = .{ .name = parts[0], .value = std.mem.trim(u8, parts[1], " \t") };
    try checkHeader(h);
    return h;
}

fn readLine(r: *Io.Reader) ![]const u8 {
    const line = try r.takeDelimiterInclusive('\n');
    return std.mem.cutSuffix(u8, line, "\r\n") orelse error.InvalidChunk;
}

fn chunks(r: *Io.Reader, gpa: Allocator, limit: usize) ![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    while (true) {
        const line = try readLine(r);
        const size = std.mem.trimEnd(u8, std.mem.sliceTo(line, ';'), " \t");
        for (size) |c| if (!std.ascii.isHex(c)) return error.InvalidChunk;
        const n = std.fmt.parseUnsigned(usize, size, 16) catch return error.InvalidChunk;
        if (n == 0) break;
        if (n > limit - body.items.len) return error.StreamTooLong;
        try r.appendExact(gpa, &body, n);
        if ((try readLine(r)).len != 0) return error.InvalidChunk;
    }
    var remaining: usize = max_head;
    while (true) {
        const line = try readLine(r);
        if (line.len == 0) break;
        if (line.len + 2 > remaining) return error.HttpHeadersOversize;
        remaining -= line.len + 2;
        const h = try field(line);
        if (eql(h.name, "Content-Length") or eql(h.name, "Transfer-Encoding")) return error.InvalidHeader;
    }
    return body.toOwnedSlice(gpa);
}

fn receive(r: *Io.Reader, gpa: Allocator, limit: usize) !Response {
    var http: std.http.Reader = .{ .in = r, .interface = undefined, .state = .ready, .max_head_len = max_head, .side = .response };
    // Allow one final response after the bounded sequence of 1xx heads.
    for (0..max_interim_responses + 1) |_| {
        const head = try http.receiveHead();
        if (head.len > max_head) return error.HttpHeadersOversize;
        if (!std.mem.endsWith(u8, head, "\r\n\r\n")) return error.InvalidHeader;
        var lines = std.mem.splitSequence(u8, head, "\r\n");
        const status = lines.first();
        if (status.len < 12 or (!std.mem.startsWith(u8, status, "HTTP/1.1 ") and !std.mem.startsWith(u8, status, "HTTP/1.0 ")) or
            !digits(status[9..12]) or (status.len > 12 and status[12] != ' ')) return error.InvalidStatus;
        for (status) |c| if (c != '\t' and std.ascii.isControl(c)) return error.InvalidStatus;
        const code = try std.fmt.parseUnsigned(u16, status[9..12], 10);
        var location: ?[]const u8 = null;
        var length: ?usize = null;
        var chunked = false;
        var encoded = false;
        while (lines.next()) |line| {
            if (line.len == 0) break;
            const h = try field(line);
            if (eql(h.name, "Content-Length")) {
                if (length != null or !digits(h.value)) return error.InvalidContentLength;
                length = try std.fmt.parseUnsigned(usize, h.value, 10);
            } else if (eql(h.name, "Transfer-Encoding")) {
                if (chunked or !eql(h.value, "chunked")) return error.InvalidTransferEncoding;
                chunked = true;
            } else if (eql(h.name, "Location")) {
                if (location != null) return error.InvalidHeader;
                location = h.value;
            } else if (eql(h.name, "Content-Encoding") and !eql(h.value, "identity")) encoded = true;
        }
        if (chunked and length != null) return error.InvalidTransferEncoding;
        switch (code) {
            100, 102...199 => continue,
            301, 302, 303, 307, 308 => return .{ .redirect = location orelse return error.MissingLocation },
            304 => return .{ .done = null },
            200 => {},
            else => return error.UnexpectedStatus,
        }
        if (encoded) return error.UnsupportedContentEncoding;
        if (chunked) return .{ .done = try chunks(r, gpa, limit) };
        if (length) |n| {
            if (n > limit) return error.StreamTooLong;
            return .{ .done = try r.readAllocAll(gpa, n) };
        }
        return .{ .done = try r.allocRemaining(gpa, .limited(limit)) };
    }
    return error.TooManyInterimResponses;
}

const Wait = struct {
    io: Io,
    stop_fd: i32,
    deadline: i64,

    fn poll(self: Wait, fd: i32, events: i16) !void {
        var fds = [_]linux.pollfd{
            .{ .fd = fd, .events = events },
            .{ .fd = self.stop_fd, .events = linux.POLL.IN },
        };
        while (true) {
            const remaining = self.deadline - Io.Clock.boot.now(self.io).toMilliseconds();
            if (remaining <= 0) return error.ETIMEDOUT;
            const timeout: i32 = if (fd < 0) 0 else @intCast(@min(remaining, 15 * std.time.ms_per_s));
            const rc = linux.poll(&fds, fds.len, timeout);
            if (linux.errno(rc) == .INTR) continue;
            try errors.check(rc);
            if (fds[1].revents != 0) return error.Canceled;
            if (fd >= 0 and rc == 0) return error.ETIMEDOUT;
            return;
        }
    }

    fn resolve(self: Wait, gpa: Allocator, conf: anyerror!HostName.ResolvConf, url: Url) !IpAddress {
        return resolver.resolveUntil(self.io, gpa, url.host, url.port, conf, self.deadline, self.stop_fd);
    }
};

const Socket = struct {
    wait: Wait,
    fd: i32,
    reader: Io.Reader,
    writer: Io.Writer,
    err: ?anyerror = null,

    fn init(wait: Wait, fd: i32, in: []u8, out: []u8) Socket {
        return .{
            .wait = wait,
            .fd = fd,
            .reader = .{ .buffer = in, .seek = 0, .end = 0, .vtable = &.{ .stream = stream } },
            .writer = .{ .buffer = out, .end = 0, .vtable = &.{ .drain = drain } },
        };
    }

    fn handshake(self: *Socket, proxy: Proxy, url: Url) !void {
        var hs = try outbound.Handshake.init(proxy.out, .connect, url.target());
        while (true) {
            try self.wait.poll(self.fd, hs.events());
            if (try hs.advance(self.fd) != null) return;
        }
    }

    fn transfer(self: *Socket, comptime op: enum { read, write }, bytes: if (op == .read) []u8 else []const u8) !usize {
        while (true) {
            try self.wait.poll(self.fd, if (op == .read) linux.POLL.IN else linux.POLL.OUT);
            const n = if (op == .read) linux.read(self.fd, bytes.ptr, bytes.len) else linux.sendto(self.fd, bytes.ptr, bytes.len, linux.MSG.NOSIGNAL, null, 0);
            if (network.retry(n)) continue;
            try errors.check(n);
            return n;
        }
    }

    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *Socket = @alignCast(@fieldParentPtr("reader", r));
        if (limit == .nothing) return 0;
        const buf = limit.slice(try w.writableSliceGreedy(1));
        const n = self.transfer(.read, buf) catch |err| {
            self.err = err;
            return error.ReadFailed;
        };
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        return n;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Socket = @alignCast(@fieldParentPtr("writer", w));
        const bytes = if (w.end != 0) w.buffered() else blk: {
            for (data[0 .. data.len - @intFromBool(splat == 0)]) |slice| {
                if (slice.len != 0) break :blk slice;
            }
            return 0;
        };
        const n = self.transfer(.write, bytes) catch |err| {
            self.err = err;
            return error.WriteFailed;
        };
        if (n == 0) return error.WriteFailed;
        return w.consume(n);
    }
};

const Https = struct {
    ca: std.crypto.Certificate.Bundle = .empty,
    lock: Io.RwLock = .init,
    scanned: bool = false,
    client: Tls = undefined,
    in: [Tls.min_buffer_len]u8 = undefined,
    out: [4096]u8 = undefined,
    head: [max_head]u8 = undefined,
    buffered: Io.Reader.Limited = undefined,

    fn start(self: *Https, gpa: Allocator, socket: *Socket, host: []const u8) !void {
        const io = socket.wait.io;
        const now = Io.Clock.real.now(io);
        if (!self.scanned) {
            try self.ca.rescan(gpa, io, now);
            self.scanned = true;
        }
        var entropy: [Tls.Options.entropy_len]u8 = undefined;
        io.random(&entropy);
        self.client = Tls.init(&socket.reader, &socket.writer, .{
            .host = .{ .explicit = std.mem.cutSuffix(u8, host, ".") orelse host },
            .ca = .{ .bundle = .{ .gpa = gpa, .io = io, .lock = &self.lock, .bundle = &self.ca } },
            .read_buffer = &self.in,
            .write_buffer = &self.out,
            .entropy = &entropy,
            .realtime_now = now,
        }) catch |err| return socket.err orelse err;
        // TLS decrypts whole records; HTTP needs independent space for partial lines.
        self.buffered = self.client.reader.limited(.unlimited, &self.head);
    }
};

pub const Result = struct {
    body: ?[]u8,
    elapsed_ms: i64,
};

pub fn get(io: Io, gpa: Allocator, conf: anyerror!HostName.ResolvConf, url: []const u8, headers: []const Header, limit: usize, proxy: ?Proxy, stop_fd: i32) !Result {
    var req = try request(url, headers);
    const start = Io.Clock.boot.now(io).toMilliseconds();
    const wait: Wait = .{ .io = io, .stop_fd = stop_fd, .deadline = start + 60 * std.time.ms_per_s };
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var https: Https = .{};
    defer https.ca.deinit(gpa);

    while (true) {
        try wait.poll(-1, 0);
        const address = if (proxy) |p| p.node else try wait.resolve(gpa, conf, req.url);
        const fd = try network.connect(address, linux.SOCK.STREAM);
        defer _ = linux.close(fd);
        try wait.poll(fd, linux.POLL.OUT);
        try network.checkConnect(fd);
        var in: [Tls.min_buffer_len]u8 = undefined;
        var out: [Tls.min_buffer_len]u8 = undefined;
        var socket = Socket.init(wait, fd, &in, &out);
        if (proxy) |p| try socket.handshake(p, req.url);

        if (req.url.tls) try https.start(gpa, &socket, req.url.host);
        const reader = if (req.url.tls) &https.buffered.interface else &socket.reader;
        const writer = if (req.url.tls) &https.client.writer else &socket.writer;
        req.send(writer) catch |err| return socket.err orelse err;
        if (req.url.tls) socket.writer.flush() catch |err| return socket.err orelse err;
        const result = receive(reader, gpa, limit) catch |err| {
            if (socket.err) |e| return e;
            if (req.url.tls) if (https.client.read_err) |e| return e;
            return err;
        };
        switch (result) {
            .done => |body| return .{ .body = body, .elapsed_ms = Io.Clock.boot.now(io).toMilliseconds() - start },
            .redirect => |location| try req.redirect(arena.allocator(), location),
        }
    }
}

const testing = std.testing;

test "download validates HTTP URLs and reserves framing and connection fields" {
    try validate("https://[::1]:8443/a%20b?q=x", &.{.{ .name = "If-None-Match", .value = "\"v1\"" }});
    for ([_][]const u8{ "ftp://example.org", "https:///file", "http://u:p@host/", "http://a:0/", "http://a:+2", "http://[::1]x", "http://[not-ip]", "http://bad_host", "https://example.org../", "http://a/%xx", "http://a/x y", "http://a/\r\nHost:x", "http://a\\b" }) |url| {
        try testing.expectError(error.InvalidUrl, validate(url, &.{}));
    }
    for ([_][]const u8{ "", "X Bad", "a:b", "hOST", "Connection", "Content-Length", "Transfer-Encoding", "Proxy-Authorization" }) |name| {
        try testing.expectError(error.InvalidHeader, validate("http://a", &.{.{ .name = name, .value = "x" }}));
    }
    try testing.expectError(error.InvalidHeader, validate("https://host", &.{.{ .name = "X", .value = "ok\nInjected: yes" }}));
}

test "download direct and SOCKS literal addresses agree without DNS" {
    const wait: Wait = .{ .io = testing.io, .stop_fd = -1, .deadline = std.math.maxInt(i64) };
    for ([_][]const u8{ "https://[::1]/", "http://127.0.0.1:8080/" }, [_]u16{ 443, 8080 }) |text, port| {
        const url = try Url.parse(text);
        const direct = try wait.resolve(testing.allocator, error.NoDns, url);
        const target = url.target();
        try testing.expect(target.domain == null);
        try testing.expect(direct.eql(&target.ip));
        try testing.expectEqual(port, direct.getPort());
    }
}

test "download resolves redirects, strips secrets permanently on origin change and stops at five" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var req = try request("https://example.org/a/b?old", &.{.{ .name = "X-Key", .value = "secret" }});
    try testing.expectError(error.InvalidUrl, req.redirect(a, "//name@example.org/"));
    try testing.expectError(error.InvalidUrl, req.redirect(a, "http://example.org:bad/"));
    try testing.expectError(error.InsecureRedirect, req.redirect(a, "http://example.org/"));
    try req.redirect(a, "../file?x=1#skip");
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try req.send(&w);
    try testing.expectEqualStrings("GET /file?x=1 HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nAccept-Encoding: identity\r\nX-Key: secret\r\n\r\n", w.buffered());
    try req.redirect(a, "//EXAMPLE.org:443/new");
    try testing.expectEqual(1, req.headers.len);
    try req.redirect(a, "//example.org:444");
    try testing.expectEqual(0, req.headers.len);
    try req.redirect(a, "https://example.org/");
    try testing.expectEqual(0, req.headers.len);
    try req.redirect(a, "?last");
    try testing.expectError(error.TooManyRedirects, req.redirect(a, "/again"));
}

test "download rejects a downgrade after upgrading from HTTP" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = try request("http://example.org/", &.{});
    try req.redirect(arena.allocator(), "https://example.org/");
    try testing.expectError(error.InsecureRedirect, req.redirect(arena.allocator(), "HTTP://other.test/"));
}

fn response(bytes: []const u8, limit: usize) !Response {
    var r: Io.Reader = .fixed(bytes);
    return receive(&r, testing.allocator, limit);
}

test "download distinguishes 304, interim responses, redirects and failed requests" {
    const cached = try response("HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n", 0);
    try testing.expect(cached.done == null);
    const moved = try response("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 199 Interim\r\n\r\nHTTP/1.1 307 Redirect\r\nlOcAtIoN: /next\r\n\r\n", 0);
    try testing.expectEqualStrings("/next", moved.redirect);
    try testing.expectError(error.UnexpectedStatus, response("HTTP/1.1 101 Switching Protocols\r\n\r\n", 0));
    try testing.expectError(error.MissingLocation, response("HTTP/1.1 302 Found\r\n\r\n", 0));
    try testing.expectError(error.UnexpectedStatus, response("HTTP/1.1 404 Not Found\r\n\r\n", 0));
}

test "download accepts eight interim responses and rejects a ninth before the final response" {
    const pair = "HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n";
    const hints = pair ++ pair ++ pair ++ pair;
    const cached = try response(hints ++ "HTTP/1.1 304 Not Modified\r\n\r\n", 0);
    try testing.expect(cached.done == null);
    try testing.expectError(error.TooManyInterimResponses, response(hints ++ "HTTP/1.1 100 Continue\r\n\r\n", 0));
}

test "download enforces exact bounds with length, EOF and chunked framing" {
    const ok = "HTTP/1.1 200 OK\r\n";
    const cl = ok ++ "Content-Length: 3\r\n\r\n";
    const chunk = ok ++ "Transfer-Encoding: Chunked\r\n\r\n";
    for ([_][]const u8{ cl ++ "abc", ok ++ "\r\nabc", chunk ++ "1;x=y\r\na\r\n2\r\nbc\r\n0\r\nX-End: ok\r\n\r\n" }) |bytes| {
        const body = (try response(bytes, 3)).done.?;
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("abc", body);
        try testing.expectError(error.StreamTooLong, response(bytes, 2));
    }
    const empty = (try response(ok ++ "\r\n", 0)).done.?;
    defer testing.allocator.free(empty);
    try testing.expectEqual(0, empty.len);
    try testing.expectError(error.StreamTooLong, response(ok ++ "\r\nx", 0));
    try testing.expectError(error.EndOfStream, response(cl ++ "ab", 3));
    try testing.expectError(error.EndOfStream, response(chunk ++ "2\r\nab\r\n", 3));
    try testing.expectError(error.InvalidChunk, response(chunk ++ "xyz\r\n\r\n", 3));
    try testing.expectError(error.StreamTooLong, response(chunk ++ "ffffffffffffffff\r\n", 3));
    try testing.expectError(error.InvalidTransferEncoding, response(ok ++ "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n", 3));
    try testing.expectError(error.InvalidContentLength, response(ok ++ "Content-Length: +3\r\n\r\nabc", 3));
    try testing.expectError(error.InvalidContentLength, response(ok ++ "Content-Length: 1\r\nContent-Length: 2\r\n\r\n", 3));
}

test "download uses SOCKS remote DNS, then streams HTTP and honors stop even when readable" {
    var fds: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK, 0, &fds));
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    const stop = try network.descriptor(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    defer _ = linux.close(stop);
    const wait: Wait = .{ .io = testing.io, .stop_fd = stop, .deadline = Io.Clock.boot.now(testing.io).toMilliseconds() + 2000 };
    var in: [128]u8 = undefined;
    var out: [16]u8 = undefined;
    var socket = Socket.init(wait, fds[0], &in, &out);
    const reply = "\x05\x00\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok!";
    try testing.expectEqual(reply.len, linux.write(fds[1], reply, reply.len));
    const req = try request("http://a.test:8080?x", &.{});
    try socket.handshake(.{
        .node = .{ .ip4 = .loopback(1080) },
        .out = &.{ .socks5 = .{ .server = "127.0.0.1", .port = 1080, .udp = false } },
    }, req.url);
    try req.send(&socket.writer);
    const body = (try receive(&socket.reader, testing.allocator, 2)).done.?;
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("ok", body);
    var sent: [256]u8 = undefined;
    const n = linux.read(fds[1], &sent, sent.len);
    try errors.check(n);
    try testing.expect(std.mem.startsWith(u8, sent[0..n], "\x05\x01\x00\x05\x01\x00\x03\x06a.test\x1f\x90GET /?x HTTP/1.1\r\nHost: a.test:8080\r\n"));
    network.signal(stop);
    try testing.expectError(error.Canceled, wait.poll(fds[0], linux.POLL.OUT));
    try testing.expectError(error.Canceled, wait.poll(fds[0], linux.POLL.IN));
    try testing.expectError(error.ReadFailed, socket.reader.fillMore());
    try testing.expectEqual(error.Canceled, socket.err.?);
    socket.wait.deadline = 0;
    try testing.expectError(error.ETIMEDOUT, socket.wait.poll(fds[0], linux.POLL.IN));
}

test "download keeps the DNS root dot but omits it from TLS SNI" {
    var fds: [2]i32 = undefined;
    try errors.check(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK, 0, &fds));
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    const alert = "\x15\x03\x03\x00\x02\x02\x28";
    try testing.expectEqual(alert.len, linux.write(fds[1], alert, alert.len));
    var in: [Tls.min_buffer_len]u8 = undefined;
    var out: [Tls.min_buffer_len]u8 = undefined;
    var socket = Socket.init(.{
        .io = testing.io,
        .deadline = Io.Clock.boot.now(testing.io).toMilliseconds() + 60 * std.time.ms_per_s,
        .stop_fd = -1,
    }, fds[0], &in, &out);
    var https: Https = .{};
    defer https.ca.deinit(testing.allocator);
    const url = try Url.parse("https://example.org./");
    try testing.expectEqualStrings("example.org.", url.target().domain.?);
    try testing.expectError(error.TlsAlert, https.start(testing.allocator, &socket, url.host));
    const n = linux.read(fds[1], &in, in.len);
    try errors.check(n);
    try testing.expectEqual(0x16, in[0]);
    try testing.expect(std.mem.find(u8, in[0..n], "\x00\x0bexample.org") != null);
}

test "download cancel before dialing" {
    const stop = try network.descriptor(linux.eventfd(1, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
    defer _ = linux.close(stop);
    try testing.expectError(error.Canceled, get(testing.io, testing.allocator, error.NoDns, "https://example.org", &.{}, 0, null, stop));
}
