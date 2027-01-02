const std = @import("std");
const mem = std.mem;
const parse = @import("parse.zig");
const Result = parse.Result;
const prefix = parse.prefix;
const ascii = std.ascii;
const digits = parse.digits;
const domainName = parse.domainName;

fn token(bytes: []const u8) bool {
    for (bytes) |c| {
        if (!ascii.isAlphanumeric(c) and mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
    }
    return true;
}

fn host(value: []const u8) error{Invalid}!?[]const u8 {
    if (mem.startsWith(u8, value, "[")) {
        if (mem.cut(u8, value, "]:")) |pair| {
            if (!digits(pair[1])) return error.Invalid;
        }
        _ = std.Io.net.IpAddress.parseLiteral(value) catch return error.Invalid;
        return null;
    }
    const name, const port = mem.cutScalar(u8, value, ':') orelse return domainName(value);
    if (!digits(port)) return error.Invalid;
    _ = std.fmt.parseUnsigned(u16, port, 10) catch return error.Invalid;
    return domainName(name);
}

fn targetAuthority(method: []const u8, target: []const u8) error{Invalid}!?[]const u8 {
    if (target.len == 0 or mem.findScalar(u8, target, '#') != null) return error.Invalid;
    if (mem.eql(u8, method, "CONNECT")) {
        const pair = mem.cutScalarLast(u8, target, ':') orelse return error.Invalid;
        if (!digits(pair[1])) return error.Invalid;
        return target;
    }
    if (target[0] == '/') return null;
    if (mem.eql(u8, target, "*") and mem.eql(u8, method, "OPTIONS")) return null;

    const uri = std.Uri.parse(target) catch return error.Invalid;
    if (uri.host == null or uri.user != null) return error.Invalid;
    // Validate the original authority: Uri accepts signs and underscores in ports.
    const rest = target[uri.scheme.len + 3 ..];
    return rest[0 .. mem.findAny(u8, rest, "/?") orelse rest.len];
}

pub fn detect(bytes: []const u8) Result {
    const methods = [_][]const u8{ "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE " };
    const method = for (methods) |candidate| {
        if (!prefix(bytes, candidate)) continue;
        if (bytes.len < candidate.len) return .need_more;
        break candidate[0 .. candidate.len - 1];
    } else return .not_applicable;
    const rest = bytes[method.len + 1 ..];
    const end = mem.findScalar(u8, rest, ' ') orelse rest.len;
    for (rest[0..end]) |c| if (!ascii.isPrint(c)) return .not_applicable;
    if (end == rest.len) return .need_more;
    const authority = targetAuthority(method, rest[0..end]) catch return .not_applicable;
    var domain = if (authority) |value| host(value) catch return .not_applicable else null;
    const version = rest[end + 1 ..];
    const http11 = "HTTP/1.1\r\n";
    const http10 = "HTTP/1.0\r\n";
    if (!prefix(version, http11) and !prefix(version, http10)) return .not_applicable;
    if (version.len < http11.len) return .need_more;

    var headers = version[http11.len..];
    var seen_host = false;
    while (mem.cut(u8, headers, "\r\n")) |pair| {
        const line, headers = pair;
        if (line.len == 0) {
            if (!seen_host and version[7] == '1') return .not_applicable;
            return .{ .found = domain };
        }
        const key, const value = mem.cutScalar(u8, line, ':') orelse return .not_applicable;
        if (key.len == 0 or !token(key)) return .not_applicable;
        for (value) |c| if (ascii.isControl(c) and c != '\t') return .not_applicable;
        if (ascii.eqlIgnoreCase(key, "host")) {
            if (seen_host) return .not_applicable;
            seen_host = true;
            const header_domain = host(mem.trim(u8, value, " \t")) catch return .not_applicable;
            if (authority == null) domain = header_domain;
        }
    }
    const partial = mem.cutSuffix(u8, headers, "\r") orelse headers;
    return if (mem.findAny(u8, partial, "\r\n") != null) .not_applicable else .need_more;
}
