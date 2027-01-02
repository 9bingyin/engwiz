const std = @import("std");
const config = @import("compile.zig");
const abi = @import("../net/abi.zig");
const Policy = @import("../route/policy.zig").Policy;
const t = std.testing;
const tcp = std.os.linux.IPPROTO.TCP;
const udp = std.os.linux.IPPROTO.UDP;
const ip: abi.Address = .{ .version = 4, .ip = .{ .bytes = .{ 203, 0, 113, 7 } ++ @as([12]u8, @splat(0)) } };

fn fixture(tmp: t.TmpDir, arena: *std.heap.ArenaAllocator, name: []const u8, data: []const u8) !config.Config {
    try tmp.dir.writeFile(t.io, .{ .sub_path = name, .data = data });
    const path = try tmp.dir.realPathFileAlloc(t.io, name, arena.allocator());
    return config.load(t.allocator, arena, t.io, path);
}

test "JSONC keeps escaped strings, strips comments and trailing commas regardless of extension" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const data =
        \\{ "gateway":{"lan":["lan"],}, // WAN omitted
        \\  "outbounds":{"edge":{"type":"socks5","server":"localhost","port":1080, "username":"abc", "password":"//x\"/* */\\",}},
        \\  "dns":{"listen":["[fd00::1]:53",],"upstream":"127.0.0.1:5353","reject_qtypes":["HTTPS"]},
        \\  "route":{"rules":["NETWORK,tcp,direct","MATCH,edge", /*
        \\  */ ],}, }
    ;
    for ([_][]const u8{ "a.json", "a.jsonc", "config" }) |name| {
        var cfg = try fixture(tmp, &arena, name, data);
        defer cfg.deinit();
        try t.expectEqualStrings("//x\"/* */\\", cfg.settings.outbounds.get("edge").?.socks5.password.?);
        try t.expect(cfg.settings.outbounds.get("edge").?.supportsUdp());
        try t.expectEqualStrings("lan", cfg.settings.gateway.lan[0]);
        try t.expectEqual(0, cfg.settings.gateway.wan.len);
        try t.expectEqual(30, cfg.settings.sniffing.timeout_ms);
        try t.expectEqual(1, cfg.policy.fallback.outbound);
        try t.expect(cfg.policy.usesProxy());
    }
    try t.expectError(error.UnterminatedComment, fixture(tmp, &arena, "b.jsonc", "{/*"));
}

test "outbound type selects a strict schema regardless of field order" {
    t.log_level = .err;
    defer t.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const start =
        \\{"gateway":{"wan":["wan"]},"outbounds":{"p":{
    ;
    const end =
        \\}},"route":{"rules":["MATCH,p"]}}
    ;
    const settings = try config.parseSettings(&arena, t.io, "test", start ++
        \\"server":"::1","port":1080,"type":"socks5"
    ++ end);
    const out = try settings.outbound(1);
    try t.expectEqualStrings("::1", out.server());
    try t.expectEqual(1080, out.port());

    for ([_]struct { anyerror, []const u8 }{
        .{ error.MissingField, "\"server\":\"host\",\"port\":1080" },
        .{ error.InvalidEnumTag, "\"type\":\"unknown\",\"server\":\"host\",\"port\":1080" },
        .{ error.UnexpectedToken, "\"type\":1,\"server\":\"host\",\"port\":1080" },
        .{ error.DuplicateField, "\"type\":\"socks5\",\"server\":\"host\",\"port\":1,\"type\":\"socks5\"" },
        .{ error.UnknownField, "\"type\":\"socks5\",\"address\":\"host:1080\"" },
        .{ error.UnknownField, "\"type\":\"socks5\",\"server\":\"host\",\"port\":1080,\"tls\":true" },
        .{ error.MissingField, "\"type\":\"socks5\",\"port\":1080" },
        .{ error.MissingField, "\"type\":\"socks5\",\"server\":\"host\"" },
        .{ error.UnexpectedToken, "\"type\":\"socks5\",\"server\":[97],\"port\":1" },
        .{ error.InvalidAddress, "\"type\":\"socks5\",\"server\":\"999.999.999.999\",\"port\":1" },
        .{ error.InvalidHostName, "\"type\":\"socks5\",\"server\":\"[::1]\",\"port\":1" },
        .{ error.InvalidHostName, "\"type\":\"socks5\",\"server\":\"host:1080\",\"port\":1" },
        .{ error.InvalidHostName, "\"type\":\"socks5\",\"server\":\"-proxy.test\",\"port\":1" },
        .{ error.InvalidPort, "\"type\":\"socks5\",\"server\":\"host\",\"port\":0" },
        .{ error.Overflow, "\"type\":\"socks5\",\"server\":\"host\",\"port\":65536" },
        .{ error.UnexpectedToken, "\"type\":\"socks5\",\"server\":\"host\",\"port\":\"1080\"" },
        .{ error.InvalidCharacter, "\"type\":\"socks5\",\"server\":\"host\",\"port\":1.0" },
        .{ error.UnexpectedToken, "\"type\":\"socks5\",\"server\":\"host\",\"port\":1,\"username\":null" },
        .{ error.UnexpectedToken, "\"type\":\"socks5\",\"server\":\"host\",\"port\":1,\"password\":null" },
        .{ error.UnexpectedToken, "\"type\":\"socks5\",\"server\":\"host\",\"port\":1,\"username\":null,\"password\":null" },
        .{ error.InvalidCredentials, "\"type\":\"socks5\",\"server\":\"host\",\"port\":1,\"password\":\"pw\"" },
        .{ error.InvalidCredentials, "\"type\":\"socks5\",\"server\":\"host\",\"port\":1,\"username\":\"\",\"password\":\"pw\"" },
    }) |case| {
        const data = try std.mem.concat(arena.allocator(), u8, &.{ start, case[1], end });
        try t.expectError(case[0], config.parseSettings(&arena, t.io, "test", data));
    }
}

test "interface lists allow shared names across roles and an empty side" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    for ([_][]const u8{ "[]", "[\"a\",\"w\"]" }, [_]usize{ 0, 2 }) |wan, count| {
        const data = try std.mem.concat(arena.allocator(), u8, &.{
            "{\"gateway\":{\"lan\":[\"a\",\"engwiz0\"],\"wan\":", wan, "},\"route\":{\"rules\":[\"MATCH,direct\"]}}",
        });
        var cfg = try config.parse(t.allocator, &arena, t.io, "interfaces", data);
        defer cfg.deinit();
        const g = cfg.settings.gateway;
        try t.expectEqual(2, g.lan.len);
        try t.expectEqualStrings("engwiz0", g.lan[1]);
        try t.expectEqual(count, g.wan.len);
        if (count != 0) try t.expectEqualStrings("a", g.wan[0]);
    }
}

test "reject incomplete, ambiguous and malformed policies" {
    t.log_level = .err;
    defer t.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const start = "{\"gateway\":{\"wan\":[\"wan\"]},";
    const rules = start ++ "\"route\":{\"rules\":[\"";
    const end = "\",\"MATCH,direct\"]}}";
    const final = "\"route\":{\"rules\":[\"MATCH,block\"]}}";
    for ([_]struct { anyerror, []const u8 }{
        .{ error.UnexpectedToken, "{\"gateway\":{\"lan\":[101,116,104,48]}," ++ final },
        .{ error.UnexpectedToken, start ++ "\"route\":{\"rules\":[[77,65,84,67,72,44,98,108,111,99,107]]}}" },
        .{ error.UnexpectedToken, start ++ "\"sniffing\":{\"timeout_ms\":\"123\"}," ++ final },
        .{ error.MissingSniffProtocols, start ++ "\"sniffing\":{\"enable\":true}," ++ final },
        .{ error.MissingSniffProtocols, start ++ "\"sniffing\":{\"enable\":true,\"protocols\":[]}," ++ final },
        .{ error.DuplicateProtocol, start ++ "\"sniffing\":{\"protocols\":[\"tls,1\",\"tls,2\"]}," ++ final },
        .{ error.InvalidProtocol, start ++ "\"sniffing\":{\"protocols\":[\"dns\"]}," ++ final },
        .{ error.InvalidProtocol, rules ++ "PROTOCOL,wireguard,direct" ++ end },
        .{ error.InvalidPort, start ++ "\"sniffing\":{\"protocols\":[\"http,0\"]}," ++ final },
        .{ error.InvalidPort, start ++ "\"sniffing\":{\"protocols\":[\"tls,90-80\"]}," ++ final },
        .{ error.InvalidPort, start ++ "\"sniffing\":{\"protocols\":[\"http,65536\"]}," ++ final },
        .{ error.InvalidSkip, start ++ "\"sniffing\":{\"skip\":[\"PROTOCOL,stun\"]}," ++ final },
        .{ error.ProtocolNotEnabled, rules ++ "PROTOCOL,tls,direct" ++ end },
        .{ error.ProtocolNotEnabled, start ++ "\"sniffing\":{\"enable\":true,\"protocols\":[\"stun\"]},\"route\":{\"rules\":[\"PROTOCOL,tls,direct" ++ end },
        .{ error.MissingGeoIpPath, rules ++ "GEOIP,cn,direct" ++ end },
        .{ error.MissingGeoSitePath, start ++ "\"sniffing\":{\"skip\":[\"GEOSITE,cn\"]}," ++ final },
        .{ error.InvalidDomain, rules ++ "DOMAIN,.example.org,direct" ++ end },
        .{ error.InvalidDomain, rules ++ "DOMAIN-SUFFIX,..example.org,direct" ++ end },
        .{ error.InvalidDomain, rules ++ "DOMAIN,x..example.org,direct" ++ end },
        .{ error.InvalidDomain, rules ++ "DOMAIN,example.org..,direct" ++ end },
        .{ error.InvalidDomain, rules ++ "DOMAIN,x\\u0007.example.org,direct" ++ end },
        .{ error.InvalidDomain, rules ++ "DOMAIN," ++ @as([64]u8, @splat('x')) ++ ".org,direct" ++ end },
        .{ error.MissingInterface, "{\"gateway\":{}," ++ final },
        .{ error.UnexpectedToken, "{\"gateway\":{\"lan\":\"a\"}," ++ final },
        .{ error.MissingInterface, "{\"gateway\":{\"lan\":[],\"wan\":[]}," ++ final },
        .{ error.DuplicateInterface, "{\"gateway\":{\"lan\":[\"a\",\"b\",\"a\"]}," ++ final },
        .{ error.DuplicateInterface, "{\"gateway\":{\"wan\":[\"w\",\"w\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"a/b\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"a:b\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"x y\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"..\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"0123456789abcdef\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"a\\u0000b\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"engwiz-peer\"]}," ++ final },
        .{ error.InvalidInterface, "{\"gateway\":{\"wan\":[\"ok\",\"engwiz-host\"]}," ++ final },
        .{ error.InvalidLinkMode, "{\"gateway\":{\"wan\":[\"w\"],\"link\":\"tun\"}," ++ final },
        .{ error.UnknownField, start ++ "\"route\":{\"dial_mode\":\"ip\",\"rules\":[]}}" },
        .{ error.UnknownField, start ++ "\"route\":{\"final\":\"direct\",\"rules\":[]}}" },
        .{ error.UnknownField, "{\"gateway\":{\"lan\":[\"a\"],\"geodata_dir\":\".\"}," ++ final },
        .{ error.MissingMatch, start ++ "\"route\":{\"rules\":[]}}" },
        .{ error.MissingMatch, rules ++ "NETWORK,tcp,block\"]}}" },
        .{ error.MatchNotLast, rules ++ "MATCH,block\",\"NETWORK,udp,direct\"]}}" },
        .{ error.DuplicateMatch, rules ++ "MATCH,block" ++ end },
        .{ error.InvalidSkip, start ++ "\"sniffing\":{\"skip\":[\"MATCH,direct\"]}," ++ final },
        .{ error.InvalidGeoSelector, rules ++ "GEOIP,ext:file.dat:cn,block" ++ end },
        .{ error.InvalidGeoSelector, rules ++ "GEOSITE,ext:file.dat:cn,block" ++ end },
        .{ error.InvalidRegex, rules ++ "DOMAIN-REGEX,ok,block\",\"DOMAIN-REGEX,(,direct" ++ end },
        .{ error.InvalidCredentials, start ++ "\"outbounds\":{\"x\":{\"type\":\"socks5\",\"server\":\"a\",\"port\":1,\"username\":\"u\"}}," ++ final },
        .{ error.InvalidPort, start ++ "\"dns\":{\"listen\":[\"[::1]:0\"],\"upstream\":\"127.0.0.1:53\"}," ++ final },
        .{ error.MissingDnsListener, start ++ "\"dns\":{\"upstream\":\"127.0.0.1:53\"}," ++ final },
        .{ error.InvalidPort, start ++ "\"dns\":{\"hijack\":[\"any:0\"],\"upstream\":\"127.0.0.1:53\"}," ++ final },
        .{ error.Overflow, start ++ "\"dns\":{\"hijack\":[\"any:65536\"],\"upstream\":\"127.0.0.1:53\"}," ++ final },
        .{ error.InvalidAddress, start ++ "\"dns\":{\"hijack\":[\"udp://dns.test:53\"],\"upstream\":\"127.0.0.1:53\"}," ++ final },
        .{ error.InvalidDnsTransport, start ++ "\"dns\":{\"hijack\":[\"tls://any:53\"],\"upstream\":\"127.0.0.1:53\"}," ++ final },
        .{ error.DuplicateField, start ++ "\"route\":{\"rules\":[],\"rules\":[]}}" },
        .{ error.MissingField, start ++ "\"route\":{}}" },
        .{ error.UnknownOutbound, rules ++ "MATCH,missing\"]}}" },
        .{ error.ReservedOutbound, start ++ "\"outbounds\":{\"block\":{\"type\":\"socks5\",\"server\":\"a\",\"port\":1}}," ++ final },
        .{ error.UnknownField, start ++ "\"typo\":1," ++ final },
        .{ error.InvalidSkip, start ++ "\"sniffing\":{\"skip\":[\"NETWORK,udp\"]}," ++ final },
        .{ error.InvalidCondition, rules ++ "UNKNOWN,x,direct" ++ end },
        .{ error.UnknownOutbound, rules ++ "DOMAIN,a,missing" ++ end },
        .{ error.InvalidPort, rules ++ "DST-PORT,10-1,direct" ++ end },
        .{ error.InvalidCidr, rules ++ "IP-CIDR,1.2.3.4/33,direct" ++ end },
        .{ error.InvalidCidr, rules ++ "IP-CIDR6,0:0:0:0:0:ffff::192.0.2.1/96,block" ++ end },
        .{ error.InvalidCidr, start ++ "\"sniffing\":{\"skip\":[\"IP-CIDR,2001:db8:1:2:3:4:5::6/96\"]}," ++ final },
        .{ error.InvalidCidr, rules ++ "IP-CIDR6,192.0.2.0/24,direct,no-resolve" ++ end },
        .{ error.ExtraColumn, rules ++ "IP-CIDR,192.0.2.0/24,direct,NO-RESOLVE" ++ end },
        .{ error.ExtraColumn, rules ++ "IP-CIDR,192.0.2.0/24,direct,no-resolve,no-resolve" ++ end },
        .{ error.ExtraColumn, rules ++ "GEOIP,test,direct,other" ++ end },
        .{ error.ExtraColumn, rules ++ "DOMAIN,example.org,direct,no-resolve" ++ end },
        .{ error.ExtraColumn, rules ++ "PROCESS-NAME,app,direct,no-resolve" ++ end },
        .{ error.ExtraColumn, rules ++ "MATCH,direct,no-resolve" ++ end },
        .{ error.ExtraColumn, start ++ "\"sniffing\":{\"skip\":[\"PROCESS-NAME,app,no-resolve\"]}," ++ final },
        .{ error.InvalidColumn, rules ++ "DOMAIN-WILDCARD,,direct" ++ end },
        .{ error.InvalidDomain, rules ++ "DOMAIN-WILDCARD,foo bar,direct" ++ end },
        .{ error.InvalidDomain, rules ++ "DOMAIN-WILDCARD,foo..bar,direct" ++ end },
        .{ error.InvalidDomain, start ++ "\"sniffing\":{\"skip\":[\"DOMAIN-WILDCARD,bad+*.test\"]}," ++ final },
        .{ error.InvalidDomain, rules ++ "DOMAIN-WILDCARD,*.bad\\u0007,direct" ++ end },
        .{ error.InvalidDomain, rules ++ "DOMAIN-WILDCARD," ++ @as([254]u8, @splat('*')) ++ ",direct" ++ end },
        .{ error.InvalidProcessName, rules ++ "PROCESS-NAME,,block" ++ end },
        .{ error.InvalidProcessName, rules ++ "PROCESS-NAME," ++ @as([65]u8, @splat('x')) ++ ",block" ++ end },
        .{ error.InvalidProcessName, rules ++ "PROCESS-NAME,a/b,block" ++ end },
        .{ error.InvalidProcessName, rules ++ "PROCESS-NAME,a\\r,block" ++ end },
        .{ error.InvalidProcessName, rules ++ "PROCESS-NAME,a\\n,block" ++ end },
        .{ error.InvalidProcessName, start ++ "\"sniffing\":{\"skip\":[\"PROCESS-NAME,a\\u0000b\"]}," ++ final },
        .{ error.InvalidNetwork, rules ++ "NETWORK,icmp,block" ++ end },
        .{ error.ExtraColumn, rules ++ "NETWORK,tcp,block,x" ++ end },
        .{ error.InvalidGeoSelector, rules ++ "GEOSITE,tag@!,direct" ++ end },
    }) |case| try t.expectError(case[0], config.parse(t.allocator, &arena, t.io, "test", case[1]));
}

test "mapped IP-CIDR and IP-CIDR6 share IPv4 prefixes with ipcidr sets" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "mapped",
        \\{"gateway":{"lan":["a"]},"sniffing":{"skip":["IP-CIDR6,::ffff:203.0.113.7/128"]},
        \\ "rule_sets":{"v4":{"type":"inline","behavior":"ipcidr","payload":["203.0.113.0/24"]}},
        \\ "route":{"rules":["IP-CIDR,::ffff:203.0.113.1/120,block","RULE-SET,v4,direct",
        \\ "IP-CIDR6,::ffff:0:0/96,block","IP-CIDR6,::ffff:0:0/95,direct","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    try t.expectEqual(0b111, p.matchIp(ip).bits.words[0]);
    try t.expect(p.matchIp(ip).skip);
    var other = ip;
    other.ip.bytes[3] = 8;
    try t.expect(!p.matchIp(other).skip);
    other.ip.bytes[2] = 114;
    try t.expectEqual(0b100, p.matchIp(other).bits.words[0]);
    const v6 = abi.Address.fromIp(try std.Io.net.IpAddress.parse("::fffe:1:2", 0));
    try t.expectEqual(0b1000, p.matchIp(v6).bits.words[0]);
}

test "no-resolve is optional on IP conditions in routes, skip and classical sets" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const cidr = comptime field(1, "\xc0\x00\x02\x00") ++ "\x10\x18";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "geo.dat", .data = field(1, field(1, "test") ++ field(2, cidr)) });
    var cfg = try fixture(tmp, &arena, "test.json",
        \\{"gateway":{"lan":["a"],"geoip":"geo.dat"},
        \\ "sniffing":{"skip":["IP-CIDR,203.0.113.0/24,no-resolve","IP-CIDR6,2001:db8::/32,no-resolve","GEOIP,test,no-resolve"]},
        \\ "rule_sets":{"s":{"type":"inline","behavior":"classical","payload":[
        \\ "IP-CIDR6,::ffff:203.0.113.0/120,no-resolve","IP-CIDR,2001:db8::/32,no-resolve","GEOIP,test,no-resolve"]}},
        \\ "route":{"rules":["IP-CIDR,203.0.113.0/24,block,no-resolve","IP-CIDR6,2001:db8::/32,block,no-resolve",
        \\ "GEOIP,test,block,no-resolve","RULE-SET,s,direct","MATCH,direct"]}}
    );
    defer cfg.deinit();
    for ([_][]const u8{ "203.0.113.7", "2001:db8::1", "192.0.2.42" }) |addr| {
        const hits = cfg.policy.matchIp(abi.Address.fromIp(try std.Io.net.IpAddress.parse(addr, 0)));
        try t.expectEqual(0b11, hits.bits.words[0]);
        try t.expect(hits.skip);
    }
}

test "no-resolve as a target does not split a regex or process name at an embedded comma" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "target",
        \\{"gateway":{"wan":["a"]},"outbounds":{
        \\ "worker":{"type":"socks5","server":"127.0.0.1","port":1080},
        \\ "2}$":{"type":"socks5","server":"127.0.0.1","port":1081},
        \\ "no-resolve":{"type":"socks5","server":"127.0.0.1","port":1082}},
        \\ "route":{"rules":["DOMAIN-REGEX,^a{1,2}$,no-resolve","PROCESS-NAME,app,worker,no-resolve",
        \\ "PROCESS-NAME,app,block,no-resolve","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const target = try cfg.settings.target("no-resolve");
    try t.expectEqual(target, try cfg.policy.matchFlow("aa", null, ip, tcp, 443, null, null));
    for ([_][]const u8{ "app,worker", "app,block" }) |name| {
        var proc: abi.ProcessName = .{ .bytes = @splat(0) };
        @memcpy(proc.bytes[0..name.len], name);
        try t.expectEqual(target, try cfg.policy.matchFlow(null, null, ip, tcp, 443, null, proc));
    }
}

test "DOMAIN-WILDCARD matches whole names across labels in routes, skip and classical sets" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "wildcard",
        \\{"gateway":{"lan":["a"]},"sniffing":{"skip":["DOMAIN-WILDCARD, BEACONS***.gvt?.com.\t","RULE-SET,s"]},
        \\ "rule_sets":{"s":{"type":"inline","behavior":"classical","payload":[
        \\ "DOMAIN-WILDCARD,*-pcdn-*.biliapi.net ","DOMAIN-WILDCARD,*.ad.*.prod.hosts.ooklaserver.net",
        \\ "DOMAIN-WILDCARD,*-intake-*-datadoghq.com"]}},
        \\ "route":{"rules":["DOMAIN,beacons.gvt1.com,direct","DOMAIN-WILDCARD, beacons*.gvt?.com , block",
        \\ "DOMAIN-WILDCARD,qhimgs?.com,block","DOMAIN-WILDCARD,a?b.test,block","RULE-SET,s,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    for ([_][]const u8{
        "beacons.a.b.GVT1.com.", "QHIMGS9.com", "a.b.test", "a-pcdn-b.biliapi.net", "a.b.ad.c.d.prod.hosts.ooklaserver.net", "x-intake-y-datadoghq.com",
    }) |name| try t.expectEqual(.block, (try p.matchFlow(name, null, ip, tcp, 443, null, null)).action);
    for ([_][]const u8{
        "a.qhimgs1.com", "qhimgs.com", "qhimgs12.com", "qhimgs1xcom", "qhimgs1.com.net", "ad.foo.prod.hosts.ooklaserver.net",
    }) |name| try t.expectEqual(0, (try p.matchDomain(name)).words[0]);
    try t.expectEqual(.direct, (try p.matchFlow("beacons.gvt1.com", null, ip, tcp, 443, null, null)).action);
    try t.expect(try p.shouldSkipSniff("beacons.gvt1.com", ip));
    try t.expect(try p.shouldSkipSniff("x-pcdn-y.biliapi.net", ip));
    try t.expect(!try p.shouldSkipSniff("qhimgs1.com", ip));
}

test "first match across inherited CIDRs, exact, suffix, keyword, ports and protocol" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "test",
        \\{"gateway":{"wan":["wan"]},"outbounds":{"p":{"type":"socks5","server":"127.0.0.1","port":1080}},
        \\ "sniffing":{"skip":["DOMAIN-SUFFIX,push.test","IP-CIDR,203.0.113.0/25"]},
        \\ "route":{"rules":["DOMAIN,Exact.test,p","IP-CIDR,203.0.0.0/16,direct",
        \\ "DOMAIN-SUFFIX,example.org,p","IP-CIDR,203.0.113.1/24,block","DOMAIN-KEYWORD,ALGOLIA,p",
        \\ "IP-CIDR,203.0.113.0/24,direct","IP-CIDR6,2001:db8::/32,block","DST-PORT,443-445,p","NETWORK,udp,direct","MATCH,block"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    const other: abi.Address = .{ .version = 4, .ip = .{ .bytes = @splat(8) } };
    try t.expect(p.usesProxy());
    try t.expectEqual(0b101010, p.matchIp(ip).bits.words[0]);
    for (p.prefixes.items) |prefix| {
        try t.expectEqual(prefix.len != 25, prefix.needsInstall(p));
    }
    try t.expectEqual(0b10100, (try p.matchDomain("ALGOLIA.Example.org.")).words[0]);
    try t.expectEqual(0, (try p.matchDomain("notexample.org")).words[0]);
    try t.expectEqual(1, (try p.matchFlow("exact.TEST.", null, ip, tcp, 443, null, null)).outbound);
    try t.expectEqual(.direct, (try p.matchFlow("x.exact.test", null, ip, tcp, 443, null, null)).action);
    try t.expectEqual(.direct, (try p.matchFlow("example.org", null, ip, tcp, 80, null, null)).action);
    try t.expectEqual(.proxy, (try p.matchFlow(null, null, other, udp, 445, null, null)).action);
    try t.expectEqual(.direct, (try p.matchFlow(null, null, other, udp, 446, null, null)).action);
    try t.expectEqual(.block, (try p.matchFlow(null, null, other, tcp, 446, null, null)).action);
    try t.expect(try p.shouldSkipSniff(null, ip));
    try t.expect(try p.shouldSkipSniff("a.push.test", other));
    try t.expect(!try p.shouldSkipSniff("example.org", other));
}

test "PROCESS-NAME merges exact local hits and skip in rule order" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const full: abi.ProcessName = .{ .bytes = @splat('x') };
    const app: abi.ProcessName = .{ .bytes = "App".* ++ @as([61]u8, @splat(0)) };
    const other: abi.ProcessName = .{ .bytes = "app".* ++ @as([61]u8, @splat(0)) };
    const data =
        \\{"gateway":{"wan":["wan"]},
        \\ "sniffing":{"enable":true,"protocols":["http"],"skip":["PROCESS-NAME,App"]},
        \\ "route":{"rules":["DST-PORT,443,direct","PROCESS-NAME,
    ++ full.bytes ++
        \\,block","DOMAIN,first.test,direct","PROTOCOL,http,block","PROCESS-NAME,App,direct",
        \\ "IP-CIDR,203.0.113.0/24,block","PROCESS-NAME,App,direct","MATCH,block"]}}
    ;
    var cfg = try config.parse(t.allocator, &arena, t.io, "test", data);
    defer cfg.deinit();
    const p = &cfg.policy;
    try t.expectEqual(2, p.processes.count());
    try t.expectEqual(0b1010000, p.matchProcess(app).bits.words[0]);
    try t.expect(p.matchProcess(app).skip);
    try t.expectEqual(.direct, (try p.matchFlow(null, null, ip, tcp, 443, null, full)).action);
    try t.expectEqual(.block, (try p.matchFlow("first.test", null, ip, tcp, 80, null, full)).action);
    try t.expectEqual(.direct, (try p.matchFlow(null, null, ip, tcp, 80, null, app)).action);
    try t.expectEqual(.block, (try p.matchFlow(null, null, ip, tcp, 80, null, other)).action);
    try t.expectEqual(.block, (try p.matchFlow(null, null, ip, tcp, 80, null, null)).action);
    try t.expect(try p.sniffDecision(null, null, ip, tcp, 80, full) == .none);
    try t.expect(try p.sniffDecision(null, null, ip, tcp, 80, app) == .skip);
    try t.expect(try p.sniffDecision(null, null, ip, tcp, 80, other) == .start);
}

test "configured order, protocol priority and static sniff short circuits" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "test",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"host","port":1080}},
        \\ "sniffing":{"enable":true,"protocols":["http,80,8080-8880","tls,443","stun","quic,443"],
        \\ "skip":["IP-CIDR,192.0.2.0/24","DOMAIN,skip.test"]},
        \\ "route":{"rules":["DST-PORT,8081,block","DOMAIN,fast.test,direct","PROTOCOL,http,p",
        \\ "IP-CIDR,203.0.113.0/24,block","PROTOCOL,quic,p","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    try t.expectEqual(.http, p.sniffers[0].protocol);
    try t.expectEqual(.stun, p.sniffers[2].protocol);
    try t.expect(p.sniffers[0].accepts(tcp, 8880));
    try t.expect(!p.sniffers[0].accepts(tcp, 8881));
    try t.expectEqual(.proxy, (try p.matchFlow(null, null, ip, tcp, 80, .http, null)).action);
    try t.expectEqual(.block, (try p.matchFlow(null, null, ip, tcp, 80, null, null)).action);
    try t.expectEqual(.direct, (try p.matchFlow("fast.test", null, ip, tcp, 80, .http, null)).action);
    try t.expectEqual(.block, (try p.matchFlow(null, null, ip, udp, 443, .quic, null)).action);
    try t.expect(try p.sniffDecision(null, null, ip, tcp, 80, null) == .start);
    var session = cfg.sniffSession(p.sniffers, tcp, 80, 100);
    try t.expect(try session.feed(arena.allocator(), 129, "GET /") == .need_more);
    try t.expect(try session.feed(arena.allocator(), 130, "GET /") == .not_applicable);
    try t.expect(!try p.shouldSniffFlow(null, null, ip, tcp, 8081, null));
    try t.expect(!try p.shouldSniffFlow(null, null, ip, udp, 80, null));
    try t.expect(!try p.shouldSniffFlow("skip.test", null, ip, tcp, 80, null));
    try t.expect(!try p.shouldSniffFlow("other.test", null, ip, udp, 443, null));
    const skip: abi.Address = .{ .version = 4, .ip = .{ .bytes = .{ 192, 0, 2, 1 } ++ @as([12]u8, @splat(0)) } };
    try t.expect(!try p.shouldSniffFlow(null, null, skip, tcp, 80, null));
    const bits = try p.matchDomain("fast.test");
    try t.expect(!try p.shouldSniffFlow(null, .{ .bits = bits }, ip, tcp, 80, null));
    try t.expect(try p.shouldSniffFlow(null, .{ .bits = bits, .conflict_slot = @intCast(bits.first().?) }, ip, tcp, 80, null));
}

test "unknown domain and conflicting names only defer on domain-capable services" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "domain",
        \\{"gateway":{"lan":["a"]},"sniffing":{"enable":true,"protocols":["tls,443","stun,3478"],
        \\ "skip":["IP-CIDR,192.0.2.0/24"]},
        \\ "route":{"rules":["DOMAIN,a.test,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    try t.expect(p.usesProxy());
    try t.expect(p.prefixes.items[0].needsInstall(p));
    const conflict: abi.Projection = .{ .bits = try p.matchDomain("a.test"), .conflict_slot = 0 };
    for ([_]?abi.Projection{ null, conflict }) |projection| {
        try t.expect(try p.shouldSniffFlow(null, projection, ip, tcp, 443, null));
        try t.expect(!try p.shouldSniffFlow(null, projection, ip, tcp, 3478, null));
        try t.expect(!try p.shouldSniffFlow(null, projection, ip, udp, 443, null));
    }
    try t.expect(!try p.shouldSniffFlow(null, .{}, ip, tcp, 443, null));
    try t.expect(!try p.shouldSniffFlow(null, .{ .skip = 1 }, ip, tcp, 443, null));

    var stun = try config.parse(t.allocator, &arena, t.io, "stun",
        \\{"gateway":{"lan":["a"]},"sniffing":{"enable":true,"protocols":["stun"]},
        \\ "route":{"rules":["DOMAIN,a.test,block","MATCH,direct"]}}
    );
    defer stun.deinit();
    try t.expect(!stun.policy.usesProxy());
    try t.expect(!try stun.policy.shouldSniffFlow(null, conflict, ip, tcp, 3478, null));
}

test "protocol miss retains unambiguous domain decisions unless sniffing supplies a name" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "projection",
        \\{"gateway":{"lan":["a"]},"outbounds":{"p":{"type":"socks5","server":"host","port":1080},"q":{"type":"socks5","server":"host","port":1081}},
        \\ "sniffing":{"enable":true,"protocols":["http"]},
        \\ "route":{"rules":["PROTOCOL,http,p","DOMAIN-SUFFIX,deny.test,block","DOMAIN-SUFFIX,pass.test,direct","DOMAIN-SUFFIX,via.test,q","MATCH,p"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    for ([_][]const u8{ "deny.test", "pass.test", "via.test" }) |name| {
        const projection: abi.Projection = .{ .bits = try p.matchDomain(name) };
        try t.expect(try p.shouldSniffFlow(null, projection, ip, tcp, 80, null));
        try t.expectEqual(try p.matchFlow(name, null, ip, tcp, 80, null, null), try p.matchFlow(null, projection, ip, tcp, 80, null, null));
        try t.expectEqual(p.fallback, try p.matchFlow("other.test", projection, ip, tcp, 80, null, null));
    }
    const conflict: abi.Projection = .{ .bits = try p.matchDomain("deny.test"), .conflict_slot = 1 };
    try t.expectEqual(p.fallback, try p.matchFlow(null, conflict, ip, tcp, 80, null, null));
}

test "disabled sniffing does not install redundant skip prefixes" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "test",
        \\{"gateway":{"lan":["a"]},"sniffing":{"skip":["IP-CIDR,10.0.0.0/8"]},
        \\ "route":{"rules":["IP-CIDR,10.0.0.0/8,block","IP-CIDR,10.1.0.0/16,block",
        \\ "IP-CIDR,10.1.2.0/24,direct","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const prefixes = cfg.policy.prefixes.items;
    try t.expectEqual(3, prefixes.len);
    for (prefixes) |p| {
        try t.expect(p.hits.skip);
        try t.expectEqual(p.len != 16, p.needsInstall(&cfg.policy));
    }
}

test "parent lookup backtracks across siblings, including /0 and non-byte-aligned IPv6" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "policy",
        \\{"gateway":{"lan":["a"]},"route":{"rules":[
        \\ "IP-CIDR,2001:db8::1/128,block","IP-CIDR,2001:db8::/33,direct",
        \\ "IP-CIDR,2001:db8:1000::/36,block","IP-CIDR,0.0.0.0/0,direct","IP-CIDR,::/0,block","MATCH,block"]}}
    );
    defer cfg.deinit();
    try t.expect(!cfg.policy.usesProxy());
    try t.expectEqual(.direct, (try cfg.policy.matchFlow(null, null, ip, tcp, 1, null, null)).action);
    for ([_]struct { []const u8, abi.Action }{
        .{ "2001:db8::1", .block },
        .{ "2001:db8:1000::1", .direct },
        .{ "2001:db8:7fff::", .direct },
        .{ "2001:db8:8000::", .block },
    }) |case| {
        const addr: abi.Address = .{ .version = 6, .ip = .{ .bytes = (try std.Io.net.Ip6Address.parse(case[0], 0)).bytes } };
        try t.expectEqual(case[1], (try cfg.policy.matchFlow(null, null, addr, tcp, 1, null, null)).action);
    }
}

test "DNS hijack compiles wildcard and literal destinations in network order without listen" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "dns",
        \\{"gateway":{"lan":["eth"]},"route":{"rules":["MATCH,block"]},
        \\ "dns":{"hijack":["any:53","tcp://203.0.113.7:65535","tcp+udp://[2001:db8::1]:1","udp://any:5353"],
        \\ "cache_size":4096,"upstream":"dns.test:53"}}
    );
    defer cfg.deinit();
    const dns = cfg.settings.dns.?;
    try t.expectEqual(0, dns.listen.len);
    try t.expectEqual(4096, dns.cache_size);
    try t.expectEqual(5, dns.hijack.len);
    for (dns.hijack, [_]u8{ 0, 4, 6, 6, 0 }, [_]u8{ udp, tcp, udp, tcp, udp }, [_]u16{ 53, 65535, 1, 1, 5353 }) |key, version, protocol, port| {
        try t.expectEqual(version, key.version);
        try t.expectEqual(protocol, key.protocol);
        try t.expectEqual(std.mem.nativeToBig(u16, port), key.port);
    }
    try t.expectEqual(ip.ip, dns.hijack[1].ip);
    try t.expectEqual((try std.Io.net.IpAddress.parse("2001:db8::1", 0)).ip6.bytes, dns.hijack[2].ip.bytes);
}

test "DNS endpoint transport defaults and explicit protocols" {
    const parse = config.DnsEndpoint.parse;
    try t.expectEqual(.@"tcp+udp", (try parse("[::1]:53", .listen)).transport);
    try t.expectEqual(.udp, (try parse("dns.test:5353", .upstream)).transport);
    try t.expectEqual(.tcp, (try parse("tcp://[::1]:53", .upstream)).transport);
    try t.expectEqual(.udp, (try parse("udp://127.0.0.1:53", .listen)).transport);
    try t.expectError(error.InvalidAddress, parse("tcp+udp://dns.test:53", .listen));
    try t.expectEqualStrings("dns.test:53", (try parse("tcp+udp://dns.test:53", .upstream)).address);
    try t.expectError(error.InvalidDnsTransport, parse("https://dns.test:443", .upstream));
    try t.expectError(error.InvalidEndpoint, parse("tcp://localhost", .listen));
}

test "DOMAIN-REGEX preserves commas, priority and sniffing exclusions" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "regex",
        \\{"gateway":{"lan":["a"]},"sniffing":{"skip":["DOMAIN-REGEX,^(?:skip|备用)\\d{1,2}\\.test$"]},
        \\ "route":{"rules":["DOMAIN-REGEX,(?i)^(?:ONE|two)\\d{2,4}\\.test$,block","DOMAIN-SUFFIX,test,direct","MATCH,block"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    try t.expectEqual(3, (try p.matchDomain("OnE42.Test.")).words[0]);
    try t.expectEqual(.block, (try p.matchFlow("two1234.test", null, ip, tcp, 1, null, null)).action);
    try t.expectEqual(.direct, (try p.matchFlow("two12345.test", null, ip, tcp, 1, null, null)).action);
    try t.expect(try p.shouldSkipSniff("备用12.test", ip));
    try t.expect(!try p.shouldSkipSniff("skip123.test", ip));
    try t.expectEqual(null, (try p.matchDomain("\xff")).first());
    try t.expectEqual(.direct, (try p.matchFlow("\xff.test", null, ip, tcp, 1, null, null)).action);
    try t.expectEqual(.block, (try p.matchFlow("\xff", null, ip, tcp, 1, null, null)).action);
    try t.expect(!try p.shouldSkipSniff("\xff", ip));
}

test "DNS labels, regex deduplication, limits and cleanup" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "test",
        \\{"gateway":{"lan":["lan"]},"outbounds":{"p":{"type":"socks5","server":"host","port":1080,"udp":false}},
        \\ "sniffing":{"skip":["DOMAIN-REGEX,^x$"]},
        \\ "route":{"rules":["DOMAIN-REGEX,^x$,block","DOMAIN-REGEX,^x$,direct",
        \\ "DOMAIN-REGEX,(*NO_JIT)(*LIMIT_MATCH=1)^(a+)+$,block",
        \\ "DOMAIN,_acme-challenge.example.com,block","DOMAIN-SUFFIX,.Example.com.,direct",
        \\ "DST-PORT,53,direct","MATCH,block"]}}
    );
    defer cfg.deinit();
    const p = &cfg.policy;
    try t.expect(!cfg.settings.outbounds.get("p").?.supportsUdp());
    try t.expectEqual(2, p.regexes.count());
    try t.expectEqual(3, (try p.matchDomain("x")).words[0]);
    try t.expect(try p.shouldSkipSniff("x", ip));
    try t.expectEqual(.direct, (try p.matchFlow("aaaa", null, ip, udp, 53, null, null)).action);
    try t.expectEqual(.direct, (try p.matchFlow("\xff", null, ip, udp, 53, null, null)).action);
    try t.expectEqual(.block, (try p.matchFlow("_ACME-challenge.example.com.", null, ip, tcp, 53, null, null)).action);
    try t.expectEqual(.direct, (try p.matchFlow("_443._udp.example.com", null, ip, tcp, 1, null, null)).action);
    cfg.deinit();
    try t.expectEqual(0, p.regexes.count());
    try t.expect(p.scratch == null);
}

test "concurrent regex lookups share a policy, not match data" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var cfg = try config.parse(t.allocator, &arena, t.io, "test",
        \\{"gateway":{"wan":["wan"]},"route":{"rules":["DOMAIN-REGEX,^api\\d+$,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    const Worker = struct {
        fn run(p: *const Policy, name: []const u8, expected: abi.Action, ok: *bool) void {
            for (0..1000) |_| {
                const route = p.matchFlow(name, null, ip, tcp, 443, null, null) catch return;
                if (route.action != expected) return;
            }
            ok.* = true;
        }
    };
    var a = false;
    var b = false;
    const thread = try std.Thread.spawn(.{}, Worker.run, .{ &cfg.policy, "api42", abi.Action.block, &a });
    Worker.run(&cfg.policy, "api", .direct, &b);
    thread.join();
    try t.expect(a and b);
}

test "inverse GeoIP complements overlapping CIDRs across both address families" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const ips = comptime field(1, field(1, "inv") ++ "\x18\x01" ++
        field(2, field(1, "\xcb\x00\x71\x01") ++ "\x10\x20") ++
        field(2, field(1, "\xcb\x00\x71\x00") ++ "\x10\x18"));
    try tmp.dir.writeFile(t.io, .{ .sub_path = "geoip.dat", .data = ips });
    var cfg = try fixture(tmp, &arena, "inv.json",
        \\{"gateway":{"lan":["a"],"geoip":"geoip.dat"},"route":{"rules":["GEOIP,INV,block","MATCH,direct"]}}
    );
    defer cfg.deinit();
    try t.expectEqual(.direct, (try cfg.policy.matchFlow(null, null, ip, tcp, 1, null, null)).action);
    for ([_]u8{ 4, 6 }) |version| {
        const other: abi.Address = .{ .version = version, .ip = .{ .bytes = @splat(0) } };
        try t.expectEqual(.block, (try cfg.policy.matchFlow(null, null, other, tcp, 1, null, null)).action);
    }
}

test "slot coalescing and capacity across words" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var p: Policy = .{ .fallback = .{} };
    for (0..abi.Bitmap.capacity) |i| {
        const route: abi.Route = .{ .mark = @intCast(i) };
        _ = try p.slot(arena.allocator(), route);
        try t.expectEqual(i, (try p.slot(arena.allocator(), route)).bits.first().?);
    }
    try t.expectError(error.TooManyRuleSlots, p.slot(arena.allocator(), .{}));
}

fn field(comptime id: u8, comptime data: []const u8) []const u8 {
    return &[_]u8{ id * 8 + 2, data.len } ++ data;
}

test "stream selected GeoIP and GeoSite groups, filter attributes and match Regex" {
    t.log_level = .err;
    defer t.log_level = .warn;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const cidr = comptime field(1, "\xcb\x00\x71\x00") ++ "\x10\x18";
    const ips = comptime field(1, field(2, cidr) ++ field(1, "TeSt") ++ "\x25abcd");
    const site = comptime field(1, "AI-!cn") ++ field(2, "\x08\x02" ++ field(2, "Example.org") ++ field(3, field(1, "Cn") ++ "\x10\x01")) ++
        field(2, "\x08\x03" ++ field(2, "full.test") ++ field(3, field(1, "cn") ++ "\x10\x00")) ++ field(2, field(2, "needle")) ++ field(2, "\x08\x01" ++ field(2, "(?i)^(?:Ab|cd)\\d{2,4}\\.test$") ++ field(3, field(1, "CN")));
    const sites = comptime "\x28\x80\x01" ++ field(1, field(1, "unused") ++ field(2, "\xff")) ++ field(1, site);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "extra.dat", .data = ips });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "geosite.dat", .data = sites });
    const data =
        \\{"gateway":{"lan":["eth0"],"geoip":"extra.dat","geosite":"geosite.dat"},"sniffing":{"skip":["GEOSITE,ai-!cn@!CN","GEOIP,TEST"]},
        \\ "route":{"rules":["GEOSITE,AI-!cn@cn,block","GEOSITE,ai-!cn,direct","GEOIP,test,block","MATCH,direct"]}}
    ;
    var cfg = try fixture(tmp, &arena, "a.json", data);
    defer cfg.deinit();
    try t.expectEqual(3, (try cfg.policy.matchDomain("CD123.test.")).words[0]);
    try t.expectEqual(0, (try cfg.policy.matchDomain("sub.ab123.test")).words[0]);
    try t.expectEqual(3, (try cfg.policy.matchDomain("sub.example.org")).words[0]);
    try t.expectEqual(2, (try cfg.policy.matchDomain("full.test")).words[0]);
    try t.expectEqual(0, (try cfg.policy.matchDomain("a.full.test")).words[0]);
    try t.expectEqual(.block, (try cfg.policy.matchFlow(null, null, ip, udp, 1, null, null)).action);
    try t.expect(try cfg.policy.shouldSkipSniff(null, ip));
    const other: abi.Address = .{ .ip = .{ .bytes = @splat(0) }, .version = 6 };
    try t.expect(try cfg.policy.shouldSkipSniff("full.test", other));
    try t.expect(!try cfg.policy.shouldSkipSniff("ab123.test", other));
    try t.expect(try cfg.policy.shouldSkipSniff("aNEEDLE.test", other));
    try t.expect(!try cfg.policy.shouldSkipSniff("example.org", other));
    try tmp.dir.writeFile(t.io, .{ .sub_path = "extra.dat", .data = field(1, field(1, "other")) });
    try t.expectError(error.MissingGeoTag, fixture(tmp, &arena, "a.json", data));
    for ([_][]const u8{ "\x0a\x7f", "\x80", "\x0a\x80", "\x25x", "\x0a\x01\x80" }) |truncated| {
        try tmp.dir.writeFile(t.io, .{ .sub_path = "extra.dat", .data = truncated });
        try t.expectError(error.TruncatedGeoData, fixture(tmp, &arena, "a.json", data));
    }
    try tmp.dir.deleteFile(t.io, "extra.dat");
    try t.expectError(error.FileNotFound, fixture(tmp, &arena, "a.json", data));
}

test "compilation releases rule-set matches and domain builders before the policy arena" {
    const matches =
        \\{"gateway":{"lan":["lan"]},"rule_sets":{"s":{"type":"inline","behavior":"ipcidr","payload":["203.0.113.0/24"]}},
        \\ "route":{"rules":["RULE-SET,s,block","MATCH,direct"]}}
    ;
    const domains =
        \\{"gateway":{"lan":["lan"]},"route":{"rules":["DOMAIN,example.org,block","MATCH,direct"]}}
    ;
    for ([_][]const u8{ matches, domains }) |data| {
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        const settings = try config.parseSettings(&arena, t.io, "config", data);
        var scratch = t.FailingAllocator.init(t.allocator, .{});
        var cfg = try config.compile(scratch.allocator(), arena.allocator(), t.io, "config", &settings, .{});
        defer cfg.deinit();
        try t.expect(scratch.allocated_bytes > 0);
        try t.expectEqual(scratch.allocated_bytes, scratch.freed_bytes);
        try t.expectEqual(.block, (try cfg.policy.matchFlow("example.org", null, ip, tcp, 80, null, null)).action);
    }
}

test "RULE-SET shares slots across repeated references, classical conditions and skip" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const data =
        \\{"gateway":{"wan":["eth"]},"outbounds":{"p":{"type":"socks5","server":"127.0.0.1","port":1080}},
        \\ "sniffing":{"enable":true,"protocols":["tls"],"skip":["RULE-SET,skip"]},
        \\ "rule_sets":{
        \\ "skip":{"type":"inline","behavior":"classical","payload":["DOMAIN-SUFFIX,ex.test","PROCESS-NAME, app ","IP-CIDR,203.0.113.0/24"]},
        \\ "mix":{"type":"inline","behavior":"classical","payload":["DOMAIN-REGEX,^a{1,3}\\.test$","DST-PORT,9000","NETWORK,udp","PROTOCOL,tls","IP-CIDR6,2001:db8::/32"]}},
        \\ "route":{"rules":["DOMAIN,one.ex.test,direct","RULE-SET,mix,p","RULE-SET,skip,block","RULE-SET,mix,direct","MATCH,block"]}}
    ;
    var cfg = try config.parse(t.allocator, &arena, t.io, "rules.json", data);
    defer cfg.deinit();
    const p = &cfg.policy;
    try t.expectEqual(4, p.actions.items.len);
    try t.expectEqual(.direct, (try p.matchFlow("one.ex.test", null, ip, udp, 9000, null, null)).action);
    try t.expectEqual(.proxy, (try p.matchFlow("aa.test", null, ip, tcp, 443, null, null)).action);
    try t.expectEqual(.proxy, (try p.matchFlow(null, null, ip, tcp, 9000, null, null)).action);
    try t.expectEqual(.proxy, (try p.matchFlow(null, null, ip, tcp, 443, .tls, null)).action);
    try t.expectEqual(.proxy, (try p.matchFlow(null, null, ip, udp, 443, null, null)).action);
    try t.expect((try p.domainHits("a.ex.test")).skip);
    try t.expect(p.matchIp(ip).skip);
    var proc: abi.ProcessName = .{ .bytes = @splat(0) };
    @memcpy(proc.bytes[0..5], " app ");
    try t.expect(p.matchProcess(proc).skip);
}

test "RULE-SET validation rejects missing names, nesting, skip violations and conflicting files" {
    t.log_level = .err;
    defer t.log_level = .warn;
    const start = "{\"gateway\":{\"lan\":[\"eth\"]},\"rule_sets\":{\"s\":{";
    const end = "}},\"route\":{\"rules\":[\"RULE-SET,s,direct\",\"MATCH,block\"]}}";
    const file = "\"type\":\"file\",\"behavior\":\"domain\",\"format\":\"text\",\"path\":\"rules.txt\"";
    const remote = "\"type\":\"http\",\"behavior\":\"domain\",\"format\":\"text\",\"path\":\"rules.txt\",\"url\":\"https://rules.test/list\"";
    const inline_set = "\"type\":\"inline\",\"behavior\":\"classical\",\"payload\":";
    const skip = "}},\"sniffing\":{\"skip\":[\"RULE-SET,s\"]},\"route\":{\"rules\":[\"MATCH,block\"]}}";
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    for ([_]struct { anyerror, []const u8 }{
        .{ error.UnknownRuleSet, "{\"gateway\":{\"lan\":[\"eth\"]},\"route\":{\"rules\":[\"RULE-SET,x,direct\",\"MATCH,block\"]}}" },
        .{ error.InvalidClassicalRule, start ++ inline_set ++ "[\"MATCH,block\"]" ++ end },
        .{ error.InvalidClassicalRule, start ++ inline_set ++ "[\"RULE-SET,s\"]" ++ end },
        .{ error.InvalidSkip, start ++ inline_set ++ "[\"NETWORK,tcp\"]" ++ skip },
        .{ error.InvalidSkip, start ++ inline_set ++ "[\"DST-PORT,22\"]" ++ skip },
        .{ error.InvalidSkip, start ++ inline_set ++ "[\"PROTOCOL,tls\"]" ++ skip },
        .{ error.ExtraColumn, start ++ inline_set ++ "[\"IP-CIDR,192.0.2.0/24,unknown\"]" ++ end },
        .{ error.ExtraColumn, start ++ inline_set ++ "[\"DOMAIN-REGEX,foo,no-resolve\"]" ++ end },
        .{ error.InvalidDomain, start ++ inline_set ++ "[\"DOMAIN-WILDCARD,foo[0-9].test\"]}},\"route\":{\"rules\":[\"MATCH,direct\"]}}" },
        .{ error.InvalidCidr, start ++ inline_set ++ "[\"IP-CIDR6,::ffff:192.0.2.0/129,no-resolve\"]}},\"route\":{\"rules\":[\"MATCH,direct\"]}}" },
        .{ error.InvalidRuleSet, start ++ inline_set ++ "[]" ++ end },
        .{ error.InvalidRuleSet, start ++ inline_set ++ "[\"NETWORK,tcp\"],\"headers\":{}" ++ end },
        .{ error.InvalidRuleSet, start ++ inline_set ++ "[\"NETWORK,tcp\"],\"size_limit\":64" ++ end },
        .{ error.InvalidRuleSet, start ++ inline_set ++ "[\"NETWORK,tcp\"],\"size_limit\":null" ++ end },
        .{ error.InvalidSizeLimit, start ++ file ++ ",\"size_limit\":0" ++ end },
        .{ error.InvalidLocalOptions, "{\"gateway\":{\"lan\":[\"eth\"],\"geoip\":{\"path\":\"ip.dat\",\"size_limit\":64}},\"route\":{\"rules\":[\"MATCH,direct\"]}}" },
        .{ error.InvalidRuleSet, start ++ "\"type\":\"inline\",\"behavior\":\"domain\"" ++ end },
        .{ error.InvalidLocalOptions, start ++ file ++ ",\"interval_sec\":60" ++ end },
        .{ error.InvalidRuleSet, start ++ remote ++ ",\"payload\":[]" ++ end },
        .{ error.InvalidFormat, start ++ "\"type\":\"file\",\"behavior\":\"classical\",\"format\":\"mrs\",\"path\":\"a\"" ++ end },
        .{ error.InvalidInterval, start ++ remote ++ ",\"interval_sec\":0" ++ end },
        .{ error.InvalidSizeLimit, start ++ remote ++ ",\"size_limit\":0" ++ end },
        .{ error.UnknownOutbound, start ++ remote ++ ",\"outbound\":\"absent\"" ++ end },
        .{ error.DuplicateDataPath, start ++ remote ++ "},\"other\":{" ++ file ++ end },
        .{ error.DuplicateDataPath, "{\"gateway\":{\"lan\":[\"eth\"],\"geoip\":\"a/../rules.txt\"},\"rule_sets\":{\"s\":{" ++ remote ++ end },
    }) |case| try t.expectError(case[0], config.parse(t.allocator, &arena, t.io, "config.json", case[1]));
}

test "normalized file and parent paths conflict in either order, including the config" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const start = "{\"gateway\":{\"lan\":[\"eth\"],\"geoip\":";
    const end = "},\"route\":{\"rules\":[\"MATCH,direct\"]}}";
    for ([_][]const u8{
        start ++ "\"data\",\"geosite\":\"x/../data/site.dat\"" ++ end,
        start ++ "\"data/ip.dat\",\"geosite\":\"./data\"" ++ end,
        start ++ "\"./config.json/ip.dat\"" ++ end,
        start ++ "\".\"" ++ end,
    }) |data| try t.expectError(error.DuplicateDataPath, config.parse(t.allocator, &arena, t.io, "config.json", data));
}

test "local file rule set enforces size_limit" {
    t.log_level = .err;
    defer t.log_level = .warn;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const data =
        \\{"gateway":{"lan":["eth"]},"rule_sets":{"s":{"type":"file","behavior":"domain","format":"text","path":"rules","size_limit":6}},
        \\ "route":{"rules":["RULE-SET,s,direct","MATCH,block"]}}
    ;
    try tmp.dir.writeFile(t.io, .{ .sub_path = "rules", .data = "a.test" });
    var cfg = try fixture(tmp, &arena, "config.json", data);
    defer cfg.deinit();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "rules", .data = "aa.test" });
    try t.expectError(error.StreamTooLong, fixture(tmp, &arena, "config.json", data));
}

test "file YAML, HTTP text and missing remote GeoSite compile offline relative to data_dir" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    try tmp.dir.createDirPath(t.io, "data");
    try tmp.dir.writeFile(t.io, .{ .sub_path = "data/sites.yaml", .data = "payload:\n  - '+.a.test'\n  - \".b.test\"\n" });
    const data =
        \\{"gateway":{"lan":["eth"],"data_dir":"data","geosite":{"path":"site.dat","url":"https://rules.test/geo"}},
        \\ "outbounds":{"p":{"type":"socks5","server":"proxy.test","port":1080}},
        \\ "rule_sets":{"a":{"type":"file","format":"yaml","behavior":"domain","path":"sites.yaml"},
        \\ "b":{"type":"http","format":"text","behavior":"ipcidr","path":"ip.txt","url":"https://rules.test/ip","headers":{"User-Agent":"engwiz"},"outbound":"p"}},
        \\ "route":{"rules":["RULE-SET,a,block","RULE-SET,b,block","GEOSITE,CN,block","MATCH,direct"]}}
    ;
    var cfg = try fixture(tmp, &arena, "test", data);
    defer cfg.deinit();
    try t.expectEqual(2, cfg.settings.remotes.count());
    const remote = cfg.settings.remotes.values()[1];
    try t.expectEqual(86400, remote.interval_sec);
    try t.expectEqual(1, remote.outbound);
    try t.expectEqualStrings("engwiz", remote.headers[0].value);
    try t.expectEqual(.block, (try cfg.policy.matchFlow("a.test", null, ip, tcp, 80, null, null)).action);
    try t.expectEqual(.direct, (try cfg.policy.matchFlow("b.test", null, ip, tcp, 80, null, null)).action);
    try t.expectEqual(.block, (try cfg.policy.matchFlow("c.b.test", null, ip, tcp, 80, null, null)).action);
    try t.expectError(error.FileNotFound, tmp.dir.statFile(t.io, "data/ip.txt", .{}));
    try tmp.dir.writeFile(t.io, .{ .sub_path = "data/ip.txt", .data = "# a\n203.0.113.0/24\n" });
    var cached = try fixture(tmp, &arena, "test", data);
    defer cached.deinit();
    try t.expectEqual(.block, (try cached.policy.matchFlow(null, null, ip, tcp, 80, null, null)).action);
}

test "cached remote GeoSite streams selected records but pending downloads validate every group" {
    t.log_level = .err;
    defer t.log_level = .warn;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const data =
        \\{"gateway":{"lan":["eth"],"geosite":{"path":"site","url":"https://rules.test/site","size_limit":25}},
        \\ "route":{"rules":["GEOSITE,A,block","MATCH,direct"]}}
    ;
    const sites = comptime field(1, field(1, "A") ++ field(2, "\x08\x03" ++ field(2, "ok"))) ++
        field(1, field(1, "B") ++ field(2, "\x08\x01" ++ field(2, "(")));
    try tmp.dir.writeFile(t.io, .{ .sub_path = "site", .data = sites });
    var cfg = try fixture(tmp, &arena, "config", data);
    defer cfg.deinit();
    try t.expectEqual(0, (try cfg.policy.matchDomain("ok")).first().?);
    var inputs: config.Inputs = .{};
    try inputs.pending.put(arena.allocator(), cfg.settings.gateway.geosite.?, sites);
    try t.expectError(error.InvalidRegex, config.compile(t.allocator, arena.allocator(), t.io, "config", &cfg.settings, inputs));
    try tmp.dir.writeFile(t.io, .{ .sub_path = "site", .data = sites ++ "x" });
    try t.expectError(error.StreamTooLong, fixture(tmp, &arena, "config", data));
    try tmp.dir.deleteFile(t.io, "site");
    try t.expectError(error.FileNotFound, config.compile(t.allocator, arena.allocator(), t.io, "config", &cfg.settings, .{}));
    var offline = try fixture(tmp, &arena, "config", data);
    defer offline.deinit();
}
