with subtest("client: WAN-only intercepts the host, not forwarded connections"):
    configure(local, ports)
    routing(gateway, wan)
    probe(client, client_ip, 8003)

with subtest("router: two interfaces, IPv4 and IPv6"):
    configure(routed, ports)
    routing(client, client_ip)
    probe(client, origin, 8004)
    probe(client, None, 8004, "udp")

with subtest(
    "IPv6 SOCKS control connections and UDP relays to dual-stack destinations"
):
    configure(routed, ["DST-PORT,8002,m6", "MATCH,s6"])
    for transport in ("tcp", "udp"):
        probe(client, mihomo, 8002, transport)
        probe(client, origin, 8001, transport)
    router.succeed(f"journalctl -u mihomo | grep -F '[UDP] [{wan[1]}]:'")
    server.succeed(f"journalctl -u sing-box | grep -F 'connection from [{wan[1]}]:'")

# A pending domain decision intercepts even direct traffic. A definite direct
# route (known DNS, excluded port or skip) keeps the original LAN source instead.
app_sniff = {
    "enable": True,
    "protocols": ["tls", "http"],
    "timeout_ms": 2000,
    "override_destination": False,
}
app_paths = (
    ("direct", wan, "direct.cdn.test"),
    ("m", mihomo, "a.cdn.test"),
    ("s", origin, "b.cdn.test"),
)


def applications(mode, path, host="deny.cdn.test"):
    for address, expected in zip(origin, path):
        with subtest(f"apps {mode} {address} -> {expected}"):
            print(
                client.succeed(
                    f"python3 /etc/probe.py apps {mode} {address} {expected} {host} {app_sniff['timeout_ms']}",
                    timeout=timedelta(seconds=20),
                )
            )


with subtest("application services and pinned OpenSSH keys"):
    server.wait_for_unit("apps.service", timeout=ready)
    server.wait_for_open_port(8080, timeout=ready)
    server.wait_for_open_port(9080, timeout=ready)
    server.wait_for_open_port(9443, timeout=ready)
    server.wait_for_open_port(22, timeout=ready)
    key = client.succeed(
        "ssh-keygen -q -t ed25519 -N '' -f /run/app-key && cat /run/app-key.pub"
    )
    server.succeed(
        "install -d -m700 /root/.ssh",
        f"printf %s {shlex.quote(key)} > /root/.ssh/authorized_keys",
    )
    host_key = server.succeed("cat /etc/ssh/ssh_host_ed25519_key.pub")
    client.succeed(f"printf 'origin %s' {shlex.quote(host_key)} > /run/app-hosts")

for outbound, path, _ in app_paths:
    # A new FTPS data flow has its own SNI. STARTTLS must not reclassify
    # the already established control flow on its inner deny.cdn.test SNI.
    app_rules = [
        f"DOMAIN,data.cdn.test,{outbound}",
        "DOMAIN,deny.cdn.test,block",
        "PROTOCOL,tls,block",
        "PROTOCOL,http,block",
        f"MATCH,{outbound}",
    ]
    configure(routed, app_rules, sniffing=app_sniff)
    applications("global", path)
    definite = client_ip if outbound == "direct" else path
    configure(
        routed, app_rules, sniffing={**app_sniff, "protocols": ["tls,443", "http,80"]}
    )
    applications("limited", definite)
    configure(
        routed,
        app_rules,
        sniffing={
            **app_sniff,
            "skip": ["IP-CIDR,192.168.3.4/32", "IP-CIDR6,2001:db8:3::4/128"],
        },
    )
    applications("skip", definite)

with subtest("TLS SNI, CONNECT authority and QUIC SNI with no IP fallback"):
    configure(
        routed,
        [f"DOMAIN,{host},{out}" for out, _, host in app_paths] + ["MATCH,block"],
        sniffing={**app_sniff, "protocols": ["tls", "http", "quic"]},
    )
    for _, path, hostname in app_paths:
        applications("implicit", path, hostname)

with subtest("SMTPS: rewrite an unroutable address to the verified SNI"):
    configure(
        routed,
        ["DOMAIN-SUFFIX,origin.test,m", "MATCH,block"],
        sniffing={**app_sniff, "override_destination": True},
    )
    for address, name, peer in zip(
        ("192.168.3.99", "2001:db8:3::99"), ("v4", "v6"), mihomo
    ):
        print(
            client.succeed(
                f"python3 /etc/probe.py apps override {address} {peer} {name}.origin.test 2000"
            )
        )

with subtest("IMAP STARTTLS and IMAPS: IDLE across unchanged and changed routes"):
    idle_sniff = {**app_sniff, "protocols": ["tls,993"]}
    idle_rules = ["DST-PORT,143,m", "DOMAIN,a.cdn.test,m", "MATCH,block"]
    configure(routed, idle_rules, sniffing=idle_sniff)
    for mode in ("keep", "drop"):
        units = []
        for i, addr in enumerate(origin):
            unit = f"imap-{mode}-{i}"
            units.append(unit)
            client.succeed(
                f"systemd-run --unit={unit} -p RemainAfterExit=yes python3 /etc/probe.py "
                f"apps {mode} {addr} {mihomo[i]} a.cdn.test 2000"
            )
            markers = (
                f"test -f /run/{mode}-{addr}-143 && test -f /run/{mode}-{addr}-993"
            )
            client.wait_until_succeeds(
                f"{markers} || systemctl is-failed -q {unit}", timeout=ready
            )
            client.succeed(markers)
        if mode == "keep":
            configure(routed, ["DST-PORT,8004,s"] + idle_rules, sniffing=idle_sniff)
            server.succeed("touch /run/imap-push")
        else:
            client.succeed("touch /run/imap-reloading")
            configure(
                routed,
                ["DST-PORT,143,s", "DOMAIN,a.cdn.test,s", "MATCH,block"],
                sniffing=idle_sniff,
            )
        for unit in units:
            client.wait_until_succeeds(
                f"systemctl show {unit} -p SubState --value | grep -E '^(exited|failed)$'",
                timeout=timedelta(seconds=8),
            )
            client.succeed(
                f"test $(systemctl show {unit} -p ExecMainStatus --value) = 0"
            )

with subtest("unique DNS removes banner delay even with unrestricted sniffing"):
    app_dns = {
        "listen": [f"{lan[0]}:5353", f"[{lan[1]}]:5353"],
        "upstream": f"tcp+udp://[{origin[1]}]:53",
    }
    for outbound, path, _ in app_paths:
        configure(
            routed,
            [f"DOMAIN-SUFFIX,origin.test,{outbound}", "MATCH,block"],
            sniffing={**app_sniff, "protocols": ["tls", "http", "quic"]},
            dns=app_dns,
        )
        for name, qtype, ip, answer in zip(("v4", "v6"), ("A", "AAAA"), lan, origin):
            query = (
                f"dig +short +tries=1 +time=3 @{ip} -p 5353 {name}.origin.test {qtype}"
            )
            assert client.succeed(query).strip() == answer
        applications("dns", client_ip if outbound == "direct" else path)

with subtest("ordered CIDRs: first hit beats longest prefix"):
    configure(
        routed,
        [
            "IP-CIDR,192.168.3.0/24,m",
            "IP-CIDR,192.168.3.4/32,block",
            "IP-CIDR6,2001:db8:3::/64,m",
            "IP-CIDR6,2001:db8:3::4/128,block",
            "MATCH,s",
        ],
    )
    probe(client, mihomo)
    probe(gateway, mihomo, transport="udp")

with subtest("process rules apply only to local traffic; network and fallback"):
    configure(routed, ["PROCESS-NAME,python3,s", "NETWORK,udp,m", "MATCH,direct"])
    probe(gateway, origin)
    probe(client, client_ip)
    probe(client, mihomo, transport="udp")

with subtest("inline classical and dual-stack CIDR rule sets"):
    configure(
        routed,
        ["RULE-SET,ports,m", "RULE-SET,hosts,s", "MATCH,block"],
        rule_sets={
            "ports": {
                "type": "inline",
                "behavior": "classical",
                "payload": ["DST-PORT,8000-8001"],
            },
            "hosts": {
                "type": "inline",
                "behavior": "ipcidr",
                "payload": ["192.168.3.4/32", "2001:db8:3::4/128"],
            },
        },
    )
    probe(client, mihomo, 8001)
    probe(client, origin, 8002, "udp")

protocols = ["tls", "http", "quic", "dtls", "bittorrent", "stun", "ntp"]
sniff = {
    "enable": True,
    "protocols": [p + ",8005" for p in protocols],
    "override_destination": False,
    "timeout_ms": 600,
}
with subtest("individual protocol rules with all seven sniffers enabled"):
    for protocol in protocols:
        configure(routed, [f"PROTOCOL,{protocol},m", "MATCH,block"], sniffing=sniff)
        if protocol in ("http", "tls", "bittorrent", "stun"):
            probe(client, mihomo, 8005, "tcp", protocol)
        if protocol in ("quic", "dtls", "stun", "bittorrent", "ntp"):
            kind = "dht" if protocol == "bittorrent" else protocol
            probe(client, mihomo, 8005, "udp", kind)
        if protocol == "tls":
            probe(client, mihomo, 8005, "tcp", "split")
    configure(
        routed,
        [f"PROTOCOL,{p},m" for p in protocols] + ["MATCH,block"],
        sniffing={**sniff, "timeout_ms": 1500},
    )
    probe(client, None, 8005, "tcp", "partial")
    probe(client, None, 8005, "tcp", "malformed")
    probe(client, None, 8005, "udp")

domains = [
    "DOMAIN,exact.test,m",
    "DOMAIN-SUFFIX,edge.test,s",
    "DOMAIN-KEYWORD,match,m",
    r"DOMAIN-REGEX,^cdn[0-9]+\.test$,s",
    "DOMAIN,example.com,s",
    "DOMAIN,deny.cdn.test,block",
    "DOMAIN,via.cdn.test,m",
    "DOMAIN,plain.cdn.test,direct",
    "DOMAIN,short.test,direct",
    "MATCH,block",
]
with subtest("domain routing from HTTP Host, fragmented TLS SNI, DTLS and QUIC"):
    configure(routed, domains, sniffing=sniff)
    probe(client, mihomo, 8005, "tcp", "http", "EXACT.test.")
    probe(client, origin, 8005, "tcp", "split", "a.edge.test")
    probe(client, None, 8005, "tcp", "http", "notedge.test")
    probe(client, mihomo, 8005, "udp", "dtls", "my-match.test")
    probe(client, origin, 8005, "tcp", "tls", "cdn42.test")
    probe(client, origin, 8005, "udp", "quic")

with subtest("sniff skip takes precedence over a matching SNI"):
    configure(
        routed,
        domains,
        sniffing={
            **sniff,
            "skip": [
                "IP-CIDR,192.168.3.4/32",
                "IP-CIDR6,2001:db8:3::4/128",
            ],
        },
    )
    probe(client, None, 8005, "tcp", "tls", "exact.test")

with subtest("MRS wildcard, GeoSite, GeoIP and CIDR fallback"):
    # Minimal V2Ray protobuf groups: TEST contains z.test and 192.168.3.4/32.
    for kind, data in (
        ("site", "0a120a0454455354120a080312067a2e74657374"),
        ("ip", "0a100a045445535412080a04c0a803041020"),
    ):
        gateway.succeed(
            f"python3 -c \"open('/run/{kind}.dat', 'wb').write(bytes.fromhex('{data}'))\""
        )
    configure(
        {**routed, "geosite": "/run/site.dat", "geoip": "/run/ip.dat"},
        ["RULE-SET,names,m", "GEOSITE,TEST,s", "GEOIP,TEST,block", "MATCH,direct"],
        sniffing=sniff,
        rule_sets={
            "names": {
                "type": "file",
                "format": "mrs",
                "behavior": "domain",
                "path": "/etc/names.mrs",
            }
        },
    )
    probe(client, mihomo, 8005, "tcp", "http", "x.a.y.example.test")
    probe(client, origin, 8005, "tcp", "tls", "z.test")
    probe(client, ("block", client_ip[1]), 8000)

with subtest("destination override sends a domain instead of the unroutable address"):
    configure(
        routed,
        ["DOMAIN-SUFFIX,origin.test,m", "MATCH,block"],
        sniffing={**sniff, "override_destination": True},
    )
    for address, name, expected in zip(
        ("192.168.3.99", "2001:db8:3::99"), ("v4", "v6"), mihomo
    ):
        client.succeed(
            f"python3 /etc/probe.py {address} 8005 tcp {expected} split {name}.origin.test"
        )

with subtest(
    "HTTPS rule sets: verified direct and SOCKS downloads, cache and automatic reload"
):
    server.succeed(
        "echo DST-PORT,8001 > /run/rules/ports.txt",
        "printf 'payload:\\n  - DST-PORT,8002\\n' > /run/rules/ports.yaml",
    )
    remote = {
        "text": {
            "type": "http",
            "behavior": "classical",
            "format": "text",
            "url": f"https://{origin[0]}:8443/ports.txt",
            "outbound": "m",
            "path": "/run/ports.txt",
            "interval_sec": 2,
        },
        "yaml": {
            "type": "http",
            "behavior": "classical",
            "format": "yaml",
            "url": f"https://[{origin[1]}]:8443/ports.yaml",
            "path": "/run/ports.yaml",
        },
    }
    configure(
        routed, ["RULE-SET,text,m", "RULE-SET,yaml,s", "MATCH,direct"], rule_sets=remote
    )
    gateway.succeed(
        "grep -qx DST-PORT,8001 /run/ports.txt", "grep -q DST-PORT,8002 /run/ports.yaml"
    )
    server.succeed(
        "journalctl -u rules | grep '192.168.3.3 .*GET /ports.txt'",
        "journalctl -u rules | grep '2001:db8:2::2 .*GET /ports.yaml'",
    )
    probe(client, mihomo, 8001)
    probe(client, origin, 8002, "udp")
    server.succeed("echo DST-PORT,8003 > /run/rules/ports.txt")
    gateway.wait_until_succeeds("grep -qx DST-PORT,8003 /run/ports.txt", timeout=ready)
    client.wait_until_succeeds(
        f"python3 /etc/probe.py {origin[0]} 8003 tcp {mihomo[0]}", timeout=ready
    )
    probe(client, client_ip, 8001)
    probe(client, mihomo, 8003)

with subtest(
    "real TLS handshake: lost segment, split records and verified HTTPS response"
):
    server.succeed("echo recovered > /run/rules/tls.txt")
    configure(
        routed,
        ["DOMAIN,rules.test,m", "MATCH,block"],
        sniffing={**sniff, "protocols": ["tls,8443"], "timeout_ms": 2000},
    )
    for address, peer in zip(origin, mihomo):
        client.succeed(f"python3 /etc/probe.py https {address}")
        server.succeed(f"journalctl -u rules | grep '{peer} .*GET /tls.txt'")

with subtest("network jitter, total packet loss and recovery"):
    configure(routed, ports, sniffing=sniff)
    client.succeed("tc qdisc replace dev eth1 root netem delay 25ms 5ms")
    try:
        probe(client, mihomo, 8001, "tcp", "split")
        probe(client, origin, 8002, "udp", "ntp")
        client.succeed("tc qdisc replace dev eth1 root netem loss 100%")
        probe(client, None, 8001, "udp")
        client.succeed("tc -s qdisc show dev eth1 | grep -E 'dropped [1-9]'")
    finally:
        client.succeed("tc qdisc del dev eth1 root")
    probe(client, mihomo, 8001, "udp")

with subtest("failed reload leaves the active routes intact"):
    reload_config({}, valid=False)
    probe(client, mihomo, 8001)

with subtest("server-speaks-first (FTP/SSH) succeeds after sniff timeout (dae #949)"):
    configure(
        routed,
        ["DOMAIN,never.test,block", "MATCH,m"],
        sniffing={
            "enable": True,
            "protocols": ["tls,8007", "http,8007"],
            "timeout_ms": 300,
            "override_destination": False,
        },
    )
    for address, peer in zip(origin, mihomo):
        client.succeed(
            f"python3 /etc/probe.py banner {address} 8007 {peer}",
            timeout=timedelta(seconds=12),
        )

with subtest("TCP half-close preserves server-to-client bulk delivery (RFC 9293)"):
    configure(routed, ["DST-PORT,8008,m", "MATCH,s"])
    for address, peer in zip(origin, mihomo):
        client.succeed(
            f"python3 /etc/probe.py halfclose {address} 8008 {peer}",
            timeout=timedelta(seconds=15),
        )
    configure(routed, ["DST-PORT,8008,s", "MATCH,block"])
    for address, peer in zip(origin, origin):
        client.succeed(
            f"python3 /etc/probe.py halfclose {address} 8008 {peer}",
            timeout=timedelta(seconds=15),
        )

with subtest("zero-length UDP datagrams pass direct and proxied (RFC 768)"):
    configure(routed, ports)
    for port, path in ((8000, client_ip), (8001, mihomo), (8002, origin)):
        for address, peer in zip(origin, path):
            client.succeed(
                f"python3 /etc/probe.py empty-udp {address} {port} {peer}",
                timeout=timedelta(seconds=10),
            )

with subtest("IPv4 and IPv6 relay PMTUD: EMSGSIZE preserves the UDP association"):
    # Limit only the forwarding hop. A server link change makes sing-box close live associations.
    router.succeed("ip link set eth2 mtu 1280")
    try:
        for address, relay, counter in zip(
            origin, ("s", "s6"), ("IcmpInDestUnreachs", "Icmp6InPktTooBigs")
        ):
            # A fresh daemon also resets the shared warning rate limiter.
            gateway.succeed("systemctl stop engwiz")
            configure(routed, [f"DST-PORT,8002,{relay}", "MATCH,block"])
            sb_cursor = (
                server.succeed("journalctl -u sing-box -n1 --show-cursor")
                .split("-- cursor: ")[-1]
                .strip()
            )
            received = int(server.succeed("grep -c '^8002 ' /run/peers"))
            stat = f"nstat -az {counter} | awk '$1 == \"{counter}\" {{print $2}}'"
            before = int(gateway.succeed(stat))
            client.succeed(
                f"python3 /etc/probe.py mtu-udp {address} 8002 {address}",
                timeout=timedelta(seconds=12),
            )
            assert int(gateway.succeed(stat)) > before, counter
            journal = gateway.succeed("journalctl -u engwiz --invocation=0 -o cat")
            assert (
                "UDP packet dropped: EMSGSIZE" in journal
                and "proxy: EMSGSIZE" not in journal
            ), journal
            assert int(server.succeed("grep -c '^8002 ' /run/peers")) == received + 2
            relay_log = server.succeed(
                f"journalctl -u sing-box --after-cursor={shlex.quote(sb_cursor)} -o cat"
            )
            source = wan[0] if relay == "s" else f"[{wan[1]}]"
            assert f"inbound connection from {source}:" in relay_log, relay_log
            assert relay_log.count("outbound packet connection") == 1, relay_log
    finally:
        router.succeed("ip link set eth2 mtu 1500")
        gateway.succeed("ip route flush cache", "ip -6 route flush cache")

with subtest(
    "strict rp_filter=1 on gateway preserves LAN and local proxying (dae #1194)"
):
    gateway.succeed(
        "sysctl -w net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1 "
        "net.ipv4.conf.eth1.rp_filter=1 net.ipv4.conf.eth2.rp_filter=1"
    )
    try:
        gateway.succeed("systemctl restart engwiz")
        configure(routed, ports)
        routing(client, client_ip)
        routing(gateway, wan)
    finally:
        gateway.succeed(
            "sysctl -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 "
            "net.ipv4.conf.eth1.rp_filter=0 net.ipv4.conf.eth2.rp_filter=0"
        )

with subtest("proxied TCP FIN/RST close leaks no direct packets to origin (dae #1165)"):
    configure(routed, ["DST-PORT,8001,m", "MATCH,direct"])
    server.succeed("rm -f /run/leak.stop /run/leak.stop.ready /run/leak.out")
    server.succeed(
        f"systemd-run --unit=leak-watch -p RemainAfterExit=yes python3 /etc/probe.py leak-watch eth1 "
        f"{client_ip[0]},{client_ip[1]} 8001 /run/leak.stop /run/leak.out"
    )
    server.wait_until_succeeds("test -f /run/leak.stop.ready", timeout=ready)
    probe(client, client_ip, 8000)
    for address, peer in zip(origin, mihomo):
        client.succeed(
            f"python3 /etc/probe.py fin-rst {address} 8001 {peer}",
            timeout=timedelta(seconds=15),
        )
    server.succeed("touch /run/leak.stop")
    server.wait_until_succeeds(
        "systemctl show leak-watch -p SubState --value | grep -E '^(exited|failed)$'",
        timeout=ready,
    )
    server.succeed(
        "systemctl is-active leak-watch",
        "test $(systemctl show leak-watch -p ExecMainStatus --value) = 0",
    )
    assert server.succeed("cat /run/leak.out").strip() == ""

with subtest(
    "strict RFC 1928 UDP ASSOCIATE: unspecified addr, FRAG drop, TCP-close teardown and cross-family (dae #1144/#1203)"
):
    for unit, port in (("strict4", 1089), ("strict6", 1090)):
        server.succeed(f"rm -f /run/{unit}.ready /run/{unit}.out")
        server.succeed(
            f"systemd-run --unit={unit} python3 /etc/probe.py strict-socks-server "
            f"{port} /run/{unit}.ready /run/{unit}.out"
        )
        server.wait_until_succeeds(f"test -f /run/{unit}.ready", timeout=ready)
    reload_config(
        {
            "gateway": routed,
            "outbounds": {
                "strict4": {"type": "socks5", "server": origin[0], "port": 1089},
                "strict6": {"type": "socks5", "server": origin[1], "port": 1090},
            },
            "route": {
                "rules": [
                    "DST-PORT,8001,strict4",
                    "DST-PORT,8002,strict6",
                    "MATCH,block",
                ]
            },
        }
    )
    # Cross-family: IPv6 UDP flow over IPv4-only SOCKS5 node, and IPv4 UDP flow over IPv6-only SOCKS5 node.
    client.succeed(
        f"python3 /etc/probe.py strict-socks-client {origin[1]} 8001",
        timeout=timedelta(seconds=15),
    )
    client.succeed(
        f"python3 /etc/probe.py strict-socks-client {origin[0]} 8002",
        timeout=timedelta(seconds=15),
    )
    for unit in ("strict4", "strict6"):
        server.wait_until_succeeds(f"test -f /run/{unit}.out", timeout=ready)
        assert server.succeed(f"cat /run/{unit}.out").strip() == "OK:2"

with subtest("UDP endpoint-independent mapping through Mihomo and userspace direct"):
    for outbound, peers in (("m", mihomo), ("direct", wan)):
        configure(
            routed,
            [f"PROTOCOL,stun,{outbound}", "MATCH,block"],
            sniffing={"enable": True, "protocols": ["stun,8000,8001"]},
        )
        for address, expected in zip(origin, peers):
            client.succeed(f"python3 /etc/probe.py udp-mapping {address} {expected}")
            # The origin records the full peer tuple, including the external source port.
            first, second = server.succeed("tail -n2 /run/peers").splitlines()
            assert first.startswith("8000 ") and second == "8001 " + first[5:], (
                first,
                second,
            )

with subtest(
    "active UDP socket switches routes across consecutive hot reloads (dae #1138)"
):
    for i, addr in enumerate(origin):
        sync = f"/run/udp-reload-{i}"
        unit = f"udp-reload-{i}"
        client.succeed(f"rm -rf {sync} && mkdir -p {sync}")
        configure(routed, ["DST-PORT,8001,m", "MATCH,block"])
        stages = f"{mihomo[i]},{addr},{client_ip[i]},{mihomo[i]}"
        client.succeed(
            f"systemd-run --unit={unit} -p RemainAfterExit=yes python3 /etc/probe.py "
            f"udp-reload {addr} 8001 {stages} {sync}"
        )
        for step, rule in enumerate(
            ("DST-PORT,8001,s", "DST-PORT,8001,direct", "DST-PORT,8001,m"), 1
        ):
            client.wait_until_succeeds(
                f"test -f {sync}/done-{step - 1} || systemctl is-failed -q {unit}",
                timeout=ready,
            )
            client.succeed(f"test -f {sync}/done-{step - 1}")
            configure(routed, [rule, "MATCH,block"])
            client.succeed(f"touch {sync}/go-{step}")
        client.wait_until_succeeds(
            f"test -f {sync}/done-3 || systemctl is-failed -q {unit}", timeout=ready
        )
        client.succeed(
            f"test -f {sync}/done-3",
            f"test $(systemctl show {unit} -p ExecMainStatus --value) = 0",
        )

with subtest(
    "hot reload reordering outbound slots preserves active TCP connections (honk #710)"
):
    client.succeed("rm -rf /run/tcp-reorder && mkdir -p /run/tcp-reorder")
    reload_config(
        {
            "gateway": routed,
            "outbounds": {
                "m": {
                    "type": "socks5",
                    "server": uplink[0],
                    "port": 1080,
                    "username": "test",
                    "password": "pass",
                },
                "s": {"type": "socks5", "server": origin[0], "port": 1080},
            },
            "route": {"rules": ["DST-PORT,8001,m", "DST-PORT,8002,s", "MATCH,block"]},
        }
    )
    client.succeed(
        f"systemd-run --unit=tcp-reorder -p RemainAfterExit=yes python3 /etc/probe.py "
        f"tcp-reorder {origin[0]} 8001 {mihomo[0]} /run/tcp-reorder"
    )
    client.wait_until_succeeds(
        "test -f /run/tcp-reorder/ready || systemctl is-failed -q tcp-reorder",
        timeout=ready,
    )
    client.succeed("test -f /run/tcp-reorder/ready")
    # Swap outbound declaration order so "m" moves from slot 1 to slot 2 with the same endpoint and credentials.
    reload_config(
        {
            "gateway": routed,
            "outbounds": {
                "s": {"type": "socks5", "server": origin[0], "port": 1080},
                "m": {
                    "type": "socks5",
                    "server": uplink[0],
                    "port": 1080,
                    "username": "test",
                    "password": "pass",
                },
            },
            "route": {"rules": ["DST-PORT,8001,m", "DST-PORT,8002,s", "MATCH,block"]},
        }
    )
    client.succeed("touch /run/tcp-reorder/go")
    client.wait_until_succeeds(
        "test -f /run/tcp-reorder/done || systemctl is-failed -q tcp-reorder",
        timeout=ready,
    )
    client.succeed(
        "test -f /run/tcp-reorder/done",
        "test $(systemctl show tcp-reorder -p ExecMainStatus --value) = 0",
    )
    probe(client, origin, 8002)

with subtest("external MAC rewrite on engwiz-host does not break proxying (dae #1196)"):
    configure(routed, ports)
    gateway.succeed("ip link set dev engwiz-host address 02:aa:bb:cc:dd:ee")
    probe(client, mihomo, 8001)
    probe(client, origin, 8002, "udp")
    probe(gateway, mihomo, 8001)
    probe(gateway, origin, 8002, "udp")

with subtest(
    "SIGKILL leaves no network blackhole and allows immediate restart (dae #1181)"
):
    configure(routed, ["MATCH,block"])
    probe(client, None, 8003)
    for _ in range(2):
        pid = gateway.succeed("systemctl show engwiz -p MainPID --value").strip()
        assert pid != "0"
        gateway.succeed(f"kill -9 {pid}")
        gateway.wait_until_succeeds("! systemctl is-active -q engwiz", timeout=ready)
        # TCX bpf_link detaches automatically on process exit, restoring direct connectivity.
        probe(client, client_ip, 8003)
        gateway.succeed("systemctl start engwiz")
        probe(client, None, 8003)

with subtest(
    "long-lived WebSocket (WS/WSS) and SSE (HTTP/HTTPS): framing, streaming, keepalive and reload"
):
    stream_sniff = {
        "enable": True,
        "protocols": ["http,8009", "tls,8444"],
        "timeout_ms": 1500,
        "override_destination": False,
    }
    stream_rules = [
        "DOMAIN,a.cdn.test,m",
        "DOMAIN,b.cdn.test,s",
        "DOMAIN,direct.cdn.test,direct",
        "MATCH,block",
    ]
    configure(routed, stream_rules, sniffing=stream_sniff)
    # 1. Dual-stack WS/WSS & HTTP/HTTPS SSE across Mihomo, sing-box and sniffed-direct.
    for host, path in (
        ("a.cdn.test", mihomo),
        ("b.cdn.test", origin),
        ("direct.cdn.test", wan),
    ):
        for address, peer in zip(origin, path):
            client.succeed(
                f"python3 /etc/probe.py ws ws {address} 8009 {host} {peer}",
                timeout=timedelta(seconds=15),
            )
            client.succeed(
                f"python3 /etc/probe.py ws wss {address} 8444 {host} {peer}",
                timeout=timedelta(seconds=15),
            )
            client.succeed(
                f"python3 /etc/probe.py sse http {address} 8009 {host} {peer} 8 100",
                timeout=timedelta(seconds=15),
            )
            client.succeed(
                f"python3 /etc/probe.py sse https {address} 8444 {host} {peer} 8 100",
                timeout=timedelta(seconds=15),
            )

    # 2. Unchanged route across SIGHUP keeps live WSS and HTTPS SSE streams uninterrupted.
    for name in ("ws-keep", "sse-keep"):
        client.succeed(f"rm -rf /run/{name} && mkdir -p /run/{name}")
    client.succeed(
        f"systemd-run --unit=ws-keep -p RemainAfterExit=yes python3 /etc/probe.py "
        f"ws wss {origin[0]} 8444 a.cdn.test {mihomo[0]} /run/ws-keep keep"
    )
    client.succeed(
        f"systemd-run --unit=sse-keep -p RemainAfterExit=yes python3 /etc/probe.py "
        f"sse https {origin[1]} 8444 b.cdn.test {origin[1]} 12 100 /run/sse-keep keep"
    )
    for name in ("ws-keep", "sse-keep"):
        client.wait_until_succeeds(
            f"test -f /run/{name}/ready || systemctl is-failed -q {name}", timeout=ready
        )
        client.succeed(f"test -f /run/{name}/ready")
    configure(routed, ["DST-PORT,8004,m"] + stream_rules, sniffing=stream_sniff)
    server.succeed("touch /run/sse-keep")
    for name in ("ws-keep", "sse-keep"):
        client.succeed(f"touch /run/{name}/go")
    for name in ("ws-keep", "sse-keep"):
        client.wait_until_succeeds(
            f"test -f /run/{name}/done || systemctl is-failed -q {name}", timeout=ready
        )
        client.succeed(
            f"test -f /run/{name}/done",
            f"test $(systemctl show {name} -p ExecMainStatus --value) = 0",
        )

    # 3. Route change on SIGHUP actively terminates affected WSS and HTTPS SSE streams.
    for name in ("ws-drop", "sse-drop"):
        client.succeed(f"rm -rf /run/{name} && mkdir -p /run/{name}")
    client.succeed(
        f"systemd-run --unit=ws-drop -p RemainAfterExit=yes python3 /etc/probe.py "
        f"ws wss {origin[1]} 8444 a.cdn.test {mihomo[1]} /run/ws-drop drop"
    )
    client.succeed(
        f"systemd-run --unit=sse-drop -p RemainAfterExit=yes python3 /etc/probe.py "
        f"sse https {origin[0]} 8444 b.cdn.test {origin[0]} 40 150 /run/sse-drop drop"
    )
    for name in ("ws-drop", "sse-drop"):
        client.wait_until_succeeds(
            f"test -f /run/{name}/ready || systemctl is-failed -q {name}", timeout=ready
        )
        client.succeed(f"test -f /run/{name}/ready")
    configure(
        routed,
        ["DOMAIN,a.cdn.test,s", "DOMAIN,b.cdn.test,block", "MATCH,block"],
        sniffing=stream_sniff,
    )
    server.succeed("touch /run/sse-drop")
    for name in ("ws-drop", "sse-drop"):
        client.succeed(f"touch /run/{name}/go")
    for name in ("ws-drop", "sse-drop"):
        client.wait_until_succeeds(
            f"test -f /run/{name}/done || systemctl is-failed -q {name}", timeout=ready
        )
        client.succeed(
            f"test -f /run/{name}/done",
            f"test $(systemctl show {name} -p ExecMainStatus --value) = 0",
        )


def rec_cfg(interfaces, rules, sniffing_cfg, extra_dns=None):
    cfg = {
        "gateway": interfaces,
        "outbounds": {
            "rec": {"type": "socks5", "server": origin[0], "port": 1091},
            "m": {
                "type": "socks5",
                "server": (primary if interfaces == side else uplink)[0],
                "port": 1080,
                "username": "test",
                "password": "pass",
            },
        },
        "sniffing": sniffing_cfg,
        "route": {"rules": rules},
    }
    if extra_dns:
        cfg["dns"] = extra_dns
    reload_config(cfg)


with subtest("Telegram iOS Google-SNI, Cloudflare ECH, no-SNI and IP-SNI (no DNS)"):
    server.succeed("rm -f /run/rec-socks.ready")
    server.succeed(
        "systemd-run --unit=rec-socks python3 /etc/probe.py record-socks 1091 /run/rec-socks.ready"
    )
    server.wait_until_succeeds("test -f /run/rec-socks.ready", timeout=ready)

    # 1. Telegram iOS Fake-TLS (~1500B ML-KEM768+GREASE, SNI=www.google.com) with IP/CIDR skip + override_destination=true:
    #    must skip sniffing, ignore DOMAIN,www.google.com,m, and dial original Telegram DC IP (not www.google.com).
    rec_cfg(
        routed,
        [
            "DOMAIN,www.google.com,m",
            "IP-CIDR,192.168.3.4/32,rec",
            "IP-CIDR6,2001:db8:3::4/128,rec",
            "MATCH,block",
        ],
        {
            "enable": True,
            "protocols": ["tls,8005"],
            "timeout_ms": 1500,
            "override_destination": True,
            "skip": ["IP-CIDR,192.168.3.4/32", "IP-CIDR6,2001:db8:3::4/128"],
        },
    )
    for addr in origin:
        client.succeed(
            f"python3 /etc/probe.py sni-probe tg {addr} 8005 www.google.com ip:{addr}:8005",
            timeout=timedelta(seconds=12),
        )

    # 2. Telegram iOS with override_destination=false (no skip): sniffs www.google.com for routing, still dials original IP.
    rec_cfg(
        routed,
        ["DOMAIN,www.google.com,rec", "MATCH,block"],
        {
            "enable": True,
            "protocols": ["tls,8005"],
            "timeout_ms": 1500,
            "override_destination": False,
        },
    )
    for addr in origin:
        client.succeed(
            f"python3 /etc/probe.py sni-probe tg {addr} 8005 www.google.com ip:{addr}:8005",
            timeout=timedelta(seconds=12),
        )

    # 3. Telegram iOS with override_destination=true and NO skip: proves destination IS rewritten to www.google.com without skip.
    rec_cfg(
        routed,
        ["DOMAIN,www.google.com,rec", "MATCH,block"],
        {
            "enable": True,
            "protocols": ["tls,8005"],
            "timeout_ms": 1500,
            "override_destination": True,
        },
    )
    for addr in origin:
        client.succeed(
            f"python3 /etc/probe.py sni-probe tg {addr} 8005 www.google.com domain:www.google.com:8005",
            timeout=timedelta(seconds=12),
        )

    # 4. Cloudflare ECH ClientHelloOuter (SNI=cloudflare-ech.com + 0xfe0d) without DNS:
    #    with override_destination=false, routes by outer SNI while preserving original IP;
    #    with override_destination=true, rewrites to outer SNI, while no-SNI and IP-literal SNI keep original IP.
    rec_cfg(
        routed,
        ["DOMAIN,cloudflare-ech.com,rec", "MATCH,block"],
        {
            "enable": True,
            "protocols": ["tls,8005"],
            "timeout_ms": 1500,
            "override_destination": False,
        },
    )
    for addr in origin:
        client.succeed(
            f"python3 /etc/probe.py sni-probe ech {addr} 8005 cloudflare-ech.com ip:{addr}:8005",
            timeout=timedelta(seconds=12),
        )
    rec_cfg(
        routed,
        ["DOMAIN,cloudflare-ech.com,rec", "PROTOCOL,tls,rec", "MATCH,block"],
        {
            "enable": True,
            "protocols": ["tls,8005"],
            "timeout_ms": 1500,
            "override_destination": True,
        },
    )
    for addr in origin:
        client.succeed(
            f"python3 /etc/probe.py sni-probe ech {addr} 8005 cloudflare-ech.com domain:cloudflare-ech.com:8005",
            timeout=timedelta(seconds=12),
        )
        client.succeed(
            f"python3 /etc/probe.py sni-probe nosni {addr} 8005 '' ip:{addr}:8005",
            timeout=timedelta(seconds=12),
        )
        client.succeed(
            f"python3 /etc/probe.py sni-probe ipsni {addr} 8005 {addr} ip:{addr}:8005",
            timeout=timedelta(seconds=12),
        )

with subtest("LAN-only router ignores local traffic"):
    configure({"lan": ["eth1"]}, ports)
    probe(gateway, wan, 8003)
    probe(client, origin, 8002)


def hijack_dns(interfaces):
    dns = {
        "listen": [f"{lan[0]}:53", f"[{lan[1]}]:53"],
        "hijack": ["tcp+udp://any:53"],
        "upstream": f"tcp+udp://[{origin[1]}]:53",
        "reject_qtypes": ["TXT"],
        "cache_size": 8,
    }
    configure(interfaces, ["DOMAIN-SUFFIX,origin.test,m", "MATCH,block"], dns=dns)

    # The transit router has no DNS server. Its addresses are reachable on both topologies.
    def query(node, dst, transport, name, qtype, expected):
        result = node.succeed(
            f"dig +tries=1 +time=3 +noedns +ignore +noall +comments +answer {transport} @{dst} {name} {qtype}"
        )
        assert "status: NOERROR" in result and f"ANSWER: {len(expected)}," in result, (
            result
        )
        flags = result.split("flags: ", 1)[1].split(";", 1)[0].split()
        assert "tc" not in flags, result
        answers = [
            line.split()[-1]
            for line in result.splitlines()
            if line.strip() and not line.startswith(";")
        ]
        assert answers == expected, result

    for ip in mihomo:
        for transport in ("+tcp", "+notcp"):
            query(client, ip, transport, "big.test", "TXT", [])
    for ip, name, qtype, answer, transport in zip(
        mihomo, ("v4", "v6"), ("A", "AAAA"), origin, ("+notcp", "+tcp")
    ):
        query(client, ip, transport, f"{name}.origin.test", qtype, [answer])
    probe(client, mihomo, 8005)

    server.succeed("systemctl stop dnsmasq")
    try:
        for ip, listener, name, qtype, answer in zip(
            mihomo, lan, ("v4", "v6"), ("A", "AAAA"), origin
        ):
            for transport in ("+tcp", "+notcp"):
                for node, dst in ((client, listener), (client, ip), (gateway, ip)):
                    query(node, dst, transport, f"{name}.origin.test", qtype, [answer])
    finally:
        server.succeed("systemctl start dnsmasq")
        server.wait_for_open_port(53, timeout=ready)


with subtest(
    "dual-stack transparent DNS, shared cache and learned routes on LAN and WAN"
):
    hijack_dns(routed)

with subtest("one-armed gateway: primary router returns directly to client"):
    gateway.succeed(
        "systemctl stop engwiz",
        "ip link set eth2 down",
        "sysctl -w net.ipv4.conf.eth1.send_redirects=0",
    )
    router.succeed(
        "ip route del 192.168.1.0/24",
        "ip -6 route del 2001:db8:1::/64",
        "ip link set side up",
        f"ip addr add {primary[0]}/24 dev side",
        f"ip -6 addr add {primary[1]}/64 dev side nodad",
    )
    route(gateway, server_net, primary)
    configure(side, ports)
    routing(client, client_ip)
    probe(gateway, mihomo, 8001)
    probe(gateway, origin, 8002, "udp")
    for ip in client_ip:
        router.succeed(f"ip route get {ip} | grep 'dev side'")
    for ip, hop in zip(origin, lan):
        client.succeed(f"ip route get {ip} | grep 'via {hop} '")

with subtest(
    "one-armed hot reload keeps WAN interception and >15-char PROCESS-NAME rules (dae #1192/#736)"
):
    gateway.succeed("ln -sf $(command -v python3) /run/engwiz-long-process-name")
    configure(
        side,
        ["PROCESS-NAME,engwiz-long-process-name,s", "DST-PORT,8001,m", "MATCH,block"],
    )
    probe(client, mihomo, 8001)
    for address, peer in zip(origin, origin):
        gateway.succeed(
            f"/run/engwiz-long-process-name /etc/probe.py {address} 8000 tcp {peer}",
            timeout=timedelta(seconds=12),
        )
    gateway.succeed("rm -f /run/engwiz-long-process-name")

with subtest("clients using the primary router bypass Engwiz"):
    route(client, ("default", "default"), primary)
    probe(client, client_ip, 8003)
    probe(client, client_ip, 8001, "udp")
    route(client, ("default", "default"), lan)
    probe(client, mihomo, 8001)


with subtest("one-armed DNS hijack and local listener share cached answers"):
    hijack_dns(side)
    gateway.succeed("systemctl stop engwiz")


def resolve(name, transport):
    for qtype, ip, answer in zip(("A", "AAAA"), lan, origin):
        query = f"dig +short +tries=1 +time=3 {transport} @{ip} -p 5353 {name} {qtype}"
        assert client.succeed(query).strip() == answer


dns = {
    "listen": [f"{lan[0]}:5353", f"[{lan[1]}]:5353"],
    "upstream": f"tcp+udp://[{origin[1]}]:53",
    "reject_qtypes": ["HTTPS"],
}
with subtest("unique DNS beats SNI until its TTL expires, including across reload"):
    configure(side, ["DOMAIN,zero.test,direct"] + domains, sniffing=sniff, dns=dns)
    # RFC 9460: rejected HTTPS (TYPE65) returns NOERROR with empty ANSWER (NODATA), not NXDOMAIN.
    for ip in lan:
        out = client.succeed(f"dig +tries=1 +time=3 @{ip} -p 5353 short.test HTTPS")
        assert "status: NOERROR" in out and "ANSWER: 0" in out, out
        # dae #1149: upstream REFUSED RCODE must pass through intact, never become empty NOERROR.
        refused = client.succeed(
            f"dig +tries=1 +time=3 @{ip} -p 5353 missing.invalid A"
        )
        assert "status: REFUSED" in refused, refused
        # dae #1158 / RFC 1035: non-EDNS UDP >512B sets TC=1 and TCP fallback returns the full TXT set.
        tc = client.succeed(
            f"dig +noedns +ignore +tries=1 +time=3 @{ip} -p 5353 big.test TXT"
        )
        assert " tc;" in tc or " tc " in tc or "tc," in tc, tc
        full = client.succeed(
            f"dig +noedns +tries=1 +time=3 @{ip} -p 5353 big.test TXT"
        )
        assert (
            "status: NOERROR" in full and "ANSWER: 3" in full and "klmnopqrst" in full
        ), full
    # RFC 2181 / dae #1201: TTL=0 record must not pin the IP to direct.
    resolve("zero.test", "+notcp")
    probe(client, mihomo, 8005, "tcp", "tls", "via.cdn.test")
    resolve("short.test", "+tcp")
    probe(client, client_ip, 8005, "tcp", "tls", "via.cdn.test")
    configure(side, domains, sniffing=sniff, dns=dns)
    probe(client, client_ip, 8005, "tcp", "tls", "via.cdn.test")
    for address, peer in zip(origin, mihomo):
        client.wait_until_succeeds(
            f"python3 /etc/probe.py {address} 8005 tcp {peer} tls via.cdn.test",
            timeout=timedelta(seconds=12),
        )

with subtest("CDN: conflicting names on the same address require per-flow sniffing"):
    resolve("deny.cdn.test", "+notcp")
    probe(client, None, 8005, "tcp", "split", "via.cdn.test")
    resolve("via.cdn.test", "+tcp")
    resolve("plain.cdn.test", "+notcp")
    probe(client, mihomo, 8005, "tcp", "split", "via.cdn.test")
    probe(client, None, 8005, "tcp", "http", "deny.cdn.test")
    # After sniffing, direct traffic is relayed by the gateway, not forwarded in-kernel.
    probe(client, lan, 8005, "tcp", "http", "plain.cdn.test")
    probe(client, mihomo, 8005, "udp", "dtls", "via.cdn.test")

with subtest(
    "digit-leading domains work across DNS, SNI and routing (dae #602 / RFC 1123)"
):
    configure(side, ["DOMAIN,163.test,m", "MATCH,block"], sniffing=sniff, dns=dns)
    resolve("163.test", "+notcp")
    probe(client, mihomo, 8005, "tcp", "tls", "163.test")

with subtest(
    "DNS-backed APNs skip, Cloudflare ECH outer SNI vs real DNS, and Domain Fronting"
):
    # Restart engwiz cleanly so DomainTable starts empty before each unique-DNS test.
    gateway.succeed("systemctl stop engwiz")
    rec_cfg(
        side,
        ["PROTOCOL,tls,block", "DOMAIN-SUFFIX,push.apple.com,rec", "MATCH,block"],
        {
            "enable": True,
            "protocols": ["tls,8005"],
            "timeout_ms": 1500,
            "override_destination": True,
            "skip": ["DOMAIN-SUFFIX,push.apple.com"],
        },
        extra_dns=dns,
    )
    resolve("12-courier.push.apple.com", "+notcp")
    # Apple Push: DNS-known push.apple.com skips sniffing immediately (does not hit PROTOCOL,tls,block or stall 1.5s)
    # and dials DNS domain 12-courier.push.apple.com even when payload is binary or carries a mismatched SNI.
    for addr in origin:
        client.succeed(
            f"python3 /etc/probe.py sni-probe apns-bin {addr} 8005 '' domain:12-courier.push.apple.com:8005",
            timeout=timedelta(seconds=10),
        )
        client.succeed(
            f"python3 /etc/probe.py sni-probe tg {addr} 8005 www.google.com domain:12-courier.push.apple.com:8005",
            timeout=timedelta(seconds=10),
        )

    # Cloudflare ECH with unique DNS + reject_qtypes=["HTTPS"]:
    # DNS knows secret.ech.test, so even if client sends ECH ClientHelloOuter (SNI=cloudflare-ech.com + 0xfe0d),
    # unique DNS beats outer SNI: routes to rec and dials secret.ech.test (NOT cloudflare-ech.com).
    gateway.succeed("systemctl stop engwiz")
    rec_cfg(
        side,
        [
            "DOMAIN,cloudflare-ech.com,block",
            "DOMAIN,secret.ech.test,rec",
            "MATCH,block",
        ],
        {
            "enable": True,
            "protocols": ["tls,8005"],
            "timeout_ms": 1500,
            "override_destination": True,
        },
        extra_dns=dns,
    )
    for ip in lan:
        out = client.succeed(
            f"dig +tries=1 +time=3 @{ip} -p 5353 secret.ech.test HTTPS"
        )
        assert "status: NOERROR" in out and "ANSWER: 0" in out, out
    resolve("secret.ech.test", "+notcp")
    for addr in origin:
        client.succeed(
            f"python3 /etc/probe.py sni-probe ech {addr} 8005 cloudflare-ech.com domain:secret.ech.test:8005",
            timeout=timedelta(seconds=12),
        )
        # Also verify GREASE ECH (0xfe0d with real SNI secret.ech.test) works seamlessly.
        client.succeed(
            f"python3 /etc/probe.py sni-probe ech {addr} 8005 secret.ech.test domain:secret.ech.test:8005",
            timeout=timedelta(seconds=12),
        )

    # Domain Fronting (DNS=real.test, SNI=front.test): unique DNS beats forged SNI for both routing and destination.
    gateway.succeed("systemctl stop engwiz")
    rec_cfg(
        side,
        ["DOMAIN,front.test,block", "DOMAIN,real.test,rec", "MATCH,block"],
        {
            "enable": True,
            "protocols": ["tls,8005"],
            "timeout_ms": 1500,
            "override_destination": True,
        },
        extra_dns=dns,
    )
    resolve("real.test", "+notcp")
    for addr in origin:
        client.succeed(
            f"python3 /etc/probe.py sni-probe tg {addr} 8005 front.test domain:real.test:8005",
            timeout=timedelta(seconds=12),
        )

with subtest(
    "dual-stack IPv4/IPv6: GUA vs ULA preference and SOCKS5 domain vs raw IPv6"
):

    def x_peer(cmd):
        out = client.succeed(f"{cmd} -fsS -D - -o /dev/null --max-time 8")
        for line in out.splitlines():
            if line.lower().startswith("x-peer:"):
                return line.split(":", 1)[1].strip()
        raise AssertionError(f"missing X-Peer header:\n{out}")

    def check_direct(preferred, expected_peer):
        code = """
import socket
import urllib.request

addresses = [addr[0] for *_, addr in socket.getaddrinfo("real.test", 9080, type=socket.SOCK_STREAM)]
print(*addresses)
with urllib.request.urlopen("http://real.test:9080", timeout=8) as response:
    print(response.headers["X-Peer"])
"""
        resolved, peer = client.succeed(f"python3 -c {shlex.quote(code)}").splitlines()
        addresses = resolved.split()
        assert set(addresses) == set(origin), (addresses, origin)
        assert addresses[0] == preferred, (addresses, preferred)
        assert peer == expected_peer, (peer, expected_peer)

    dns53 = {
        "listen": [f"{lan[0]}:53", f"[{lan[1]}]:53"],
        "upstream": f"tcp+udp://[{origin[1]}]:53",
        "reject_qtypes": ["HTTPS"],
    }
    gateway.succeed("systemctl stop engwiz")
    configure(
        side,
        [
            "DOMAIN,real.test,direct",
            "DOMAIN-SUFFIX,origin.test,m",
            "IP-CIDR6,2001:db8:3::4/128,m",
            "MATCH,block",
        ],
        sniffing={
            "enable": True,
            "protocols": ["http,9080"],
            "timeout_ms": 500,
            "override_destination": True,
        },
        dns=dns53,
    )
    saved_resolv = client.succeed("cat /etc/resolv.conf 2>/dev/null || true")
    ula_client, ula_gw, ula_router = (
        "fd66:177b:5cd:ae86::1",
        "fd66:177b:5cd:ae86::2",
        "fd66:177b:5cd:ae86::3",
    )
    try:
        client.succeed(f"printf 'nameserver %s\\n' {lan[0]} > /etc/resolv.conf")
        # Both families have matching labels, so IPv6 wins on precedence (RFC 6724 Rule 6).
        check_direct(origin[1], client_ip[1])

        # With a ULA source and a GUA destination, only IPv4 has matching labels (RFC 6724 Rule 5).
        gateway.succeed(f"ip -6 addr add {ula_gw}/64 dev eth1 nodad")
        router.succeed(f"ip -6 addr add {ula_router}/64 dev side nodad")
        client.succeed(
            f"ip -6 addr add {ula_client}/64 dev eth1 nodad",
            f"ip -6 addr del {client_ip[1]}/64 dev eth1",
            f"ip -6 route replace default via {ula_gw}",
        )
        check_direct(origin[0], client_ip[0])
        peer = x_peer("curl -6 http://real.test:9080")
        assert peer == ula_client, (peer, ula_client)

        # SOCKS5 domain override decouples outbound family from client family; raw IPv6 stays IPv6.
        # Clear real.test's unique DNS direct projection before testing sniff-based proxy routing on the same origin IPs.
        gateway.succeed("systemctl restart engwiz")
        peer = x_peer(
            f"curl -6 --resolve v4.origin.test:9080:[{origin[1]}] http://v4.origin.test:9080"
        )
        assert peer == mihomo[0], (peer, mihomo[0])
        peer = x_peer(
            f"curl -4 --resolve v6.origin.test:9080:{origin[0]} http://v6.origin.test:9080"
        )
        assert peer == mihomo[1], (peer, mihomo[1])
        peer = x_peer(f"curl -6 http://[{origin[1]}]:9080")
        assert peer == mihomo[1], (peer, mihomo[1])
    finally:
        client.succeed(
            f"ip -6 addr replace {client_ip[1]}/64 dev eth1 nodad",
            f"ip -6 addr del {ula_client}/64 dev eth1 2>/dev/null || true",
            f"ip -6 route replace default via {lan[1]}",
            f"printf %s {shlex.quote(saved_resolv)} > /etc/resolv.conf",
        )
        gateway.succeed(f"ip -6 addr del {ula_gw}/64 dev eth1 2>/dev/null || true")
        router.succeed(f"ip -6 addr del {ula_router}/64 dev side 2>/dev/null || true")

gateway.succeed("systemctl stop engwiz", "! ip link show engwiz-host")
