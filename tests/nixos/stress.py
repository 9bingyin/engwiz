station_ip = ("192.168.1.5", "2001:db8:1::5")
remote = ("192.168.3.6", "2001:db8:3::6")
for machine, via in ((station, lan), (witness, mihomo)):
    machine.wait_for_unit("multi-user.target", timeout=ready)
    machine.wait_until_succeeds(
        "! ip -6 addr | grep '2001:db8:.*tentative'", timeout=ready
    )
    route(machine, ("default", "default"), via)
station.succeed(f"printf %s {shlex.quote(ca)} > /run/test-ca.pem")
server.wait_for_open_port(9443, timeout=ready)

downloads = [
    (ip, host, peer)
    for host, path in (("a.cdn.test", mihomo), ("b.cdn.test", origin))
    for ip, peer in zip(origin, path)
]
rules = ports[:4] + [
    "PROTOCOL,bittorrent,m",
    "DOMAIN,a.cdn.test,m",
    "DOMAIN,b.cdn.test,s",
    "PROCESS-NAME,python3,s",
    "MATCH,block",
]
sniff = {
    "enable": True,
    "protocols": ["tls,8444,9443", "quic,9443", "bittorrent,8005"],
    "timeout_ms": 3000,
    "override_destination": False,
}


def command(node, mode):
    source = {client.name: client_ip, station.name: station_ip, gateway.name: wan}[
        node.name
    ]
    extra_ports = ((8006, origin),) if node == gateway else ()
    paths = [
        (local_ip, dst, peer, port)
        for port, path in (
            (8000, source),
            (8001, mihomo),
            (8002, origin),
            (8005, mihomo),
        )
        + extra_ports
        for local_ip, dst, peer in zip(source, origin, path)
    ]
    blocked = [(ip, 8003) for ip in origin] if mode == "mixed" else []
    args = [
        downloads if node == client else [],
        paths,
        blocked,
        list(zip(mihomo, origin)),
    ]
    return f"python3 /etc/load.py {mode} {shlex.quote(json.dumps(args))}"


def start_unit(node, unit, mode, payload):
    node.succeed(
        f"systemd-run --unit={unit} -p RemainAfterExit=yes -p StandardOutput=journal "
        f"-p LimitNOFILE=8192 -E PATH=/run/current-system/sw/bin "
        f"python3 /etc/load.py {mode} {shlex.quote(json.dumps(payload))}"
    )


def wait_unit(node, unit, timeout=None):
    node.wait_until_succeeds(
        f"systemctl show {unit} -p SubState --value | grep -E '^(exited|failed)$'",
        timeout=timeout or timedelta(seconds=180),
    )
    print(node.succeed(f"journalctl -u {unit} -o cat --no-pager | tail -30"))
    node.succeed(
        f"systemctl is-active {unit}",
        f"test $(systemctl show {unit} -p ExecMainStatus --value) = 0",
    )


configure(routed, ["DST-PORT,8004,m"] + rules, sniffing=sniff)
for mode in ("connections", "packets", "quic", "steam"):
    with subtest(mode):
        print(client.succeed(command(client, mode), timeout=timedelta(seconds=180)))

with subtest(
    "mixed: identical ports on two clients, local host, TCP continuity, UDP reclassification and block isolation"
):
    generators = (client, station, gateway)
    for node in generators:
        node.succeed(
            f"systemd-run --unit=load -p RemainAfterExit=yes -p StandardOutput=journal "
            f"-p LimitNOFILE=8192 -E PATH=/run/current-system/sw/bin {command(node, 'mixed')}"
        )
    for node in generators:
        node.wait_until_succeeds(
            "test -f /run/load-ready || systemctl is-failed -q load", timeout=ready
        )
        node.succeed("test -f /run/load-ready")
    configure(routed, ["DST-PORT,8004,s"] + rules, sniffing=sniff)
    for node in generators:
        node.succeed("touch /run/load-go")
    server.succeed("touch /run/sse-mixed")
    for node in generators:
        wait_unit(node, "load")
    server.succeed("awk '$1 == 8003 {exit 1} END {if (!NR) exit 1}' /run/peers")

with subtest(
    "p2p: LAN peers, cross-gateway bidirectional, reverse inbound and dual-client UDP hole punching"
):
    configure(
        routed,
        [
            "DST-PORT,9000,direct",
            "DST-PORT,9002,m",
            "DST-PORT,9003,s",
            "DST-PORT,9100-9103,direct",
            "MATCH,m",
        ],
    )
    for node, unit, eps in (
        (client, "p2p-client", [9001]),
        (station, "p2p-station", [9001]),
        (witness, "p2p-witness", [9000, 9002, 9003]),
    ):
        start_unit(
            node, unit, "p2p-echo", {"ports": eps, "ready": f"/run/{unit}.ready"}
        )
        node.wait_until_succeeds(f"test -f /run/{unit}.ready", timeout=ready)

    # 1. LAN-to-LAN bidirectional P2P (client <-> station).
    lan_c2s = [
        {
            "dst": dst,
            "port": 9001,
            "expected": src,
            "transport": tr,
            "tag": f"c2s-{tr}-{i}",
        }
        for tr in ("tcp", "udp")
        for i, (src, dst) in enumerate(zip(client_ip, station_ip))
    ]
    lan_s2c = [
        {
            "dst": dst,
            "port": 9001,
            "expected": src,
            "transport": tr,
            "tag": f"s2c-{tr}-{i}",
        }
        for tr in ("tcp", "udp")
        for i, (src, dst) in enumerate(zip(station_ip, client_ip))
    ]
    print(
        client.succeed(
            f"python3 /etc/load.py p2p-check {shlex.quote(json.dumps(lan_c2s))}",
            timeout=ready,
        )
    )
    print(
        station.succeed(
            f"python3 /etc/load.py p2p-check {shlex.quote(json.dumps(lan_s2c))}",
            timeout=ready,
        )
    )

    # 2. Cross-gateway outbound P2P (direct, Mihomo, sing-box) and reverse inbound (witness -> client).
    # Note: MATCH,m is active, so reverse inbound on 9001 verifies Engwiz lets inbound-initiated
    # TCP and UDP replies return directly to witness instead of hijacking them to Mihomo.
    outbound_p2p = [
        {
            "dst": dst,
            "port": port,
            "expected": exp,
            "transport": tr,
            "tag": f"out-{port}-{tr}-{i}",
        }
        for port, path in ((9000, client_ip), (9002, mihomo), (9003, origin))
        for tr in ("tcp", "udp")
        for i, (dst, exp) in enumerate(zip(remote, path))
    ]
    reverse_p2p = [
        {
            "dst": dst,
            "port": 9001,
            "expected": src,
            "transport": tr,
            "tag": f"rev-{tr}-{i}",
        }
        for tr in ("tcp", "udp")
        for i, (src, dst) in enumerate(zip(remote, client_ip))
    ]
    print(
        client.succeed(
            f"python3 /etc/load.py p2p-check {shlex.quote(json.dumps(outbound_p2p))}",
            timeout=ready,
        )
    )
    print(
        witness.succeed(
            f"python3 /etc/load.py p2p-check {shlex.quote(json.dumps(reverse_p2p))}",
            timeout=ready,
        )
    )

    # 3. Simultaneous dual-client UDP hole punching with identical client source ports on IPv4 & IPv6.
    start_unit(
        server,
        "p2p-rdv",
        "p2p-rendezvous",
        {"port": 9100, "ready": "/run/p2p-rdv.ready"},
    )
    server.wait_until_succeeds("test -f /run/p2p-rdv.ready", timeout=ready)

    def punch(fam, prefix, local_port, external):
        units = []
        for idx, node in enumerate((client, station)):
            room = f"{prefix}-{idx}"
            lan_endpoint = ((client_ip, station_ip)[idx][fam], local_port)
            wan_endpoint = (remote[fam], 9101 + idx)
            for peer_node, role, endpoint, expected in (
                (node, "lan", lan_endpoint, wan_endpoint),
                (
                    witness,
                    "wan",
                    wan_endpoint,
                    external[idx] if external else lan_endpoint,
                ),
            ):
                unit = f"punch-{room}-{role}"
                start_unit(
                    peer_node,
                    unit,
                    "p2p-punch",
                    {
                        "local_ip": endpoint[0],
                        "local_port": endpoint[1],
                        "rendezvous_ip": origin[fam],
                        "rendezvous_port": 9100,
                        "room": room,
                        "role": role,
                        "expected": expected,
                    },
                )
                units.append((peer_node, unit))
        for node, unit in units:
            wait_unit(node, unit, timeout=ready)

    punch(0, "v4", 15100, None)
    punch(1, "v6", 15101, None)

with subtest(
    "P2P behind shared IPv4 SNAT: distinct mappings for identical source ports"
):
    # Only outbound SNAT; the WAN peer can reply only after each client opens the path.
    external = [(mihomo[0], 25100 + i) for i in range(2)]
    router.succeed("nft add table ip punch")
    try:
        # An early WAN punch must not claim the reverse tuple in local conntrack.
        router.succeed(
            "nft 'add chain ip punch inbound { type filter hook input priority filter; }'",
            "nft add rule ip punch inbound iifname eth2 udp dport 25100-25101 drop",
            "nft 'add chain ip punch post { type nat hook postrouting priority srcnat; }'",
        )
        for src, (ip, port) in zip((client_ip[0], station_ip[0]), external):
            router.succeed(
                f"nft add rule ip punch post oifname eth2 ip saddr {src} udp sport 15102 snat to {ip}:{port}"
            )
        punch(0, "snat", 15102, external)
    finally:
        router.succeed("nft delete table ip punch")


def verify_nat(cases):
    output = client.succeed(
        f"python3 /etc/load.py stun-probe {shlex.quote(json.dumps(cases))}",
        timeout=ready,
    )
    report = json.loads(output)
    print(report["results"])
    assert len(report["receipts"]) == 2 * len(cases)
    for node, addresses in ((server, origin), (witness, remote)):
        sent = node.succeed("cat /run/stun-sent").splitlines()
        for receipt in report["receipts"]:
            if receipt[1] in addresses:
                assert " ".join(map(str, receipt)) in sent, receipt


with subtest(
    "nat: dual-stack RFC 5780 STUN mapping and filtering across direct, Mihomo and sing-box"
):
    stun_pairs = [[3478, 3479], [3480, 3481], [3482, 3483]]
    for node, addresses, alternate in (
        (witness, remote, origin),
        (server, origin, remote),
    ):
        unit = f"stun-{node.name}"
        start_unit(
            node,
            unit,
            "stun-server",
            {
                "port_pairs": stun_pairs,
                "ctrl_port": 3490,
                "local": addresses,
                "other": alternate,
                "ready": f"/run/{unit}.ready",
            },
        )
        node.wait_until_succeeds(f"test -f /run/{unit}.ready", timeout=ready)

    configure(
        routed,
        [
            "DST-PORT,3478-3479,direct",
            "DST-PORT,3480-3481,m",
            "DST-PORT,3482-3483,s",
            "MATCH,block",
        ],
    )
    nat_cases = [
        {
            "label": f"{name}-v{4 if fam == 0 else 6}",
            "local": client_ip[fam],
            "primary": origin[fam],
            "secondary": remote[fam],
            "ports": pair,
            "expected_ip": exp[fam],
            "expect_mapping": exp_map,
            "expect_filtering": exp_flt,
        }
        for name, pair, exp, exp_map, exp_flt in (
            ("direct", [3478, 3479], client_ip, "EIM", "EIF"),
            ("mihomo", [3480, 3481], mihomo, "APDM", "APDF"),
            ("sing-box", [3482, 3483], origin, "APDM", "APDF"),
        )
        for fam in (0, 1)
    ]
    verify_nat(nat_cases)

    # Also verify real STUN traffic routed by PROTOCOL,stun sniffing rule.
    configure(
        routed,
        ["PROTOCOL,stun,m", "MATCH,block"],
        sniffing={
            "enable": True,
            "protocols": ["stun,3478,3479"],
            "timeout_ms": 1000,
            "override_destination": False,
        },
    )
    sniff_nat = [
        {
            "label": f"stun-sniff-mihomo-v{4 if fam == 0 else 6}",
            "local": client_ip[fam],
            "primary": origin[fam],
            "secondary": remote[fam],
            "ports": [3478, 3479],
            "expected_ip": mihomo[fam],
            "expect_mapping": "APDM",
            "expect_filtering": "APDF",
        }
        for fam in (0, 1)
    ]
    verify_nat(sniff_nat)

gateway.succeed("systemctl stop engwiz", "! ip link show engwiz-host")
