import json
import shlex
from datetime import timedelta

# NixOS assigns addresses by VLAN and alphabetically ordered node number.
client_ip = ("192.168.1.1", "2001:db8:1::1")
lan = ("192.168.1.2", "2001:db8:1::2")
wan = ("192.168.2.2", "2001:db8:2::2")
uplink = ("192.168.2.3", "2001:db8:2::3")
primary = ("192.168.1.3", "2001:db8:1::3")
mihomo = ("192.168.3.3", "2001:db8:3::3")
origin = ("192.168.3.4", "2001:db8:3::4")
lan_net = ("192.168.1.0/24", "2001:db8:1::/64")
server_net = ("192.168.3.0/24", "2001:db8:3::/64")


def route(node, networks, via):
    for family, network, hop in zip((4, 6), networks, via):
        node.succeed(f"ip -{family} route replace {network} via {hop}")


def reload_config(data, *, valid=True):
    pid = gateway.succeed("systemctl show engwiz -p MainPID --value").strip()
    gateway.succeed(f"printf %s {shlex.quote(json.dumps(data))} > /run/engwiz.json")
    if pid == "0":
        assert valid
        gateway.succeed("systemctl start engwiz")
        return
    # READY and an unchanged PID also occur on rollback. Check only this reload.
    cursor = (
        gateway.succeed("journalctl -u engwiz -n1 --show-cursor")
        .split("-- cursor: ")[-1]
        .strip()
    )
    gateway.succeed("systemctl reload engwiz")
    expected = "reloaded generation" if valid else "keeping generation"
    gateway.wait_until_succeeds(
        f"journalctl -u engwiz --after-cursor={shlex.quote(cursor)} | grep '{expected}'",
        timeout=timedelta(seconds=5),
    )
    assert gateway.succeed("systemctl show engwiz -p MainPID --value").strip() == pid


def configure(interfaces, rules, **extra):
    # The UDP relay must reply from the same interface/address the gateway contacted.
    relay = primary if interfaces == side else uplink
    config = {
        "gateway": interfaces,
        "outbounds": {
            "m": {
                "type": "socks5",
                "server": relay[0],
                "port": 1080,
                "username": "test",
                "password": "pass",
            },
            "s": {"type": "socks5", "server": origin[0], "port": 1080},
            "m6": {
                "type": "socks5",
                "server": relay[1],
                "port": 1080,
                "username": "test",
                "password": "pass",
            },
            "s6": {"type": "socks5", "server": origin[1], "port": 1080},
            "tcp_only": {
                "type": "socks5",
                "server": origin[0],
                "port": 1080,
                "udp": False,
            },
        },
        "route": {"rules": rules},
        **extra,
    }
    reload_config(config)


def probe(
    node, expected, port=8000, transport="tcp", kind="plain", host="example.test"
):
    for i, address in enumerate(origin):
        peer = "block" if expected is None else expected[i]
        with subtest(
            f"{node.name} {transport}/{kind} {address}:{port} {host} -> {peer}"
        ):
            if peer == "block":
                before = server.succeed("wc -l < /run/peers")
            node.succeed(
                f"python3 /etc/probe.py {address} {port} {transport} {peer} {kind} {host}",
                timeout=timedelta(seconds=12),
            )
            if peer == "block":
                assert server.succeed("wc -l < /run/peers") == before


def routing(node, direct):
    for transport in ("tcp", "udp"):
        for port, path in enumerate((direct, mihomo, origin, None), 8000):
            probe(node, path, port, transport)


ports = [
    "DST-PORT,8000,direct",
    "DST-PORT,8001,m",
    "DST-PORT,8002,s",
    "DST-PORT,8003,block",
    "DST-PORT,8004,tcp_only",
    "MATCH,direct",
]
local = {"wan": ["eth2"]}
routed = {"lan": ["eth1"], "wan": ["eth2"]}
side = {"lan": ["eth1"], "wan": ["eth1"]}

start_all()
ready = timedelta(seconds=45)
for machine in (client, gateway, router, server):
    machine.wait_for_unit("multi-user.target", timeout=ready)
    print(machine.succeed("uname -r; ip -br addr"))
    machine.wait_until_succeeds(
        "! ip -6 addr | grep '2001:db8:.*tentative'", timeout=ready
    )
server.wait_for_unit("origin.service", timeout=ready)
router.wait_for_open_port(1080, timeout=ready)
server.wait_for_open_port(1080, timeout=ready)
server.wait_for_open_port(8006, timeout=ready)
server.wait_for_open_port(8009, timeout=ready)
server.wait_for_open_port(8443, timeout=ready)
server.wait_for_open_port(8444, timeout=ready)
ca = server.succeed("cat /run/ca.pem")
for node in (gateway, client):
    node.succeed(f"printf %s {shlex.quote(ca)} > /run/test-ca.pem")
gateway.succeed("mount --bind /run/test-ca.pem /etc/ssl/certs/ca-certificates.crt")
route(client, ("default", "default"), lan)
route(gateway, server_net, uplink)
route(router, lan_net, wan)
route(server, ("default", "default"), mihomo)
# sing-box starts before the test adds server's default route; restart it so
# its interface monitor does not reset active connections mid-test.
server.succeed("systemctl restart sing-box")
server.wait_for_open_port(1080, timeout=ready)
