"""One flow per invocation. Compare both the ingress peer and the complete echo."""

import base64
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def read_exact(stream, n):
    data = stream.read(n)
    if len(data) != n:
        raise EOFError(f"expected {n} bytes, got {len(data)}")
    return data


def ws_accept(key):
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()


def ws_pack_masked(opcode, payload):
    mask = os.urandom(4)
    n = len(payload)
    if n < 126:
        head = bytes([0x80 | opcode, 0x80 | n])
    elif n < 65536:
        head = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, n)
    else:
        head = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, n)
    return head + mask + bytes(b ^ mask[i & 3] for i, b in enumerate(payload))


def parse_http_headers(lines):
    headers = {}
    for line in lines:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def sse_step(raw, cur, expected):
    """Feed one raw SSE line; returns ('comment', None), ('tick', idx), ('done', None), or None."""
    line = raw.decode().rstrip("\r\n")
    if line == "":
        if not cur:
            return None
        event = cur.get("event")
        data = cur.get("data")
        event_id = cur.get("id")
        cur.clear()
        if event == "resumed":
            return "resumed", data
        if event == "done":
            assert data == f"{expected}|end", (event, data)
            return "done", None
        idx = int(event_id)
        assert event == "tick" and data == f"{expected}|{idx}", (event, data, idx)
        return "tick", idx
    if line.startswith(":"):
        return "comment", None
    if ":" in line:
        k, v = line.split(":", 1)
        cur[k] = v.lstrip(" ")
    return None


def vector(data, size=2):
    return len(data).to_bytes(size) + data


def client_hello(client, out):
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        return out.read()
    raise AssertionError("handshake completed before receiving server data")


def split_hello(record, host):
    # Split the handshake header and the SNI between records, then split record headers on TCP.
    hello = record[5:]
    cut = hello.index(host.encode()) + 2
    records = b"".join(
        b"\x16\x03\x01" + vector(x) for x in (hello[:3], hello[3:cut], hello[cut:])
    )
    return [records[:2], records[2:9], records[9 : cut + 15], records[cut + 15 :]]


def https(address):
    host = "rules.test"
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    context = ssl.create_default_context(cafile="/run/test-ca.pem")
    client = context.wrap_bio(incoming, outgoing, server_hostname=host)
    parts = split_hello(client_hello(client, outgoing), host)
    with socket.create_connection((address, 8443), timeout=6) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # Drop the first segment on an established connection. TCP must recover without redialing.
        subprocess.run(
            ["tc", "qdisc", "replace", "dev", "eth1", "root", "netem", "loss", "100%"],
            check=True,
        )
        try:
            sock.sendall(parts[0])
            stats = subprocess.check_output(
                ["tc", "-s", "qdisc", "show", "dev", "eth1"]
            )
            assert re.search(rb"dropped [1-9]", stats), stats
        finally:
            subprocess.run(["tc", "qdisc", "del", "dev", "eth1", "root"], check=True)
        for data in parts[1:]:
            sock.sendall(data)
            time.sleep(0.04)
        sent = False
        response = b""
        while True:
            data = sock.recv(65536)
            if not data:
                break
            incoming.write(data)
            try:
                if not sent:
                    client.do_handshake()
                    client.write(b"GET /tls.txt HTTP/1.0\r\nHost: rules.test\r\n\r\n")
                    sent = True
                while chunk := client.read():
                    response += chunk
            except ssl.SSLWantReadError:
                pass
            if outgoing.pending:
                sock.sendall(outgoing.read())
        assert b" 200 " in response and response.endswith(b"recovered\n"), response


def dtls(name):
    sni = b"\0\0" + vector(vector(b"\0" + vector(name.encode())))
    body = b"\xfe\xfd" + bytes(32) + b"\0\0\0\x02\xc0\x2f\x01\0" + vector(sni)
    parts = []
    for i, (offset, data) in enumerate(((32, body[32:]), (0, body[:32]))):
        hello = (
            b"\x01"
            + len(body).to_bytes(3)
            + b"\0\1"
            + offset.to_bytes(3)
            + vector(data, 3)
        )
        parts.append(b"\x16\xfe\xfd" + bytes(7) + bytes([i]) + vector(hello))
    return parts


def packets(kind, host):
    if kind == "http":
        return [f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()]
    if kind in ("tls", "split"):
        out = ssl.MemoryBIO()
        client = ssl.create_default_context().wrap_bio(
            ssl.MemoryBIO(), out, server_hostname=host
        )
        hello = client_hello(client, out)
        return split_hello(hello, host) if kind == "split" else [hello]
    if kind == "dtls":
        return dtls(host)
    if kind == "quic":
        # RFC 9001, Appendix A.2: independently generated client Initial.
        return [bytes.fromhex(Path("/etc/initial.hex").read_text())]
    return [
        {
            "plain": b"engwiz",
            "partial": b"\x16\x03\x01\x01\x00",
            "malformed": b"\x16\x03\x01\x00\x04\x01\x00\x00\x00",
            "bittorrent": b"\x13BitTorrent protocol" + bytes(48),
            "dht": b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe",
            "stun": b"\x00\x01\x00\x00\x21\x12\xa4\x42" + bytes(12),
            "ntp": b"\x23" + bytes(47),
        }[kind]
    ]


def check(address, port, transport, expected, kind="plain", host="example.test"):
    chunks = packets(kind, host)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    tcp = transport == "tcp"
    with socket.socket(
        family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    ) as sock:
        timed = kind in ("partial", "malformed")
        sock.settimeout(3 if timed else 1.5 if expected == "block" else 6)
        if tcp:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            sock.connect((address, int(port)))
            started = time.monotonic()
            for i, data in enumerate(chunks):
                if i:
                    time.sleep(0.04)
                sock.sendall(data)
            if tcp:
                stream = sock.makefile("rb")
                peer = stream.readline()
                if expected == "block":
                    assert not peer, peer
                else:
                    assert peer == expected.encode() + b"\n", peer
                    for data in chunks:
                        assert stream.read(len(data)) == data
            else:
                for data in chunks:
                    reply = sock.recv(65535)
                    assert reply == expected.encode() + b"\n" + data, reply[:80]
        except TimeoutError:
            # An incomplete TLS handshake must time out in Engwiz, not in the client.
            if expected != "block" or timed:
                raise
        except (ConnectionResetError, BrokenPipeError):
            if expected != "block":
                raise
        if timed:
            # Half the 1500 ms sniff deadline separates immediate rejection from expiry.
            elapsed = time.monotonic() - started
            assert (elapsed >= 0.75) == (kind == "partial"), (kind, elapsed)


def banner_check(address, port, expected):
    """Verify server-speaks-first TCP succeeds after sniff timeout without client sending first."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(8)
        sock.connect((address, int(port)))
        with sock.makefile("rb") as f:
            line = f.readline()
            assert line == f"220 {expected}\n".encode(), (address, line, expected)
            sock.sendall(b"USER engwiz\r\n")
            assert f.read(13) == b"USER engwiz\r\n"


def halfclose_check(address, port, expected):
    """Verify RFC 9293 TCP half-close: client shuts down write side, then reads full 128 KiB reply."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(12)
        sock.connect((address, int(port)))
        body = b"half-close-payload\n"
        sock.sendall(body)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while data := sock.recv(65536):
            chunks.append(data)
        full = b"".join(chunks)
        want = expected.encode() + b"\n" + body + b"Z" * (128 * 1024)
        assert full == want, (address, len(full), len(want), full[:64])


def empty_udp_check(address, port, expected):
    """Verify RFC 768 zero-length UDP datagrams pass without being treated as EOF/invalid."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(6)
        sock.connect((address, int(port)))
        sock.send(b"")
        assert sock.recv(1024) == b""
        sock.send(b"after-empty")
        assert sock.recv(1024) == expected.encode() + b"\nafter-empty"


def mtu_udp_check(address, port, expected):
    """Verify RFC 8899 / dae #1168: an oversized UDP probe triggering EMSGSIZE keeps the session alive."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(6)
        sock.connect((address, int(port)))
        want = expected.encode() + b"\n"
        sock.send(b"before-mtu")
        assert sock.recv(2048) == want + b"before-mtu"
        # Only the first datagram tests the unlearned path. Later ones may be fragmented locally.
        sock.send(b"P" * 1400)
        time.sleep(0.3)
        sock.send(b"after-mtu")
        assert sock.recv(2048) == want + b"after-mtu"


def fin_rst_client(address, port, expected):
    """Exercise both graceful FIN and abrupt SO_LINGER RST closes through a proxy."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    for rst in (False, True):
        for i in range(6):
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(6)
                sock.connect((address, int(port)))
                msg = f"close-{rst}-{i}".encode()
                sock.sendall(msg)
                with sock.makefile("rb") as f:
                    peer = f.readline()
                    assert peer == expected.encode() + b"\n", (peer, expected)
                    assert f.read(len(msg)) == msg
                if rst:
                    sock.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )


def leak_watch(iface, forbidden_ips, port, stop_file, out_file):
    """Capture raw frames on server and record any direct TCP packet from a forbidden LAN IP."""
    port = int(port)
    forbidden = {ipaddress.ip_address(ip).packed for ip in forbidden_ips.split(",")}
    leaks = []
    controls = set()
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)) as raw:
        raw.bind((iface, 0))
        raw.settimeout(0.1)
        Path(stop_file + ".ready").touch()
        stopping = False
        while True:
            stopping |= Path(stop_file).exists()
            try:
                frame = raw.recv(65535)
            except TimeoutError:
                if stopping:
                    break
                continue
            if len(frame) < 34:
                continue
            eth_type = struct.unpack("!H", frame[12:14])[0]
            if eth_type == 0x0800 and len(frame) >= 54:
                ihl = (frame[14] & 0x0F) * 4
                proto = frame[23]
                src = frame[26:30]
                if proto == 6 and src in forbidden and len(frame) >= 14 + ihl + 14:
                    dport = struct.unpack("!H", frame[14 + ihl + 2 : 14 + ihl + 4])[0]
                    if dport == 8000:
                        controls.add(src)
                    if dport == port:
                        leaks.append(
                            f"v4:{ipaddress.IPv4Address(src)}->{dport} flags=0x{frame[14 + ihl + 13]:02x}"
                        )
            elif eth_type == 0x86DD and len(frame) >= 74:
                proto = frame[20]
                src = frame[22:38]
                if proto == 6 and src in forbidden:
                    dport = struct.unpack("!H", frame[56:58])[0]
                    if dport == 8000:
                        controls.add(src)
                    if dport == port:
                        leaks.append(
                            f"v6:{ipaddress.IPv6Address(src)}->{dport} flags=0x{frame[67]:02x}"
                        )
        assert controls == forbidden, (controls, forbidden)
        # Linux SOL_PACKET / PACKET_STATISTICS (struct tpacket_stats).
        _, drops = struct.unpack("II", raw.getsockopt(263, 6, 8))
        assert drops == 0, drops
    Path(out_file).write_text("\n".join(leaks))


def strict_socks_server(port, ready_file, result_file):
    """RFC 1928 §7 strict SOCKS5 UDP ASSOCIATE server verifying 0.0.0.0:0/[::]:0, FRAG!=0 drop, and TCP-close teardown."""
    port = int(port)
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("::", port))
        srv.listen(8)
        srv.settimeout(20)
        Path(ready_file).touch()
        assoc_count = 0
        try:
            while assoc_count < 2:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(10)
                    with conn.makefile("rb") as f:
                        head = read_exact(f, 2)
                        assert head[0] == 5, head
                        methods = read_exact(f, head[1])
                        assert 0 in methods, methods
                        conn.sendall(b"\x05\x00")
                        req_head = read_exact(f, 4)
                        assert req_head[:3] == b"\x05\x03\x00", req_head
                        atyp = req_head[3]
                        if atyp == 1:
                            req_addr = read_exact(f, 6)
                            assert req_addr == bytes(6), (
                                f"non-unspecified IPv4 ASSOCIATE: {req_addr.hex()}"
                            )
                            udp_af, bind_ip, bnd = (
                                socket.AF_INET,
                                "0.0.0.0",
                                b"\x01\x00\x00\x00\x00",
                            )
                        elif atyp == 4:
                            req_addr = read_exact(f, 18)
                            assert req_addr == bytes(18), (
                                f"non-unspecified IPv6 ASSOCIATE: {req_addr.hex()}"
                            )
                            udp_af, bind_ip, bnd = (
                                socket.AF_INET6,
                                "::",
                                b"\x04" + bytes(16),
                            )
                        else:
                            raise AssertionError(f"unexpected ASSOCIATE atyp: {atyp}")
                    with socket.socket(udp_af, socket.SOCK_DGRAM) as relay:
                        relay.bind((bind_ip, 0))
                        rport = relay.getsockname()[1]
                        relay.settimeout(10)
                        # Return unspecified BND.ADDR per RFC 1928 §7 so client uses control peer IP + rport.
                        conn.sendall(b"\x05\x00\x00" + bnd + struct.pack("!H", rport))
                        pkt, src = relay.recvfrom(4096)
                        assert pkt[:3] == b"\x00\x00\x00", pkt[:10]
                        hlen = 10 if pkt[3] == 1 else 22 if pkt[3] == 4 else 7 + pkt[4]
                        hdr, body = pkt[:hlen], pkt[hlen:]
                        assoc_count += 1
                        if assoc_count == 1:
                            # Inject a fragmented UDP reply (FRAG=1) that Engwiz MUST discard, then the valid reply.
                            relay.sendto(
                                b"\x00\x00\x01" + hdr[3:] + b"FRAG_MUST_DROP", src
                            )
                            relay.sendto(hdr + b"STRICT_1:" + body, src)
                            time.sleep(0.1)
                            # Closing TCP control connection must terminate this UDP association.
                        else:
                            relay.sendto(hdr + b"STRICT_2:" + body, src)
            Path(result_file).write_text(f"OK:{assoc_count}")
        except Exception as exc:
            Path(result_file).write_text(f"ERR:{exc!r}")
            raise


def strict_socks_client(address, port):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(6)
        sock.connect((address, int(port)))
        sock.send(b"one")
        r1 = sock.recv(1024)
        assert r1 == b"STRICT_1:one", r1
        # Wait for the strict server to close the TCP control connection and Engwiz to reap the association.
        time.sleep(0.35)
        sock.send(b"two")
        r2 = sock.recv(1024)
        assert r2 == b"STRICT_2:two", r2


def udp_mapping(address, expected):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    (data,) = packets("stun", "")
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(6)
        for port in (8000, 8001):
            sock.sendto(data, (address, port))
            reply, source = sock.recvfrom(1024)
            assert source[:2] == (address, port), source
            assert reply == expected.encode() + b"\n" + data, reply


def udp_reload_client(address, port, stages, sync_dir):
    """Verify one bound UDP socket seamlessly switches routes across hot reloads (dae #1138)."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sync = Path(sync_dir)
    expected_list = stages.split(",")
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(6)
        sock.connect((address, int(port)))
        for idx, exp in enumerate(expected_list):
            if idx > 0:
                (sync / f"done-{idx - 1}").touch()
                deadline = time.monotonic() + 15
                while not (sync / f"go-{idx}").exists():
                    assert time.monotonic() < deadline, (
                        f"timed out waiting for reload stage {idx}"
                    )
                    time.sleep(0.02)
            msg = f"reload-udp-{idx}".encode()
            want = exp.encode() + b"\n" + msg
            sock.send(msg)
            reply = sock.recv(1024)
            assert reply == want, (idx, reply, want)
        (sync / f"done-{len(expected_list) - 1}").touch()


def tcp_reorder_client(address, port, expected, sync_dir):
    """Keep a proxied TCP stream alive across an outbound slot-reordering reload (honk #710)."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sync = Path(sync_dir)
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        sock.connect((address, int(port)))
        with sock.makefile("rb") as f:
            sock.sendall(b"before-reorder\n")
            assert f.readline() == expected.encode() + b"\n"
            assert f.readline() == b"before-reorder\n"
            (sync / "ready").touch()
            deadline = time.monotonic() + 15
            while not (sync / "go").exists():
                assert time.monotonic() < deadline, (
                    "timed out waiting for reorder reload"
                )
                time.sleep(0.02)
            sock.sendall(b"after-reorder\n")
            assert f.readline() == b"after-reorder\n"
    (sync / "done").touch()


def ws_send_masked(sock, opcode, payload):
    sock.sendall(ws_pack_masked(opcode, payload))


def ws_recv_frame(f):
    head = read_exact(f, 2)
    opcode = head[0] & 0x0F
    length = head[1] & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", read_exact(f, 2))
    elif length == 127:
        (length,) = struct.unpack("!Q", read_exact(f, 8))
    return opcode, read_exact(f, length)


def open_stream_socket(scheme, address, port, host, timeout=15):
    sock = socket.create_connection((address, int(port)), timeout=timeout)
    sock.settimeout(timeout)
    if scheme in ("wss", "https"):
        ctx = ssl.create_default_context(cafile="/run/test-ca.pem")
        sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
    return sock


def ws_check(scheme, address, port, host, expected, sync_dir="", reload_mode="keep"):
    """Verify RFC 6455 WS/WSS handshake, framing, ping/pong, server push, idle keepalive and reload behavior."""
    key = base64.b64encode(os.urandom(16)).decode()
    want_accept = ws_accept(key)
    with open_stream_socket(scheme, address, port, host) as sock:
        req = (
            f"GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
        sock.sendall(req)
        with sock.makefile("rb") as f:
            status = f.readline().decode()
            assert " 101 " in status, (scheme, address, status)
            header_lines = []
            while (line := f.readline()) not in (b"\r\n", b""):
                header_lines.append(line.decode())
            headers = parse_http_headers(header_lines)
            assert headers.get("sec-websocket-accept") == want_accept, headers
            assert headers.get("x-peer") == expected, (expected, headers)

            # Small text frame, 4 KiB binary frame (16-bit extended length), Ping/Pong, server push.
            ws_send_masked(sock, 0x01, b"hello-ws")
            assert ws_recv_frame(f) == (0x01, b"echo:hello-ws")
            blob = os.urandom(4096)
            ws_send_masked(sock, 0x02, blob)
            assert ws_recv_frame(f) == (0x02, b"echo:" + blob)
            ws_send_masked(sock, 0x09, b"hb-1")
            assert ws_recv_frame(f) == (0x0A, b"hb-1")
            ws_send_masked(sock, 0x01, b"PUSH")
            for n in range(3):
                assert ws_recv_frame(f) == (0x01, f"push:{n}:{expected}".encode())

            if sync_dir:
                sync = Path(sync_dir)
                (sync / "ready").touch()
                deadline = time.monotonic() + 20
                while not (sync / "go").exists():
                    assert time.monotonic() < deadline, (
                        "timed out waiting for ws reload signal"
                    )
                    time.sleep(0.02)
                if reload_mode == "drop":
                    sock.settimeout(4)
                    try:
                        ws_send_masked(sock, 0x01, b"after-route-change")
                        frame = ws_recv_frame(f)
                        raise AssertionError(
                            f"WS should have closed after route change, got {frame!r}"
                        )
                    except (
                        EOFError,
                        ConnectionResetError,
                        BrokenPipeError,
                        ssl.SSLEOFError,
                        ssl.SSLZeroReturnError,
                    ):
                        (sync / "done").touch()
                        return
                # Unchanged route: connection stays alive and keeps exchanging frames cleanly.
                ws_send_masked(sock, 0x01, b"after-reload-ws")
                assert ws_recv_frame(f) == (0x01, b"echo:after-reload-ws")
                ws_send_masked(sock, 0x09, b"hb-2")
                assert ws_recv_frame(f) == (0x0A, b"hb-2")
                ws_send_masked(sock, 0x08, struct.pack("!H", 1000))
                op, _ = ws_recv_frame(f)
                assert op == 0x08
                (sync / "done").touch()
            else:
                # Idle keepalive pause without traffic, then resume and close cleanly.
                time.sleep(1.2)
                ws_send_masked(sock, 0x01, b"after-idle")
                assert ws_recv_frame(f) == (0x01, b"echo:after-idle")
                ws_send_masked(sock, 0x08, struct.pack("!H", 1000))
                op, _ = ws_recv_frame(f)
                assert op == 0x08


def sse_check(
    scheme,
    address,
    port,
    host,
    expected,
    count,
    interval_ms,
    sync_dir="",
    reload_mode="keep",
):
    """Verify WHATWG SSE zero-buffering streaming, keepalive comments, and reload continuity/teardown."""
    count = int(count)
    interval_ms = int(interval_ms)
    with open_stream_socket(scheme, address, port, host, timeout=20) as sock:
        gate = f"&gate={reload_mode}" if sync_dir else ""
        req = (
            f"GET /sse?count={count}&interval={interval_ms}{gate} HTTP/1.1\r\n"
            f"Host: {host}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n"
        ).encode()
        sock.sendall(req)
        with sock.makefile("rb") as f:
            status = f.readline().decode()
            assert " 200 " in status, (scheme, address, status)
            header_lines = []
            while (line := f.readline()) not in (b"\r\n", b""):
                header_lines.append(line.decode())
            headers = parse_http_headers(header_lines)
            assert headers.get("content-type") == "text/event-stream", headers
            assert headers.get("x-peer") == expected, (expected, headers)

            events = []
            times = []
            comments = 0
            cur = {}
            resumed = False
            notified = False
            got_done = False
            while True:
                if sync_dir and reload_mode == "drop" and notified:
                    try:
                        raw = f.readline()
                    except (
                        ConnectionResetError,
                        BrokenPipeError,
                        ssl.SSLEOFError,
                        ssl.SSLZeroReturnError,
                    ):
                        break
                else:
                    raw = f.readline()
                if not raw:
                    break
                step = sse_step(raw, cur, expected)
                if step is None:
                    continue
                kind, value = step
                if kind == "comment":
                    comments += 1
                elif kind == "resumed":
                    assert (
                        notified
                        and not resumed
                        and value == reload_mode == "keep"
                        and len(events) == 3
                    )
                    resumed = True
                    times.clear()
                elif kind == "done":
                    got_done = True
                    break
                elif kind == "tick":
                    events.append(value)
                    times.append(time.monotonic())
                    if sync_dir and not notified and len(events) == 3:
                        notified = True
                        sync = Path(sync_dir)
                        (sync / "ready").touch()
                        deadline = time.monotonic() + 20
                        while not (sync / "go").exists():
                            assert time.monotonic() < deadline, (
                                "timed out waiting for sse reload signal"
                            )
                            time.sleep(0.02)
                        if reload_mode == "drop":
                            sock.settimeout(4)

            if sync_dir and reload_mode == "drop":
                assert notified and not got_done and events == [0, 1, 2], (
                    notified,
                    events,
                    got_done,
                )
                (Path(sync_dir) / "done").touch()
                return
            assert got_done and events == list(range(count)), (events, got_done)
            assert resumed == bool(sync_dir)
            assert comments >= count, comments
            # Verify genuine streaming (events arrive incrementally rather than buffered until EOF).
            min_span = (len(times) - 1) * (interval_ms / 1000.0) * 0.5
            assert times[-1] - times[0] >= min_span, (times[-1] - times[0], min_span)
            if sync_dir:
                (Path(sync_dir) / "done").touch()


def build_modern_hello(kind, host):
    """Build realistic >1500B TLS 1.3 ClientHello frames (Telegram ML-KEM768+GREASE, Cloudflare RFC 9849 ECH, no-SNI, IP-SNI)."""
    if kind == "apns-bin":
        return b"\x00\x01APNS-BINARY-FRAME" + os.urandom(32)
    sni_ext = b""
    if kind in ("tg", "ech", "ipsni"):
        name_bytes = host.encode()
        sni_ext = b"\x00\x00" + vector(vector(b"\x00" + vector(name_bytes)))
    pq_groups = b"\x00\x0a" + vector(vector(b"\x4a\x4a\x11\xec\x00\x1d\x00\x17"))
    sig_algs = b"\x00\x0d" + vector(
        vector(b"\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x08\x06")
    )
    mlkem_share = b"\x00\x33" + vector(
        vector(
            b"\x4a\x4a\x00\x01\x00\x11\xec"
            + vector(b"\x55" * 1216)
            + b"\x00\x1d"
            + vector(b"\x33" * 32)
        )
    )
    if kind == "tg":
        # Mirrors TelegramMessenger/Telegram-iOS MtProtoKit MTTcpConnection.m Safari Fake-TLS structure.
        exts = (
            b"\x0a\x0a\x00\x00"
            + sni_ext
            + pq_groups
            + sig_algs
            + mlkem_share
            + b"\x00\x2b"
            + vector(vector(b"\x6a\x6a\x03\x04\x03\x03", 1))
            + b"\x2a\x2a\x00\x01\x00"
            + b"\x00\x15"
            + vector(bytes(64))
        )
        sid = vector(os.urandom(32), 1)
    elif kind == "ech":
        # RFC 9849 §5.1 ClientHelloOuter: 0xfe0d type=0 (outer), kdf=1, aead=1, config_id=0x42, enc=32B, payload=256B.
        ech_body = (
            b"\x00\x00\x01\x00\x01\x42"
            + vector(os.urandom(32))
            + vector(os.urandom(256))
        )
        ech_ext = b"\xfe\x0d" + vector(ech_body)
        exts = (
            sni_ext
            + pq_groups
            + sig_algs
            + mlkem_share
            + b"\x00\x2b"
            + vector(vector(b"\x03\x04", 1))
            + ech_ext
            + b"\x00\x15"
            + vector(bytes(64))
        )
        sid = vector(os.urandom(32), 1)
    else:
        exts = (
            sni_ext
            + pq_groups
            + sig_algs
            + b"\x00\x33"
            + vector(vector(b"\x00\x1d" + vector(b"\x33" * 32)))
            + b"\x00\x2b"
            + vector(vector(b"\x03\x04", 1))
        )
        sid = b"\x00"
    suites = vector(b"\x1a\x1a\x13\x02\x13\x01\x13\x03\xc0\x2c\xc0\x2f")
    body = b"\x03\x03" + os.urandom(32) + sid + suites + b"\x01\x00" + vector(exts)
    hs = b"\x01" + vector(body, 3)
    return b"\x16\x03\x01" + vector(hs)


def record_socks_server(port, ready_file):
    """Minimal SOCKS5 CONNECT server that echoes the exact received ATYP target, then echoes all bytes."""

    def handle(conn):
        with conn:
            conn.settimeout(10)
            try:
                with conn.makefile("rb") as f:
                    head = read_exact(f, 2)
                    if head[0] != 5:
                        return
                    read_exact(f, head[1])
                    conn.sendall(b"\x05\x00")
                    req = read_exact(f, 4)
                    if req[:3] != b"\x05\x01\x00":
                        return
                    atyp = req[3]
                    if atyp == 1:
                        raw = read_exact(f, 6)
                        target = f"ip:{ipaddress.IPv4Address(raw[:4])}:{struct.unpack('!H', raw[4:6])[0]}"
                    elif atyp == 4:
                        raw = read_exact(f, 18)
                        target = f"ip:{ipaddress.IPv6Address(raw[:16])}:{struct.unpack('!H', raw[16:18])[0]}"
                    elif atyp == 3:
                        n = read_exact(f, 1)[0]
                        raw = read_exact(f, n + 2)
                        target = f"domain:{raw[:n].decode()}:{struct.unpack('!H', raw[n : n + 2])[0]}"
                    else:
                        return
                    conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                    conn.sendall(target.encode() + b"\n")
                    while chunk := f.read1(65536):
                        conn.sendall(chunk)
            except EOFError:
                return

    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("::", int(port)))
        srv.listen(64)
        Path(ready_file).touch()
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle, args=(conn,), daemon=True).start()


def sni_probe(kind, address, port, host, expected_target):
    """Send a split Telegram/ECH/APNs/no-SNI/IP-SNI ClientHello and verify exact SOCKS5 target & intact echo."""
    payload = build_modern_hello(kind, host)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    t0 = time.monotonic()
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(8)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.connect((address, int(port)))
        # Split large ClientHello across 3 TCP segments to exercise multi-segment sniff reassembly.
        if len(payload) > 900:
            parts = (payload[:120], payload[120:900], payload[900:])
        else:
            parts = (payload,)
        for i, chunk in enumerate(parts):
            if i:
                time.sleep(0.02)
            sock.sendall(chunk)
        with sock.makefile("rb") as f:
            got_target = f.readline()
            if expected_target == "block":
                assert not got_target, (kind, got_target)
                return
            assert got_target == expected_target.encode() + b"\n", (
                kind,
                host,
                got_target,
                expected_target,
            )
            echoed = f.read(len(payload))
            assert echoed == payload, (kind, len(echoed), len(payload))
    if kind == "apns-bin":
        # Verify sniffing.skip did NOT stall for the 1500ms sniff timeout.
        assert time.monotonic() - t0 < 0.8, (
            f"APNs skip stalled for {time.monotonic() - t0:.2f}s"
        )


SERVER_FIRST = {"smtp": 587, "imap": 143, "pop3": 110, "ftps": 21, "mysql": 3306}
IMPLICIT = {"smtps": 465, "imaps": 993, "pop3s": 995, "dot": 853, "rediss": 6380}
CA = "/run/test-ca.pem"


def ssh_check(address, peer):
    payload = bytes(range(256)) * 1024
    start = time.monotonic()
    with subprocess.Popen(
        [
            "ssh",
            "-F",
            "/dev/null",
            "-i",
            "/run/app-key",
            "-oBatchMode=yes",
            "-oIdentitiesOnly=yes",
            "-oHostKeyAlias=origin",
            "-oUserKnownHostsFile=/run/app-hosts",
            "-oStrictHostKeyChecking=yes",
            "-oHostKeyAlgorithms=ssh-ed25519",
            f"root@{address}",
            'echo "$SSH_CONNECTION"; cat',
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as ssh:
        # Cover both the blocking greeting and the full-duplex transfer.
        timer = threading.Timer(10, ssh.kill)
        timer.start()
        try:
            remote = ssh.stdout.readline()
            first = time.monotonic() - start
            body, _ = ssh.communicate(payload)
        finally:
            timer.cancel()
    assert ssh.returncode == 0, ssh.returncode
    assert remote.startswith(peer + b" ") and remote.endswith(b"\n"), remote
    assert body == payload
    return first


def http_frames(kind, address, host, peer):
    scheme, port, option, version = {
        "h2c": ("http", 9080, "--http2-prior-knowledge", "2"),
        "h2": ("https", 9443, "--http2", "2"),
        "h3": ("https", 9443, "--http3-only", "3"),
    }[kind]
    ip = f"[{address}]" if ":" in address else address
    result = subprocess.run(
        [
            "curl",
            "-fsS",
            option,
            "--max-time",
            "10",
            "--cacert",
            CA,
            "--resolve",
            f"{host}:{port}:{ip}",
            "--write-out",
            "%{stderr}%{http_version} %{response_code} %header{x-peer}:%header{x-alpn} %{time_starttransfer}",
            f"{scheme}://{host}:{port}/",
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0 and result.stdout == b"engwiz-frames", (
        kind,
        result.stderr,
        result.stdout,
    )
    status, elapsed = result.stderr.rsplit(b" ", 1)
    alpn = b"" if kind == "h2c" else kind.encode()
    assert status == version.encode() + b" 200 " + peer + b":" + alpn, (
        kind,
        status,
        peer,
    )
    return float(elapsed)


def app_protocol(kind, address, host, peer, gate):
    port = {
        **SERVER_FIRST,
        **IMPLICIT,
        "postgres": 5432,
        "connect": 8080,
        "redis": 6379,
    }[kind]
    tls = ssl.create_default_context(cafile=CA)
    with ExitStack() as stack:
        start = time.monotonic()
        sock = stack.enter_context(
            socket.create_connection((address, port), timeout=15)
        )
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        f = stack.enter_context(sock.makefile("rb"))
        first = None

        def upgrade(name=host):
            nonlocal sock, f
            f.close()
            sock = stack.enter_context(tls.wrap_socket(sock, server_hostname=name))
            f = stack.enter_context(sock.makefile("rb"))

        def exchange(request, expected):
            nonlocal first
            if request:
                sock.sendall(request)
            actual = read_exact(f, len(expected))
            assert actual == expected, (kind, actual, expected)
            if first is None:
                first = time.monotonic() - start

        def command(line, reply):
            exchange(line + b"\r\n", reply + b"\r\n")

        if kind in IMPLICIT:
            upgrade()
        if kind in ("smtp", "smtps"):
            exchange(None, b"220 " + peer + b" ESMTP\r\n")
            if kind == "smtp":
                command(b"EHLO client.test", b"250-mail.test\r\n250 STARTTLS")
                command(b"STARTTLS", b"220 Ready")
                upgrade()
            command(b"EHLO client.test", b"250-mail.test\r\n250 AUTH PLAIN")
            command(
                b"AUTH PLAIN " + base64.b64encode(b"\0test\0test"), b"235 Authenticated"
            )
            command(b"MAIL FROM:<a@test>", b"250 OK")
            command(b"RCPT TO:<b@test>", b"250 OK")
            command(b"DATA", b"354 Send message")
            command(b"Subject: test\r\n\r\n..body\r\n.", b"250 Queued")
            command(b"QUIT", b"221 Bye")
        elif kind in ("pop3", "pop3s"):
            exchange(None, b"+OK " + peer + b"\r\n")
            if kind == "pop3":
                command(b"STLS", b"+OK Ready")
                upgrade()
            command(b"USER test", b"+OK")
            command(b"PASS test", b"+OK")
            command(b"RETR 1", b"+OK\r\nSubject: test\r\n\r\nbody\r\n.")
            command(b"QUIT", b"+OK Bye")
        elif kind in ("imap", "imaps"):
            exchange(None, b"* OK " + peer + b"\r\n")
            if kind == "imap":
                command(
                    b"a CAPABILITY",
                    b"* CAPABILITY IMAP4rev1 STARTTLS\r\na OK capability",
                )
                command(b"b STARTTLS", b"b OK Ready")
                upgrade()
            command(b"c LOGIN test test", b"c OK [CAPABILITY IMAP4rev1 IDLE] logged in")
            command(b"d SELECT INBOX", b"* 0 EXISTS\r\nd OK selected")
            tag = gate.encode() if gate else b"e"
            command(tag + b" IDLE", b"+ idling")
            if gate:
                Path(f"/run/{gate}-{address}-{port}").touch()
            if gate == "drop":
                try:
                    assert f.read(1) == b""
                except (ConnectionResetError, BrokenPipeError):
                    pass
                assert Path("/run/imap-reloading").exists(), "IDLE closed before reload"
                return first
            exchange(None, b"* 1 EXISTS\r\n")
            command(b"DONE", tag + b" OK idle ended")
            command(b"f LOGOUT", b"* BYE\r\nf OK logout")
        elif kind == "ftps":
            exchange(None, b"220 " + peer + b"\r\n")
            command(b"AUTH TLS", b"234 Ready")
            upgrade()
            command(b"USER test", b"331 Password")
            command(b"PASS test", b"230 OK")
            command(b"PBSZ 0", b"200 OK")
            command(b"PROT P", b"200 OK")
            command(b"TYPE I", b"200 Binary")
            sock.sendall(b"EPSV\r\n")
            passive = re.fullmatch(
                rb"229 Entering Extended Passive Mode \(\|\|\|(\d+)\|\)\r\n",
                f.readline(),
            )
            assert passive and 1024 < int(passive[1]) <= 65535
            with socket.create_connection((address, int(passive[1])), timeout=8) as raw:
                command(b"RETR file.bin", b"150 Opening data connection")
                with (
                    tls.wrap_socket(raw, server_hostname="data.cdn.test") as data,
                    data.makefile("rb") as stream,
                ):
                    assert stream.readline() == peer + b"\n"
                    assert stream.read() == bytes(range(256)) * 256
            exchange(None, b"226 Complete\r\n")
            command(b"QUIT", b"221 Bye")
        elif kind == "postgres":
            exchange(b"\x00\x00\x00\x08\x04\xd2\x16\x2f", b"S")
            upgrade()

            def pg_message(tag):
                assert read_exact(f, 1) == tag
                size = int.from_bytes(read_exact(f, 4))
                assert 4 <= size <= 1024
                return read_exact(f, size - 4)

            params = b"user\0test\0database\0test\0\0"
            sock.sendall(struct.pack("!II", len(params) + 8, 196608) + params)
            assert pg_message(b"R") == bytes(4) and pg_message(b"Z") == b"I"
            query = b"SELECT inet_client_addr()\0"
            sock.sendall(b"Q" + struct.pack("!I", len(query) + 4) + query)
            assert pg_message(b"T").startswith(b"\0\1inet_client_addr\0")
            assert pg_message(b"D") == struct.pack("!HI", 1, len(peer)) + peer
            assert pg_message(b"C") == b"SELECT 1\0" and pg_message(b"Z") == b"I"
        elif kind == "mysql":

            def packet(seq):
                header = read_exact(f, 4)
                assert header[3] == seq
                return read_exact(f, int.from_bytes(header[:3], "little"))

            hello = packet(0)
            first = time.monotonic() - start
            assert hello[0] == 10 and hello.endswith(b"mysql_native_password\0")
            flags = hello.index(0) + 14
            assert int.from_bytes(hello[flags : flags + 2], "little") & 0x800
            request = struct.pack("<IIB23x", 0x88A00, 1 << 24, 45)
            sock.sendall(b"\x20\0\0\1" + request)
            upgrade()
            login = request + b"test\0\0mysql_native_password\0"
            sock.sendall(len(login).to_bytes(3, "little") + b"\2" + login)
            assert packet(3) == b"\0\0\0\2\0\0\0"
            sock.sendall(b"\1\0\0\0\x0e")
            assert packet(1) == b"\0\0\0\2\0\0\0" + peer
        elif kind == "connect":
            command(
                f"CONNECT {host}:443 HTTP/1.1\r\nHost: tunnel.test\r\n".encode(),
                b"HTTP/1.1 200 Connection Established\r\n",
            )
            upgrade("inner.cdn.test")
            exchange(
                b"GET / HTTP/1.1\r\nHost: inner.cdn.test\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(peer) + peer,
            )
        elif kind == "dot":
            for txid in (1, 0x1234, 65535):
                header = struct.pack("!6H", txid, 0x100, 1, 0, 0, 0)
                question = b"\3who\4test\0\0\x10\0\1"
                answer = struct.pack(
                    "!HHHIH", 0xC00C, 16, 1, 60, len(peer) + 1
                ) + vector(peer, 1)
                exchange(
                    vector(header + question),
                    vector(
                        struct.pack("!6H", txid, 0x8180, 1, 1, 0, 0) + question + answer
                    ),
                )
        else:
            assert kind in ("redis", "rediss")
            commands = [
                (b"PING",),
                (b"SET", b"k", b"a\0b"),
                (b"GET", b"k"),
                (b"GET", b"peer"),
            ]
            pipeline = b"".join(
                b"*%d\r\n" % len(args)
                + b"".join(b"$%d\r\n%s\r\n" % (len(v), v) for v in args)
                for args in commands
            )
            exchange(
                pipeline,
                b"+PONG\r\n+OK\r\n$3\r\na\0b\r\n$%d\r\n%s\r\n" % (len(peer), peer),
            )
        return first


def applications(mode, address, expected, host, timeout_ms):
    peer = expected.encode()
    deadline = int(timeout_ms) / 1000
    gate = mode if mode in ("keep", "drop") else ""
    if mode == "global":
        kinds = [*SERVER_FIRST, "postgres", "redis", "h2c", "ssh"]
    elif mode in ("implicit", "dns"):
        kinds = [*IMPLICIT, "connect", "h2", "h3"]
        if mode == "dns":
            kinds.extend(SERVER_FIRST)
    elif mode == "override":
        kinds = ["smtps"]
    elif gate:
        kinds = ["imap", "imaps"]
    else:
        assert mode in ("limited", "skip")
        kinds = list(SERVER_FIRST)

    def run(kind):
        start = time.monotonic()
        if kind == "ssh":
            first = ssh_check(address, peer)
        elif kind in ("h2", "h2c", "h3"):
            first = http_frames(kind, address, host, peer)
        else:
            first = app_protocol(kind, address, host, peer, gate)
        total = time.monotonic() - start
        print(
            f"APP {mode} {kind} {address} {expected} first={first:.4f} total={total:.4f}",
            flush=True,
        )
        if mode == "global" and kind in SERVER_FIRST:
            assert deadline * 0.9 <= first < deadline * 2, (kind, first)
        elif kind in SERVER_FIRST or kind in ("postgres", "redis", "h2c", "ssh"):
            assert first < deadline / 2, (kind, first)

    with ThreadPoolExecutor(max_workers=len(kinds)) as pool:
        list(pool.map(run, kinds))


if __name__ == "__main__":
    if sys.argv[1] == "apps":
        applications(*sys.argv[2:])
    elif sys.argv[1] == "https":
        https(sys.argv[2])
    elif sys.argv[1] == "banner":
        banner_check(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "halfclose":
        halfclose_check(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "empty-udp":
        empty_udp_check(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "mtu-udp":
        mtu_udp_check(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "fin-rst":
        fin_rst_client(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "leak-watch":
        leak_watch(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6])
    elif sys.argv[1] == "strict-socks-server":
        strict_socks_server(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "strict-socks-client":
        strict_socks_client(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "udp-mapping":
        udp_mapping(*sys.argv[2:])
    elif sys.argv[1] == "udp-reload":
        udp_reload_client(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif sys.argv[1] == "tcp-reorder":
        tcp_reorder_client(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif sys.argv[1] == "ws":
        ws_check(*sys.argv[2:])
    elif sys.argv[1] == "sse":
        sse_check(*sys.argv[2:])
    elif sys.argv[1] == "record-socks":
        record_socks_server(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "sni-probe":
        sni_probe(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6])
    else:
        check(*sys.argv[1:])
