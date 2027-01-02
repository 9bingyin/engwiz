"""Traffic generators, P2P helpers, and RFC 5780 STUN probes run inside the guests."""

import asyncio
import base64
import concurrent.futures
import hashlib
import http.client
import ipaddress
import json
import os
import random
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parent), "/etc"]
import probe

MIB = 1024 * 1024
CHUNKS = 64
PORT = 9443
CA = "/run/test-ca.pem"
STUN_COOKIE = 0x2112A442
STUN_BINDING_REQ = 0x0001
STUN_BINDING_RESP = 0x0101
ATTR_CHANGE_REQUEST = 0x0003
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_RESPONSE_ORIGIN = 0x802B
ATTR_OTHER_ADDRESS = 0x802C


def block(index):
    return random.Random(index).randbytes(MIB)


def https_range(index):
    address, host, peer = downloads[index % len(downloads)]
    start = index * MIB
    end = start + MIB - 1
    with (
        socket.create_connection((address, PORT), timeout=20) as sock,
        context.wrap_socket(sock, server_hostname=host) as tls,
    ):
        tls.sendall(
            f"GET /content HTTP/1.1\r\nHost: {host}\r\nRange: bytes={start}-{end}\r\nConnection: close\r\n\r\n".encode()
        )
        with http.client.HTTPResponse(tls) as response:
            response.begin()
            assert response.status == 206, response.status
            assert response.getheader("X-Peer") == peer, (index, peer, response.headers)
            assert (
                response.getheader("Content-Range")
                == f"bytes {start}-{end}/{CHUNKS * MIB}"
            )
            data = response.read()
            assert data == block(index), index
            return data


def steam():
    # A depot split into independently scheduled, byte-verified HTTP ranges.
    digest = hashlib.sha256()
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for chunk in pool.map(https_range, range(CHUNKS)):
            digest.update(chunk)
    print("HTTPS 16 threads, 64 MiB assembled:", digest.hexdigest(), flush=True)


def http3(item):
    address, host, peer = item
    ip = f"[{address}]" if ":" in address else address
    result = subprocess.run(
        [
            "curl",
            "--silent",
            "--show-error",
            "--fail",
            "--http3-only",
            "--max-time",
            "90",
            "--cacert",
            CA,
            "--resolve",
            f"{host}:{PORT}:{ip}",
            "--range",
            f"0-{16 * MIB - 1}",
            "--write-out",
            "%{stderr}%{http_version} %{response_code} %header{x-peer}",
            f"https://{host}:{PORT}/content",
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0 and result.stderr.decode() == f"3 206 {peer}", (
        item,
        result.stderr,
    )
    assert len(result.stdout) == 16 * MIB
    for i in range(16):
        assert result.stdout[i * MIB : (i + 1) * MIB] == block(i), (item, i)
    print("HTTP/3 verified 16 MiB", item, flush=True)


def quic():
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(http3, downloads))


def flow(i):
    source, address, peer, port = paths[i % len(paths)]
    # Both LAN clients deliberately bind the same source ports and destinations.
    local = (source, (14000 if mode == "mixed" else 10000) + i)
    return local, (address, port), peer.encode() + b"\n", f"{source}/{i}".encode()


async def tcp(i, barrier):
    local, dest, peer, tag = flow(i)
    reader, writer = await asyncio.open_connection(*dest, local_addr=local)
    try:
        hello = (
            b"\x13BitTorrent protocol" + bytes(28) + tag.ljust(20, b"-")
            if dest[1] == 8005
            else tag
        )
        writer.write(hello)
        actual = await reader.readline()
        assert actual == peer, (local, dest, peer, actual)
        assert await reader.readexactly(len(hello)) == hello
        await barrier.wait()
        for seq in range(16):
            payload = tag + seq.to_bytes(4)
            writer.write(payload)
            assert await reader.readexactly(len(payload)) == payload, (tag, seq)
    finally:
        writer.close()
        await writer.wait_closed()


async def udp_hello(loop, sock, hello, peer, local, dest, stale=None):
    deadline = time.monotonic() + 12
    retries = 0
    while True:
        sock.send(hello)
        try:
            async with asyncio.timeout(0.5):
                actual = await loop.sock_recv(sock, 1024)
                while actual == stale:
                    actual = await loop.sock_recv(sock, 1024)
            assert actual == peer + hello, (local, dest, peer, actual)
            return retries
        except TimeoutError:
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"udp hello timeout local={local} dest={dest} peer={peer!r} retries={retries}"
                )
            retries += 1


async def udp(i, barrier):
    local, dest, peer, tag = flow(i)
    if mode == "mixed" and i < 2:
        before, after = switches[i]
        dest = (dest[0], 8004)
        peer = before.encode() + b"\n"
    loop = asyncio.get_running_loop()
    with socket.socket(
        socket.AF_INET6 if ":" in dest[0] else socket.AF_INET, socket.SOCK_DGRAM
    ) as sock:
        sock.bind(local)
        sock.connect(dest)
        sock.setblocking(False)
        hello = (
            b"d1:ad2:id20:" + tag.ljust(20, b"-") + b"e1:q4:ping1:t2:aa1:y1:qe"
            if dest[1] == 8005
            else tag
        )
        retries = await udp_hello(loop, sock, hello, peer, local, dest)
        await barrier.wait()
        stale = peer + hello
        if mode == "mixed":
            if i < 2:
                peer = after.encode() + b"\n"
            hello = (
                hello.replace(b"2:aa", b"2:bb") if dest[1] == 8005 else tag + b"/after"
            )
            retries += await udp_hello(loop, sock, hello, peer, local, dest, stale)
        for seq in range(0, 1024, 4):
            batch = {tag + n.to_bytes(4) for n in range(seq, seq + 4)}
            pending = set(batch)
            for data in pending:
                sock.send(data)
            deadline = time.monotonic() + 12
            while pending:
                try:
                    async with asyncio.timeout(0.5):
                        response = await loop.sock_recv(sock, 1024)
                except TimeoutError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"udp timeout local={local} dest={dest} peer={peer!r} seq={seq} pending={len(pending)} retries={retries}"
                        )
                    retries += len(pending)
                    assert retries <= 64, (local, dest, peer, seq, retries)
                    for data in pending:
                        sock.send(data)
                    continue
                if response == stale:
                    continue
                assert response.startswith(peer), (local, dest, peer, response)
                payload = response[len(peer) :]
                if payload == hello:
                    continue
                assert payload.startswith(tag) and len(payload) == len(tag) + 4, (
                    local,
                    dest,
                    peer,
                    seq,
                    payload,
                )
                num = int.from_bytes(payload[len(tag) :])
                assert num < seq + 4, (local, dest, peer, seq, num)
                if payload in batch:
                    pending.discard(payload)
        return retries


async def blocked_probe(address, port, ready, stop):
    loop = asyncio.get_running_loop()
    with socket.socket(
        socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM
    ) as sock:
        sock.connect((address, port))
        sock.setblocking(False)
        while not stop.is_set():
            sock.send(b"blocked")
            try:
                async with asyncio.timeout(0.15):
                    reader, writer = await asyncio.open_connection(address, port)
                    try:
                        writer.write(b"blocked")
                        assert not await reader.read(64), (address, port)
                    finally:
                        writer.close()
                        await writer.wait_closed()
            except (TimeoutError, ConnectionResetError, BrokenPipeError):
                pass
            try:
                async with asyncio.timeout(0.05):
                    reply = await loop.sock_recv(sock, 256)
                raise AssertionError(
                    f"blocked UDP leaked from {address}:{port}: {reply!r}"
                )
            except TimeoutError:
                ready.set()


async def wss_mixed(item, barrier):
    """Long-lived WSS connection established before reload, exchanging frames across full mixed load."""
    address, host, peer = item
    key = base64.b64encode(os.urandom(16)).decode()
    want_accept = probe.ws_accept(key)
    reader, writer = await asyncio.open_connection(
        address, 8444, ssl=context, server_hostname=host
    )
    try:
        writer.write(
            f"GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        await writer.drain()
        raw = await reader.readuntil(b"\r\n\r\n")
        lines = raw.decode().split("\r\n")
        assert " 101 " in lines[0], (item, lines[0])
        hdrs = probe.parse_http_headers(lines[1:])
        assert (
            hdrs.get("sec-websocket-accept") == want_accept
            and hdrs.get("x-peer") == peer
        ), (item, hdrs)

        async def send_frame(opcode, payload):
            writer.write(probe.ws_pack_masked(opcode, payload))
            await writer.drain()

        async def recv_frame():
            h = await reader.readexactly(2)
            op, n = h[0] & 0x0F, h[1] & 0x7F
            if n == 126:
                (n,) = struct.unpack("!H", await reader.readexactly(2))
            elif n == 127:
                (n,) = struct.unpack("!Q", await reader.readexactly(8))
            return op, await reader.readexactly(n)

        await send_frame(0x01, b"pre-reload")
        assert await recv_frame() == (0x01, b"echo:pre-reload")
        await barrier.wait()
        for seq in range(12):
            payload = f"ws-{host}-{seq}-".encode() + os.urandom(
                256 if seq % 3 == 0 else 16
            )
            await send_frame(0x02, payload)
            assert await recv_frame() == (0x02, b"echo:" + payload)
            if seq % 4 == 0:
                await send_frame(0x09, f"ping-{seq}".encode())
                assert await recv_frame() == (0x0A, f"ping-{seq}".encode())
        await send_frame(0x08, struct.pack("!H", 1000))
        op, _ = await recv_frame()
        assert op == 0x08
    finally:
        writer.close()
        await writer.wait_closed()


async def sse_mixed(item, barrier):
    """Long-lived HTTPS SSE stream established before reload, continuously streaming through mixed load."""
    address, host, peer = item
    reader, writer = await asyncio.open_connection(
        address, 8444, ssl=context, server_hostname=host
    )
    try:
        writer.write(
            f"GET /sse?count=35&interval=120&gate=mixed HTTP/1.1\r\nHost: {host}\r\nAccept: text/event-stream\r\n\r\n".encode()
        )
        await writer.drain()
        raw = await reader.readuntil(b"\r\n\r\n")
        lines = raw.decode().split("\r\n")
        assert " 200 " in lines[0], (item, lines[0])
        hdrs = probe.parse_http_headers(lines[1:])
        assert (
            hdrs.get("content-type") == "text/event-stream"
            and hdrs.get("x-peer") == peer
        ), (item, hdrs)

        events = []
        cur = {}
        synced = False
        got_done = False
        resumed = False
        while raw_line := await reader.readline():
            step = probe.sse_step(raw_line, cur, peer)
            if step is None:
                continue
            kind, value = step
            if kind == "resumed":
                assert synced and not resumed and value == "mixed" and len(events) == 3
                resumed = True
            if kind == "done":
                got_done = True
                break
            if kind == "tick":
                events.append(value)
                if not synced and len(events) == 3:
                    synced = True
                    await barrier.wait()
        assert synced and resumed and got_done and events == list(range(35)), (
            item,
            synced,
            got_done,
            events,
        )
    finally:
        writer.close()
        await writer.wait_closed()


async def run():
    streams = 384 if mode == "connections" else 192 if mode == "mixed" else 0
    packets = 0 if mode == "connections" else 24
    long_live = downloads if mode == "mixed" else []
    barrier = asyncio.Barrier(streams + packets + len(long_live) * 2 + 1)
    udp_tasks = []
    async with asyncio.timeout(150), asyncio.TaskGroup() as guards:
        stop = asyncio.Event()
        started = []
        for address, port in blocked:
            ready = asyncio.Event()
            started.append(ready)
            guards.create_task(blocked_probe(address, port, ready, stop))
        async with asyncio.TaskGroup() as group:
            for i in range(streams):
                group.create_task(tcp(i, barrier))
            for i in range(packets):
                udp_tasks.append(group.create_task(udp(i, barrier)))
            for item in long_live:
                group.create_task(wss_mixed(item, barrier))
                group.create_task(sse_mixed(item, barrier))
            if mode == "mixed":
                for ready in started:
                    await ready.wait()
                while barrier.n_waiting != barrier.parties - 1:
                    await asyncio.sleep(0.01)
                Path("/run/load-ready").touch()
                while not Path("/run/load-go").exists():
                    await asyncio.sleep(0.01)
                if downloads:
                    group.create_task(asyncio.to_thread(quic))
                    group.create_task(asyncio.to_thread(steam))
            await barrier.wait()
        stop.set()
    total_retries = sum(t.result() for t in udp_tasks)
    print(
        f"verified {streams} TCP connections, {packets * 1024} small datagrams (retries={total_retries}), "
        f"{len(long_live)} WSS + {len(long_live)} SSE streams",
        flush=True,
    )


# --- RFC 5389 / RFC 5780 STUN helpers ---


def stun_request(txid, change_flags=0):
    attrs = b""
    if change_flags:
        attrs = struct.pack("!HHI", ATTR_CHANGE_REQUEST, 4, change_flags)
    return (
        struct.pack("!HHI12s", STUN_BINDING_REQ, len(attrs), STUN_COOKIE, txid) + attrs
    )


def stun_address(kind, endpoint, txid):
    host, port = endpoint
    ip = ipaddress.ip_address(host)
    raw = ip.packed
    if kind == ATTR_XOR_MAPPED_ADDRESS:
        port ^= STUN_COOKIE >> 16
        raw = bytes(a ^ b for a, b in zip(raw, struct.pack("!I", STUN_COOKIE) + txid))
    return (
        struct.pack("!HHBBH", kind, 4 + len(raw), 0, 1 if ip.version == 4 else 2, port)
        + raw
    )


def stun_parse(data):
    msg_type, length, cookie, txid = struct.unpack("!HHI12s", data[:20])
    assert cookie == STUN_COOKIE and len(data) == 20 + length
    attrs = {}
    pos = 20
    while pos < len(data):
        kind, size = struct.unpack_from("!HH", data, pos)
        pos += 4
        value = data[pos : pos + size]
        assert len(value) == size and kind not in attrs
        pos += (size + 3) & ~3
        if kind == ATTR_CHANGE_REQUEST:
            (attrs[kind],) = struct.unpack("!I", value)
        elif kind in (
            ATTR_XOR_MAPPED_ADDRESS,
            ATTR_RESPONSE_ORIGIN,
            ATTR_OTHER_ADDRESS,
        ):
            _, family, port = struct.unpack("!BBH", value[:4])
            raw = value[4:]
            assert (family, len(raw)) in ((1, 4), (2, 16))
            if kind == ATTR_XOR_MAPPED_ADDRESS:
                port ^= STUN_COOKIE >> 16
                raw = bytes(
                    a ^ b for a, b in zip(raw, struct.pack("!I", cookie) + txid)
                )
            attrs[kind] = (str(ipaddress.ip_address(raw)), port)
    assert pos == len(data)
    return msg_type, txid, attrs


def stun_server(spec):
    local, other = spec["local"], spec["other"]
    alternate = {p: q for a, b in spec["port_pairs"] for p, q in ((a, b), (b, a))}
    sockets = {}
    with selectors.DefaultSelector() as selector:
        for i, family in enumerate((socket.AF_INET, socket.AF_INET6)):
            for port in alternate:
                sock = socket.socket(family, socket.SOCK_DGRAM)
                sock.bind((local[i], port))
                selector.register(sock, selectors.EVENT_READ, (i, port))
                sockets[i, port] = sock
        control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        control.bind((local[0], spec["ctrl_port"]))
        selector.register(control, selectors.EVENT_READ)
        Path(spec["ready"]).touch()
        while True:
            for key, _ in selector.select():
                data, addr = key.fileobj.recvfrom(2048)
                if key.fileobj is control:
                    assert addr == (other[0], spec["ctrl_port"])
                    i, port, target, tid = json.loads(data)
                    txid = bytes.fromhex(tid)
                else:
                    i, port = key.data
                    kind, txid, attrs = stun_parse(data)
                    assert kind == STUN_BINDING_REQ
                    target = addr[:2]
                    flags = attrs.get(ATTR_CHANGE_REQUEST, 0)
                    if flags & 2:
                        port = alternate[port]
                    if flags & 4:
                        cmd = json.dumps([i, port, target, txid.hex()]).encode()
                        control.sendto(cmd, (other[0], spec["ctrl_port"]))
                        continue
                origin = (local[i], port)
                attrs = (
                    stun_address(ATTR_XOR_MAPPED_ADDRESS, target, txid)
                    + stun_address(ATTR_RESPONSE_ORIGIN, origin, txid)
                    + stun_address(
                        ATTR_OTHER_ADDRESS, (other[i], alternate[port]), txid
                    )
                )
                response = (
                    struct.pack(
                        "!HHI12s", STUN_BINDING_RESP, len(attrs), STUN_COOKIE, txid
                    )
                    + attrs
                )
                sent = sockets[i, port].sendto(response, tuple(target))
                assert sent == len(response)
                with open("/run/stun-sent", "a") as log:
                    print(txid.hex(), *origin, *target, file=log)


def stun_exchange(sock, target, other, flags=0, receipts=None):
    expected = (
        other[0] if flags & 4 else target[0],
        other[1] if flags & 2 else target[1],
    )
    txid = os.urandom(12)
    request = stun_request(txid, flags)
    if flags:
        receipts.append([txid.hex(), *expected])
    for _ in range(2 if flags else 1):
        sock.sendto(request, target)
        deadline = time.monotonic() + (0.5 if flags else 3)
        while (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                data, src = sock.recvfrom(2048)
            except TimeoutError:
                break
            kind, tid, attrs = stun_parse(data)
            if tid != txid:
                continue
            assert kind == STUN_BINDING_RESP
            assert src[:2] == attrs[ATTR_RESPONSE_ORIGIN] == expected, (
                src,
                expected,
                attrs,
            )
            if not flags:
                assert attrs[ATTR_OTHER_ADDRESS] == other, attrs
            return attrs[ATTR_XOR_MAPPED_ADDRESS]
    if not flags:
        raise TimeoutError(f"missing STUN baseline from {target}")
    return None


def stun_probe(spec):
    results = {}
    receipts = []
    for case in spec:
        label = case["label"]
        af = socket.AF_INET6 if ":" in case["local"] else socket.AF_INET
        p1, p2 = case["ports"]
        a, b = case["primary"], case["secondary"]
        primary, alternate = (a, p1), (b, p2)
        # Keep both sockets bound to avoid reusing mapping state in the filtering test.
        with (
            socket.socket(af, socket.SOCK_DGRAM) as sock,
            socket.socket(af, socket.SOCK_DGRAM) as fresh,
        ):
            sock.bind((case["local"], 0))
            fresh.bind((case["local"], 0))
            m1 = stun_exchange(sock, primary, alternate)
            m2 = stun_exchange(sock, (b, p1), (a, p2))
            m3 = stun_exchange(sock, alternate, primary)
            assert all(m[0] == case["expected_ip"] for m in (m1, m2, m3)), (
                label,
                m1,
                m2,
                m3,
            )
            if m1 == m2:
                mapping = "EIM"
                assert m3 == m2
            else:
                mapping = "ADM" if m2 == m3 else "APDM"
            if case["expected_ip"] == case["local"]:
                assert m1 == sock.getsockname()[:2]

            base = stun_exchange(fresh, primary, alternate)
            assert base[0] == case["expected_ip"]
            changed = stun_exchange(fresh, primary, alternate, 6, receipts)
            port_only = stun_exchange(fresh, primary, alternate, 2, receipts)
            for receipt in receipts[-2:]:
                receipt.extend(base)
            assert stun_exchange(fresh, primary, alternate) == base, label
            assert changed in (None, base) and port_only in (None, base)
            if changed:
                assert port_only
            filtering = "EIF" if changed else "ADF" if port_only else "APDF"
        results[label] = {
            "mapping": mapping,
            "filtering": filtering,
            "observed": [m1, m2, m3],
        }
        assert (
            mapping == case["expect_mapping"] and filtering == case["expect_filtering"]
        ), results
    print(json.dumps({"results": results, "receipts": receipts}))


# --- P2P helpers: bidirectional echo, reverse-initiated peer, and UDP hole punching ---


async def p2p_echo(spec):
    ports = spec["ports"]
    loop = asyncio.get_running_loop()

    async def handle_tcp(reader, writer):
        try:
            peer = writer.get_extra_info("peername")[0].encode() + b"\n"
            first = await reader.read(65536)
            if first:
                writer.write(peer + first)
                await writer.drain()
                while chunk := await reader.read(65536):
                    writer.write(chunk)
                    await writer.drain()
        finally:
            writer.close()

    class EchoUDP(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            self.transport.sendto(addr[0].encode() + b"\n" + data, addr)

    servers = []
    for port in ports:
        for host in ("0.0.0.0", "::"):
            servers.append(await asyncio.start_server(handle_tcp, host, port))
            sock = socket.socket(
                socket.AF_INET6 if host == "::" else socket.AF_INET, socket.SOCK_DGRAM
            )
            if host == "::":
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((host, port))
            await loop.create_datagram_endpoint(EchoUDP, sock=sock)
    Path(spec["ready"]).touch()
    await asyncio.Future()


def p2p_check(spec):
    for case in spec:
        local = case.get("local")
        dest = (case["dst"], case["port"])
        expected = case["expected"].encode() + b"\n"
        transport = case["transport"]
        af = socket.AF_INET6 if ":" in dest[0] else socket.AF_INET
        if transport == "tcp":
            with socket.socket(af, socket.SOCK_STREAM) as sock:
                sock.settimeout(8)
                if local:
                    sock.bind((local[0], local[1]))
                sock.connect(dest)
                with sock.makefile("rb") as f:
                    for seq in range(4):
                        msg = f"p2p-tcp-{case['tag']}-{seq}\n".encode()
                        sock.sendall(msg)
                        if seq == 0:
                            peer = f.readline()
                            assert peer == expected, (case, peer, expected)
                        got = f.read(len(msg))
                        assert got == msg, (case, seq, got, msg)
        else:
            with socket.socket(af, socket.SOCK_DGRAM) as sock:
                sock.settimeout(8)
                if local:
                    sock.bind((local[0], local[1]))
                sock.connect(dest)
                for seq in range(8):
                    msg = f"p2p-udp-{case['tag']}-{seq}".encode()
                    sock.send(msg)
                    reply = sock.recv(2048)
                    assert reply == expected + msg, (case, seq, reply, expected + msg)
    print(f"p2p_check verified {len(spec)} bidirectional flows", flush=True)


async def p2p_rendezvous(spec):
    port = spec["port"]
    loop = asyncio.get_running_loop()
    rooms = {}

    class Rendezvous(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            room, role = data.decode().split("|", 1)
            entry = rooms.setdefault(room, {})
            entry[role] = (addr[0], addr[1])
            if room.startswith("snat-") and not all(
                len(rooms.get(f"snat-{i}", {})) == 2 for i in (0, 1)
            ):
                return
            if len(entry) == 2:
                roles = list(entry.keys())
                for me, other in ((roles[0], roles[1]), (roles[1], roles[0])):
                    payload = json.dumps({"peer": list(entry[other])}).encode()
                    self.transport.sendto(payload, entry[me])

    for host in ("0.0.0.0", "::"):
        sock = socket.socket(
            socket.AF_INET6 if host == "::" else socket.AF_INET, socket.SOCK_DGRAM
        )
        if host == "::":
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((host, port))
        await loop.create_datagram_endpoint(Rendezvous, sock=sock)
    Path(spec["ready"]).touch()
    await asyncio.Future()


def p2p_punch(spec):
    # Simultaneous UDP hole punching using a single bound socket after rendezvous exchange.
    local = (spec["local_ip"], spec["local_port"])
    rendezvous = (spec["rendezvous_ip"], spec["rendezvous_port"])
    room = spec["room"]
    role = spec["role"]
    expected = tuple(spec["expected"])
    af = socket.AF_INET6 if ":" in local[0] else socket.AF_INET
    with socket.socket(af, socket.SOCK_DGRAM) as sock:
        sock.bind(local)
        sock.settimeout(0.2)
        peer = None
        deadline = time.monotonic() + 15
        reg = f"{room}|{role}".encode()
        while peer is None and time.monotonic() < deadline:
            sock.sendto(reg, rendezvous)
            try:
                data, src = sock.recvfrom(1024)
                if src[:2] == rendezvous and data.startswith(b"{"):
                    peer = tuple(json.loads(data.decode())["peer"])
            except TimeoutError:
                pass
        assert peer is not None, (room, role, "rendezvous timed out")
        assert peer == expected, (room, role, peer, expected)

        received = set()
        got_punch = False
        got_ack = False
        peer_done = False
        punch = f"PUNCH|{room}|{role}".encode()
        ack = f"ACK|{room}|{role}".encode()
        done = f"DONE|{room}|{role}".encode()
        deadline = time.monotonic() + 15
        while not (got_punch and got_ack) and time.monotonic() < deadline:
            sock.sendto(ack if got_punch else punch, peer)
            try:
                data, src = sock.recvfrom(1024)
                if src[0] != peer[0] or src[1] != peer[1]:
                    continue
                parts = data.decode().split("|")
                if len(parts) < 3 or parts[1] != room or parts[2] == role:
                    continue
                if parts[0] == "PUNCH":
                    got_punch = True
                    sock.sendto(ack, peer)
                elif parts[0] == "ACK":
                    got_punch = True
                    got_ack = True
                    sock.sendto(ack, peer)
                elif parts[0] == "DATA":
                    got_punch = True
                    got_ack = True
                    received.add(int(parts[3]))
                    sock.sendto(ack, peer)
                elif parts[0] == "DONE":
                    got_punch = True
                    got_ack = True
                    peer_done = True
            except TimeoutError:
                pass
        assert got_punch and got_ack, (room, role, peer, got_punch, got_ack)

        # Exchange 16 bidirectional data frames and synchronize completion before closing the socket.
        deadline = time.monotonic() + 15
        while (len(received) < 16 or not peer_done) and time.monotonic() < deadline:
            if not peer_done:
                for seq in range(16):
                    sock.sendto(f"DATA|{room}|{role}|{seq}".encode(), peer)
            if len(received) == 16:
                sock.sendto(done, peer)
            try:
                while True:
                    sock.settimeout(0.05)
                    data, src = sock.recvfrom(1024)
                    if src[0] != peer[0] or src[1] != peer[1]:
                        continue
                    parts = data.decode().split("|")
                    if len(parts) < 3 or parts[1] != room or parts[2] == role:
                        continue
                    if parts[0] == "DATA":
                        received.add(int(parts[3]))
                    elif parts[0] == "DONE":
                        peer_done = True
                        if len(received) == 16:
                            break
                    elif parts[0] == "PUNCH":
                        sock.sendto(ack, peer)
            except TimeoutError:
                pass
        if len(received) == 16:
            for _ in range(3):
                sock.sendto(done, peer)
        assert received == set(range(16)) and peer_done, (
            room,
            role,
            peer,
            len(received),
            peer_done,
        )
    print(
        f"p2p_punch verified room={room} role={role} local={local} peer={peer}",
        flush=True,
    )


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "generate":
        for i in range(CHUNKS):
            sys.stdout.buffer.write(block(i))
        sys.exit()
    payload = json.loads(sys.argv[2])
    if mode == "stun-server":
        stun_server(payload)
    elif mode == "stun-probe":
        stun_probe(payload)
    elif mode == "p2p-echo":
        asyncio.run(p2p_echo(payload))
    elif mode == "p2p-check":
        p2p_check(payload)
    elif mode == "p2p-rendezvous":
        asyncio.run(p2p_rendezvous(payload))
    elif mode == "p2p-punch":
        p2p_punch(payload)
    else:
        downloads, paths, blocked, switches = payload
        context = ssl.create_default_context(cafile=CA)
        if mode == "steam":
            steam()
        elif mode == "quic":
            quic()
        else:
            asyncio.run(run())
