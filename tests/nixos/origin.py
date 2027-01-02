"""Report the peer observed at the destination, then echo the original bytes."""

import asyncio
import base64
import hashlib
import socket
import ssl
import struct
import sys
import urllib.parse
from pathlib import Path

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def peer(address, port):
    print(port, address, flush=True)
    return address[0].encode() + b"\n"


async def tcp(reader, writer):
    try:
        first = await reader.read(65536)
        if first:
            writer.write(
                peer(
                    writer.get_extra_info("peername"),
                    writer.get_extra_info("sockname")[1],
                )
                + first
            )
            while chunk := await reader.read(65536):
                writer.write(chunk)
                await writer.drain()
    finally:
        writer.close()


async def banner(reader, writer):
    """Server-speaks-first protocol (FTP/SSH style) for sniff timeout verification."""
    try:
        line = b"220 " + peer(
            writer.get_extra_info("peername"), writer.get_extra_info("sockname")[1]
        )
        writer.write(line)
        await writer.drain()
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    finally:
        writer.close()


async def halfclose(reader, writer):
    """Wait for client EOF (FIN) before sending a 128 KiB reply (RFC 9293 half-close)."""
    try:
        body = await reader.read()
        head = peer(
            writer.get_extra_info("peername"), writer.get_extra_info("sockname")[1]
        )
        writer.write(head + body + b"Z" * (128 * 1024))
        await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    finally:
        writer.close()


def ws_pack(opcode, payload):
    n = len(payload)
    if n < 126:
        header = bytes([0x80 | opcode, n])
    elif n < 65536:
        header = struct.pack("!BBH", 0x80 | opcode, 126, n)
    else:
        header = struct.pack("!BBQ", 0x80 | opcode, 127, n)
    return header + payload


async def ws_read(reader):
    head = await reader.readexactly(2)
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    mask = await reader.readexactly(4) if masked else b""
    data = await reader.readexactly(length)
    if masked:
        data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
    return opcode, data


async def stream_http(reader, writer):
    """Serve RFC 6455 WebSocket (/ws) and WHATWG SSE (/sse) over plain HTTP or TLS."""
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
        lines = raw.decode().split("\r\n")
        parts = lines[0].split(" ")
        target = urllib.parse.urlsplit(parts[1])
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        ip = writer.get_extra_info("peername")[0]
        port = writer.get_extra_info("sockname")[1]
        print(port, (ip,), flush=True)

        if target.path.startswith("/ws"):
            key = headers["sec-websocket-key"]
            accept = base64.b64encode(
                hashlib.sha1((key + WS_GUID).encode()).digest()
            ).decode()
            writer.write(
                f"HTTP/1.1 101 Switching Protocols\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                f"X-Peer: {ip}\r\n\r\n".encode()
            )
            await writer.drain()
            while True:
                try:
                    opcode, payload = await ws_read(reader)
                except asyncio.IncompleteReadError:
                    break
                if opcode == 0x08:  # Close
                    writer.write(ws_pack(0x08, payload[:2]))
                    await writer.drain()
                    break
                elif opcode == 0x09:  # Ping -> Pong
                    writer.write(ws_pack(0x0A, payload))
                    await writer.drain()
                elif opcode in (0x01, 0x02):
                    if payload == b"PUSH":
                        for n in range(3):
                            writer.write(ws_pack(0x01, f"push:{n}:{ip}".encode()))
                            await writer.drain()
                            await asyncio.sleep(0.05)
                    else:
                        writer.write(ws_pack(opcode, b"echo:" + payload))
                        await writer.drain()
        elif target.path.startswith("/sse"):
            qs = urllib.parse.parse_qs(target.query)
            count = int(qs.get("count", ["10"])[0])
            interval = int(qs.get("interval", ["100"])[0]) / 1000.0
            writer.write(
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: text/event-stream\r\n"
                f"Cache-Control: no-cache\r\n"
                f"Connection: keep-alive\r\n"
                f"X-Peer: {ip}\r\n\r\n".encode()
            )
            await writer.drain()
            gate = qs.get("gate", [""])[0]
            for i in range(count):
                if i == 3 and gate:
                    assert gate in ("keep", "drop", "mixed")
                    async with asyncio.timeout(30):
                        while not Path(f"/run/sse-{gate}").exists():
                            await asyncio.sleep(0.02)
                    writer.write(f"event: resumed\ndata: {gate}\n\n".encode())
                writer.write(
                    f": keepalive {i}\n\nid: {i}\nevent: tick\ndata: {ip}|{i}\n\n".encode()
                )
                await writer.drain()
                await asyncio.sleep(interval)
            writer.write(f"event: done\ndata: {ip}|end\n\n".encode())
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


class UDP(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        source = peer(address, self.transport.get_extra_info("sockname")[1])
        self.transport.sendto(source + data if data else b"", address)


async def mail(reader, writer, tls, port, ip):
    async def command(request, response):
        line = await reader.readline()
        assert line == request + b"\r\n", (port, line)
        writer.write(response + b"\r\n")

    if port in (465, 587):
        writer.write(b"220 " + ip + b" ESMTP\r\n")
        if port == 587:
            await command(b"EHLO client.test", b"250-mail.test\r\n250 STARTTLS")
            await command(b"STARTTLS", b"220 Ready")
            await writer.start_tls(tls)
        await command(b"EHLO client.test", b"250-mail.test\r\n250 AUTH PLAIN")
        await command(b"AUTH PLAIN AHRlc3QAdGVzdA==", b"235 Authenticated")
        await command(b"MAIL FROM:<a@test>", b"250 OK")
        await command(b"RCPT TO:<b@test>", b"250 OK")
        await command(b"DATA", b"354 Send message")
        assert (
            await reader.readuntil(b"\r\n.\r\n")
            == b"Subject: test\r\n\r\n..body\r\n.\r\n"
        )
        writer.write(b"250 Queued\r\n")
        await command(b"QUIT", b"221 Bye")
    elif port in (110, 995):
        writer.write(b"+OK " + ip + b"\r\n")
        if port == 110:
            await command(b"STLS", b"+OK Ready")
            await writer.start_tls(tls)
        await command(b"USER test", b"+OK")
        await command(b"PASS test", b"+OK")
        await command(b"RETR 1", b"+OK\r\nSubject: test\r\n\r\nbody\r\n.")
        await command(b"QUIT", b"+OK Bye")
    else:
        writer.write(b"* OK " + ip + b"\r\n")
        if port == 143:
            await command(
                b"a CAPABILITY", b"* CAPABILITY IMAP4rev1 STARTTLS\r\na OK capability"
            )
            await command(b"b STARTTLS", b"b OK Ready")
            await writer.start_tls(tls)
        await command(
            b"c LOGIN test test", b"c OK [CAPABILITY IMAP4rev1 IDLE] logged in"
        )
        await command(b"d SELECT INBOX", b"* 0 EXISTS\r\nd OK selected")
        tag, cmd = (await reader.readline()).split()
        assert cmd == b"IDLE" and tag in (b"e", b"keep", b"drop")
        writer.write(b"+ idling\r\n")
        if tag == b"drop":
            # The origin never initiates this close.
            assert not await reader.read(1)
            return
        if tag == b"keep":
            while not Path("/run/imap-push").exists():
                await asyncio.sleep(0.02)
        writer.write(b"* 1 EXISTS\r\n")
        await command(b"DONE", tag + b" OK idle ended")
        await command(b"f LOGOUT", b"* BYE\r\nf OK logout")


async def ftps(reader, writer, tls, ip):
    writer.write(b"220 " + ip + b"\r\n")
    assert await reader.readline() == b"AUTH TLS\r\n"
    writer.write(b"234 Ready\r\n")
    await writer.start_tls(tls)
    for command, reply in (
        (b"USER test", b"331 Password"),
        (b"PASS test", b"230 OK"),
        (b"PBSZ 0", b"200 OK"),
        (b"PROT P", b"200 OK"),
        (b"TYPE I", b"200 Binary"),
    ):
        assert await reader.readline() == command + b"\r\n"
        writer.write(reply + b"\r\n")
    assert await reader.readline() == b"EPSV\r\n"
    connected = asyncio.get_running_loop().create_future()

    def data_channel(_, data):
        connected.set_result(data)

    async with await asyncio.start_server(
        data_channel, writer.get_extra_info("sockname")[0], 0, ssl=tls
    ) as passive:
        port = passive.sockets[0].getsockname()[1]
        writer.write(f"229 Entering Extended Passive Mode (|||{port}|)\r\n".encode())
        assert await reader.readline() == b"RETR file.bin\r\n"
        writer.write(b"150 Opening data connection\r\n")
        data = await connected
        try:
            data.write(
                data.get_extra_info("peername")[0].encode()
                + b"\n"
                + bytes(range(256)) * 256
            )
            await data.drain()
        finally:
            data.close()
        writer.write(b"226 Complete\r\n")
    assert await reader.readline() == b"QUIT\r\n"
    writer.write(b"221 Bye\r\n")


async def postgres(reader, writer, tls, ip):
    def message(tag, body):
        return tag + struct.pack("!I", len(body) + 4) + body

    assert await reader.readexactly(8) == struct.pack("!II", 8, 80877103)
    writer.write(b"S")
    await writer.start_tls(tls)
    startup = message(b"", b"\0\3\0\0user\0test\0database\0test\0\0")
    assert await reader.readexactly(len(startup)) == startup
    ready = message(b"Z", b"I")
    writer.write(message(b"R", bytes(4)) + ready)
    query = message(b"Q", b"SELECT inet_client_addr()\0")
    assert await reader.readexactly(len(query)) == query
    column = b"\0\1inet_client_addr\0" + struct.pack("!IhIhih", 0, 0, 869, -1, -1, 0)
    row = b"\0\1" + struct.pack("!I", len(ip)) + ip
    writer.write(
        message(b"T", column)
        + message(b"D", row)
        + message(b"C", b"SELECT 1\0")
        + ready
    )


async def mysql(reader, writer, tls, ip):
    def packet(seq, body):
        return len(body).to_bytes(3, "little") + bytes([seq]) + body

    # CLIENT_PROTOCOL_41 | CLIENT_SSL | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH
    caps = 0x88A00
    hello = (
        b"\x0a8.0.36\0"
        + struct.pack("<I", 1)
        + b"abcdefgh\0"
        + struct.pack("<HBHHB", caps & 65535, 45, 2, caps >> 16, 21)
        + bytes(10)
        + b"ijklmnopqrst\0mysql_native_password\0"
    )
    writer.write(packet(0, hello))
    request = struct.pack("<IIB23x", caps, 1 << 24, 45)
    assert await reader.readexactly(36) == packet(1, request)
    await writer.start_tls(tls)
    login = packet(2, request + b"test\0\0mysql_native_password\0")
    assert await reader.readexactly(len(login)) == login
    ok = b"\0\0\0\2\0\0\0"
    writer.write(packet(3, ok))
    assert await reader.readexactly(5) == packet(0, b"\x0e")
    writer.write(packet(1, ok + ip))


async def application(reader, writer, tls):
    port = writer.get_extra_info("sockname")[1]
    ip = writer.get_extra_info("peername")[0].encode()
    try:
        async with asyncio.timeout(30):
            if port == 21:
                await ftps(reader, writer, tls, ip)
            elif port == 5432:
                await postgres(reader, writer, tls, ip)
            elif port == 3306:
                await mysql(reader, writer, tls, ip)
            elif port == 8080:
                try:
                    request = await reader.readuntil(b"\r\n\r\n")
                except asyncio.IncompleteReadError as exc:
                    if not exc.partial and ip in (b"127.0.0.1", b"::1"):
                        return  # Local nc -z readiness check.
                    raise
                assert request.startswith(b"CONNECT ") and request.endswith(
                    b":443 HTTP/1.1\r\nHost: tunnel.test\r\n\r\n"
                )
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.start_tls(tls)
                assert (
                    await reader.readuntil(b"\r\n\r\n")
                    == b"GET / HTTP/1.1\r\nHost: inner.cdn.test\r\n\r\n"
                )
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(ip) + ip
                )
            elif port in (6379, 6380):
                pipeline = (
                    b"*1\r\n$4\r\nPING\r\n*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$3\r\na\0b\r\n"
                    b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n*2\r\n$3\r\nGET\r\n$4\r\npeer\r\n"
                )
                assert await reader.readexactly(len(pipeline)) == pipeline
                writer.write(
                    b"+PONG\r\n+OK\r\n$3\r\na\0b\r\n$%d\r\n" % len(ip) + ip + b"\r\n"
                )
            elif port == 853:
                for _ in range(3):
                    size = int.from_bytes(await reader.readexactly(2), "big")
                    query = await reader.readexactly(size)
                    assert (
                        query[2:] == b"\1\0\0\1" + bytes(6) + b"\3who\4test\0\0\x10\0\1"
                    )
                    reply = (
                        query[:2]
                        + b"\x81\x80\0\1\0\1"
                        + bytes(4)
                        + query[12:]
                        + b"\xc0\x0c\0\x10\0\1"
                        + struct.pack("!IHB", 60, len(ip) + 1, len(ip))
                        + ip
                    )
                    writer.write(len(reply).to_bytes(2, "big") + reply)
            else:
                await mail(reader, writer, tls, port, ip)
            await writer.drain()
    finally:
        writer.close()


async def main():
    loop = asyncio.get_running_loop()
    listeners = []
    for port in range(8000, 8007):
        for host in ("0.0.0.0", "::"):
            listeners.append(await asyncio.start_server(tcp, host, port, backlog=1024))
            sock = socket.socket(
                socket.AF_INET6 if host == "::" else socket.AF_INET, socket.SOCK_DGRAM
            )
            if host == "::":
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((host, port))
            await loop.create_datagram_endpoint(UDP, sock=sock)
    for port, handler in ((8007, banner), (8008, halfclose), (8009, stream_http)):
        for host in ("0.0.0.0", "::"):
            listeners.append(
                await asyncio.start_server(handler, host, port, backlog=128)
            )
    if Path("/run/ca.pem").exists() and Path("/run/key.pem").exists():
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain("/run/ca.pem", "/run/key.pem")
        for host in ("0.0.0.0", "::"):
            listeners.append(
                await asyncio.start_server(
                    stream_http, host, 8444, ssl=tls_ctx, backlog=128
                )
            )
        if "--apps" in sys.argv:
            for port in (
                21,
                110,
                143,
                465,
                587,
                853,
                993,
                995,
                3306,
                5432,
                6379,
                6380,
                8080,
            ):
                context = tls_ctx if port in (465, 853, 993, 995, 6380) else None
                listeners.append(
                    await asyncio.start_server(
                        lambda r, w: application(r, w, tls_ctx), None, port, ssl=context
                    )
                )
    await asyncio.Future()


asyncio.run(main())
