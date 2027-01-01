"""Report the peer observed at the destination, then echo the original bytes."""

import asyncio
import base64
import hashlib
import socket
import ssl
import struct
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
            writer.write(peer(writer.get_extra_info("peername"), writer.get_extra_info("sockname")[1]) + first)
            while chunk := await reader.read(65536):
                writer.write(chunk)
                await writer.drain()
    finally:
        writer.close()


async def banner(reader, writer):
    """Server-speaks-first protocol (FTP/SSH style) for sniff timeout verification."""
    try:
        line = b"220 " + peer(writer.get_extra_info("peername"), writer.get_extra_info("sockname")[1])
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
        head = peer(writer.get_extra_info("peername"), writer.get_extra_info("sockname")[1])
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
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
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
                writer.write(f": keepalive {i}\n\nid: {i}\nevent: tick\ndata: {ip}|{i}\n\n".encode())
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


async def main():
    loop = asyncio.get_running_loop()
    listeners = []
    for port in range(8000, 8007):
        for host in ("0.0.0.0", "::"):
            listeners.append(await asyncio.start_server(tcp, host, port, backlog=1024))
            sock = socket.socket(socket.AF_INET6 if host == "::" else socket.AF_INET, socket.SOCK_DGRAM)
            if host == "::":
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((host, port))
            await loop.create_datagram_endpoint(UDP, sock=sock)
    for port, handler in ((8007, banner), (8008, halfclose), (8009, stream_http)):
        for host in ("0.0.0.0", "::"):
            listeners.append(await asyncio.start_server(handler, host, port, backlog=128))
    if Path("/run/ca.pem").exists() and Path("/run/key.pem").exists():
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain("/run/ca.pem", "/run/key.pem")
        for host in ("0.0.0.0", "::"):
            listeners.append(await asyncio.start_server(stream_http, host, 8444, ssl=tls_ctx, backlog=128))
    await asyncio.Future()


asyncio.run(main())
