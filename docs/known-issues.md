# Known Issues and Protocol Edge Cases

This document tracks known limitations, RFC edge cases and deliberate protocol trade-offs in Engwiz.

## Potential Issues

### 1. DNS `HTTPS` / `SVCB` Address Hints and ECH (RFC 9460, RFC 9849)

- **Location**: `src/dns/wire.zig`
- **Behavior**: `parseResponse` only projects `A`, `AAAA`, and `CNAME` records from the DNS Answer section into `DomainTable`. `SVCB` (type `64`) and `HTTPS` (type `65`) responses are forwarded and cached normally, but neither `ipv4hint`/`ipv6hint` SvcParams (RFC 9460 Section 7.3) nor Additional-section `A`/`AAAA` records (RFC 9460 Section 4.2) are projected.
- **Impact**:
  - If a client receives an `HTTPS` answer before `A`/`AAAA` and initiates a connection using `ipv4hint`/`ipv6hint` (or connects to a hint IP that differs from `A`/`AAAA`), the connection misses the DNS table and falls back to sniffing.
  - When a client negotiates ECH (RFC 9849) from an `HTTPS` record and the flow falls back to sniffing (for example, after DNS TTL expiry or when bypassing gateway DNS), only the outer public SNI is visible.
- **Mitigation**: Set `"reject_qtypes": ["HTTPS"]` in `dns` configuration if you want to disable `HTTPS` RR hints and ECH. To keep `HTTPS` RR (such as first-flight HTTP/3 discovery via `alpn=h3`), read-only projection of `ipv4hint`/`ipv6hint` can be added in `src/dns/wire.zig` without rewriting DNS packets.

### 2. QUIC `0-RTT` Arriving Before `Initial #1` (RFC 9000 Section 5.2.2, Section 17.2.3)

- **Location**: `src/sniff/quic.zig`
- **Behavior**: The QUIC sniffer skips `0-RTT` packets that arrive after an authenticated `Initial #1` (including between fragmented post-quantum `Initial` packets). However, if UDP reordering delivers a `0-RTT` datagram before `Initial #1` (`self.version == 0`), `State.feed` immediately returns `.not_applicable`.
- **Impact**: If DNS projection did not already match the flow, sniffing terminates at `0ms` instead of waiting for the late `Initial #1`.
- **Trade-off**: Single-hop LAN reordering within the same 5-tuple is rare, and `0-RTT` headers cannot be authenticated with Initial keys. Buffering unauthenticated `0-RTT`-like first datagrams would introduce false-positive latency on unrelated UDP traffic.

### 3. HTTP `Host` Header or URI with an Empty Port (RFC 9110 Section 4.2.1, Section 7.2; RFC 3986 Section 3.2.3)

- **Location**: `src/sniff/sniff.zig`, `src/sniff/sniff_test.zig`
- **Behavior**: RFC 9110 Section 7.2 defines `Host = uri-host [ ":" port ]` using RFC 3986 `port = *DIGIT`, where an empty port (such as `Host: example.com:`, `Host: [::1]:`, or `GET http://example.com:/ HTTP/1.1`) defaults to port 80. `host()` currently requires at least one digit after `:` and classifies empty-port forms as `.not_applicable`.
- **Impact**: Very low; mainstream HTTP clients strip trailing empty port separators before sending requests.

### 4. Idle TCP Connections After Return Path Eviction

- **Location**: `src/bpf/gateway.bpf.c` (`engwiz_paths`, `host_ingress`)
- **Behavior**: If the 65,536-entry `engwiz_paths` LRU evicts an idle TCP flow, `host_ingress` drops packets from the proxy to the client, including server pushes and TCP keepalive probes. The cached route distinguishes local from forwarded traffic, but it lacks the original MAC addresses, the Ethernet flag and, for local traffic, the actual interface index.
- **Impact**: Retransmissions can time out if the client stays silent. A packet from the client can restore the path while the peer socket still exists, even if `engwiz_routes` also evicted the flow.
- **Trade-off**: A snapshot taken at accept time can go stale if the client's MAC address or interface changes. A separate map would need to track path changes, tuple reuse and session teardown. Engwiz drops packets rather than guessing the return path.

## Deliberate Protocol Trade-offs

- **Non-first IPv4/IPv6 fragments (`src/bpf/gateway.bpf.c`)**: Dropped on TCX routed/proxied paths because TCX runs before kernel IP reassembly and unclassifiable fragments must not bypass policy. RFC 6946 atomic IPv6 fragments (`offset == 0 && M == 0`) are accepted.
- **HTTP methods and cleartext HTTP/2 (`src/sniff/sniff.zig`)**: HTTP sniffing recognizes the 9 standard RFC 9110 methods (`GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `PATCH`, `CONNECT`, `TRACE`) and requires CRLF framing; WebDAV/custom methods and `h2c` are not classified as `http`.
- **DNS forwarder scope (`src/dns/wire.zig`, `src/dns/io.zig`, `src/dns/resolver.zig`)**:
  - Queries with non-standard opcodes or `QDCOUNT != 1` are dropped/closed rather than answered with `NOTIMP`/`FORMERR`.
  - Client TCP connections process queries sequentially on a reused connection (RFC 7766 idle reuse) without out-of-order pipelining, and upstream TCP connections are not pooled.
  - `DNAME` relies on upstream resolvers synthesizing `CNAME` per RFC 6672 Section 3.2; answers where OPT is not the last Additional record are forwarded without caching.
  - The SOCKS5 named-relay resolver (`Lookup`) does not fall back to TCP on `TC=1` replies.
- **STUN and NTP sniffing (`src/sniff/sniff.zig`)**: Legacy RFC 3489 STUN without the magic cookie, TURN ChannelData, and NTP symmetric active mode (`mode = 1`) are intentionally not matched to avoid false positives.
