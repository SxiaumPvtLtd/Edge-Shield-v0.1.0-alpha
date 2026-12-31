#!/usr/bin/env python3
"""
SXIAUM Edge Shield (pqc-proxy) — Real PQC, Random & Malformed Packet Tester.

Pure Python stdlib (zero third-party packages). Tests a running pqc-proxy over
live TCP sockets with honest byte-for-byte verification:

  - l4      : Send/receive deterministic + random binary packets (1 B .. 256 KiB),
              half-close, concurrent burst, SHA-256 integrity, latency & MiB/s.
  - pqc     : Send real RFC 8446 TLS 1.3 wire ClientHello probes:
                * X25519MLKEM768 (0x11EC) -> expects ServerHello/HRR for 0x11EC
                * X25519-only (0x001D)    -> expects reject under --strict-pqc
                * Kyber draft (0x6399)    -> expects reject (deprecated draft)
                * Full TLS 1.3 HTTP GET   -> runs if Python OpenSSL >= 3.5
  - http    : L7 HTTP/1.1 round-trip + smuggling/malformed framing probes.
  - fuzz    : Random garbage packets, truncated/oversized TLS headers, resets,
              followed by a live liveness check proving the proxy stayed healthy.
  - metrics : Optional pre/post deltas from /healthz, /readyz, /metrics.

Quick start (L4 demo, zero certs needed):
  python build/scripts/packet_tester.py --start-echo --proxy 127.0.0.1:18080 --upstream 127.0.0.1:18081 --suite l4,fuzz
  # Or probe a running L7 TLS proxy with real 0x11EC wire ClientHello:
  python build/scripts/packet_tester.py --proxy 127.0.0.1:8443 --suite pqc,fuzz --sni localhost
  # Standalone echo upstream server:
  python build/scripts/packet_tester.py serve-echo --bind 127.0.0.1:18081
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import ipaddress
import os
import secrets
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple

TLS_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
GROUP_X25519_MLKEM768 = 0x11EC
GROUP_X25519 = 0x001D
GROUP_KYBER_DRAFT00 = 0x6399

TLS_ALERTS: Dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    49: "access_denied",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    120: "no_application_protocol",
}


def parse_host_port(raw: str) -> Tuple[str, int]:
    val = raw.strip()
    if val.startswith("["):
        if "]:" not in val:
            raise ValueError(f"Expected [ipv6]:port, got {raw!r}")
        host, port_s = val[1:].split("]:", 1)
        ipaddress.IPv6Address(host)
    else:
        if val.count(":") != 1:
            raise ValueError(f"Expected host:port, got {raw!r}")
        host, port_s = val.rsplit(":", 1)
    port = int(port_s)
    if not host or not (1 <= port <= 65535):
        raise ValueError(f"Invalid host/port: {raw!r}")
    return host, port


def is_loopback_host(host: str) -> bool:
    h = host.strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def format_host_header(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def openssl_tuple() -> Tuple[int, int, int]:
    ver = getattr(ssl, "OPENSSL_VERSION_NUMBER", 0)
    return ((ver >> 28) & 0xF, (ver >> 20) & 0xFF, (ver >> 12) & 0xFF)


# ---------------------------------------------------------------------------
# Built-in echo & minimal HTTP test upstreams
# ---------------------------------------------------------------------------

class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5.0)
        try:
            while True:
                chunk = self.request.recv(65536)
                if not chunk:
                    break
                self.request.sendall(chunk)
        except OSError:
            pass


class _SimpleHttpHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5.0)
        buf = b""
        try:
            while b"\r\n\r\n" not in buf and len(buf) < 16384:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                buf += chunk
            head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
            first = head.split("\r\n", 1)[0]
            body = f"sxiaum-echo-ok {first}\n".encode("utf-8")
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            self.request.sendall(resp)
        except OSError:
            pass


def start_background_server(host: str, port: int, kind: str) -> _ThreadedTCPServer:
    handler = _EchoHandler if kind == "echo" else _SimpleHttpHandler
    srv = _ThreadedTCPServer((host, port), handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


# ---------------------------------------------------------------------------
# Socket helpers
# ---------------------------------------------------------------------------

def tcp_connect(host: str, port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def recv_exact_eof(sock: socket.socket, max_bytes: int) -> bytes:
    out = bytearray()
    while len(out) < max_bytes:
        try:
            chunk = sock.recv(min(65536, max_bytes - len(out)))
        except socket.timeout:
            break
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


def roundtrip_echo(host: str, port: int, payload: bytes, timeout: float) -> Tuple[bytes, float]:
    t0 = time.perf_counter()
    with tcp_connect(host, port, timeout) as sock:
        sock.sendall(payload)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        got = recv_exact_eof(sock, len(payload) + 1024)
    return got, (time.perf_counter() - t0) * 1000.0


# ---------------------------------------------------------------------------
# RFC 8446 TLS 1.3 ClientHello builder & ServerHello/HRR/Alert parser
# ---------------------------------------------------------------------------

def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def build_tls13_client_hello(
    sni: str,
    groups: List[int],
    key_shares: List[Tuple[int, bytes]],
    alpn: Optional[str] = "http/1.1",
) -> bytes:
    random_bytes = secrets.token_bytes(32)
    session_id = secrets.token_bytes(32)
    ciphers = struct.pack("!HHH", 0x1301, 0x1302, 0x1303)  # AES_128/256_GCM, CHACHA20

    exts = bytearray()
    if sni:
        host_b = sni.encode("ascii")
        sni_item = struct.pack("!BH", 0, len(host_b)) + host_b
        exts += _ext(0x0000, struct.pack("!H", len(sni_item)) + sni_item)

    groups_body = b"".join(struct.pack("!H", g) for g in groups)
    exts += _ext(0x000A, struct.pack("!H", len(groups_body)) + groups_body)

    # supported_versions = TLS 1.3 (0x0304) only
    exts += _ext(0x002B, struct.pack("!BH", 2, 0x0304))

    # signature_algorithms: ML-DSA-65 (0x0905), ML-DSA-44 (0x0904), ML-DSA-87 (0x0906),
    # ECDSA P-256/P-384, RSA-PSS-SHA256, Ed25519
    sig_algs = [0x0905, 0x0904, 0x0906, 0x0403, 0x0503, 0x0804, 0x0807]
    sig_body = b"".join(struct.pack("!H", s) for s in sig_algs)
    exts += _ext(0x000D, struct.pack("!H", len(sig_body)) + sig_body)

    # psk_key_exchange_modes = psk_dhe_ke (1)
    exts += _ext(0x002D, struct.pack("!BB", 1, 1))

    if alpn:
        alpn_b = alpn.encode("ascii")
        alpn_item = struct.pack("!B", len(alpn_b)) + alpn_b
        exts += _ext(0x0010, struct.pack("!H", len(alpn_item)) + alpn_item)

    ks_entries = b"".join(
        struct.pack("!HH", grp, len(pub)) + pub for grp, pub in key_shares
    )
    exts += _ext(0x0033, struct.pack("!H", len(ks_entries)) + ks_entries)

    body = (
        struct.pack("!H", 0x0303)
        + random_bytes
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(ciphers))
        + ciphers
        + struct.pack("!BB", 1, 0)
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    handshake = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0301, len(handshake)) + handshake


def parse_tls_response(data: bytes) -> Dict[str, object]:
    if not data:
        return {"kind": "eof", "detail": "connection closed with no TLS record"}
    if len(data) < 5:
        return {"kind": "truncated", "detail": f"only {len(data)} bytes: {data.hex()}"}
    rec_type, _ver, rec_len = struct.unpack("!BHH", data[:5])
    payload = data[5 : 5 + rec_len]
    if rec_type == 21 and len(payload) >= 2:
        lvl, desc = payload[0], payload[1]
        return {
            "kind": "alert",
            "level": lvl,
            "code": desc,
            "detail": f"TLS Alert level={lvl} code={desc} ({TLS_ALERTS.get(desc, 'unknown')})",
        }
    if rec_type != 22 or len(payload) < 4:
        return {"kind": "other", "detail": f"record_type={rec_type} len={len(payload)} hex={payload[:16].hex()}"}
    hs_type = payload[0]
    hs_len = int.from_bytes(payload[1:4], "big")
    hs = payload[4 : 4 + hs_len]
    if hs_type != 2 or len(hs) < 38:
        return {"kind": "handshake", "hs_type": hs_type, "detail": f"hs_type={hs_type} len={hs_len}"}
    srv_random = hs[2:34]
    is_hrr = srv_random == TLS_HRR_RANDOM
    sid_len = hs[34]
    idx = 35 + sid_len
    if idx + 3 > len(hs):
        return {"kind": "truncated_sh", "detail": "truncated ServerHello"}
    cipher = struct.unpack("!H", hs[idx : idx + 2])[0]
    idx += 3  # cipher + compression
    selected_group: Optional[int] = None
    if idx + 2 <= len(hs):
        ext_len = struct.unpack("!H", hs[idx : idx + 2])[0]
        idx += 2
        end = min(len(hs), idx + ext_len)
        while idx + 4 <= end:
            etype, elen = struct.unpack("!HH", hs[idx : idx + 4])
            ebody = hs[idx + 4 : idx + 4 + elen]
            idx += 4 + elen
            if etype == 0x0033:
                if is_hrr and len(ebody) == 2:
                    selected_group = struct.unpack("!H", ebody)[0]
                elif not is_hrr and len(ebody) >= 4:
                    selected_group = struct.unpack("!H", ebody[:2])[0]
    return {
        "kind": "hrr" if is_hrr else "server_hello",
        "cipher": f"0x{cipher:04x}",
        "selected_group": selected_group,
        "detail": (
            f"{'HelloRetryRequest' if is_hrr else 'ServerHello'} "
            f"cipher=0x{cipher:04x} "
            f"group={f'0x{selected_group:04x}' if selected_group is not None else 'none'}"
        ),
    }


def send_tls_probe(host: str, port: int, packet: bytes, timeout: float) -> Dict[str, object]:
    with tcp_connect(host, port, timeout) as sock:
        sock.sendall(packet)
        chunks = bytearray()
        deadline = time.monotonic() + timeout
        while len(chunks) < 8192 and time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                part = sock.recv(4096)
            except socket.timeout:
                break
            except ConnectionResetError:
                return {"kind": "reset", "detail": "TCP RST"}
            if not part:
                break
            chunks.extend(part)
            if len(chunks) >= 5:
                rec_len = struct.unpack("!H", chunks[3:5])[0]
                if len(chunks) >= 5 + rec_len:
                    break
        return parse_tls_response(bytes(chunks))


# ---------------------------------------------------------------------------
# Test suites
# ---------------------------------------------------------------------------

def run_l4_suite(host: str, port: int, count: int, concurrency: int, timeout: float) -> bool:
    print(f"\n[SUITE l4] Random & boundary binary echo packets -> {host}:{port}")
    sizes = [1, 64, 1024, 16384, 65536, 262144]
    latencies: List[float] = []
    total_bytes = 0
    ok = True

    for sz in sizes:
        payload = secrets.token_bytes(sz)
        want_sha = hashlib.sha256(payload).hexdigest()
        try:
            got, ms = roundtrip_echo(host, port, payload, timeout)
            got_sha = hashlib.sha256(got).hexdigest()
            matched = got == payload
            latencies.append(ms)
            total_bytes += sz
            status = "PASS" if matched else "FAIL"
            print(
                f"  [{status}] size={sz:>7} B  recv={len(got):>7} B  "
                f"sha256={'OK' if got_sha == want_sha else 'MISMATCH'}  rtt={ms:.2f} ms"
            )
            if not matched:
                ok = False
        except OSError as exc:
            print(f"  [FAIL] size={sz:>7} B  error={exc}")
            ok = False

    def worker(_i: int) -> Tuple[bool, int, float, str]:
        sz = 128 + secrets.randbelow(8192)
        payload = secrets.token_bytes(sz)
        try:
            got, ms = roundtrip_echo(host, port, payload, timeout)
            return (got == payload, sz, ms, "" if got == payload else "payload mismatch")
        except OSError as exc:
            return (False, sz, 0.0, str(exc))

    t0 = time.perf_counter()
    passed = 0
    burst_bytes = 0
    burst_lats: List[float] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        for res_ok, sz, ms, err in pool.map(worker, range(count)):
            if res_ok:
                passed += 1
                burst_bytes += sz
                burst_lats.append(ms)
            else:
                ok = False
                print(f"  [FAIL] burst packet error: {err}")
    elapsed = max(1e-6, time.perf_counter() - t0)
    mib_s = (burst_bytes * 2.0 / (1024 * 1024)) / elapsed
    total_bytes += burst_bytes
    latencies.extend(burst_lats)
    print(
        f"  [{'PASS' if passed == count else 'FAIL'}] burst={passed}/{count} "
        f"concurrency={concurrency} data={total_bytes:,} B  "
        f"p50={percentile(latencies, 50):.2f}ms p95={percentile(latencies, 95):.2f}ms "
        f"max={max(latencies) if latencies else 0.0:.2f}ms  tput={mib_s:.2f} MiB/s (echo round-trip)"
    )
    return ok


def run_pqc_suite(host: str, port: int, sni: str, strict_pqc: bool, timeout: float) -> bool:
    print(f"\n[SUITE pqc] Real TLS 1.3 PQC wire probes -> {host}:{port} (sni={sni}, strict_pqc={strict_pqc})")
    ok = True

    # 1. X25519MLKEM768 (0x11EC) offered with empty key_share -> expects HRR selecting 0x11EC
    ch_pqc = build_tls13_client_hello(sni, [GROUP_X25519_MLKEM768], [])
    try:
        r1 = send_tls_probe(host, port, ch_pqc, timeout)
        p1_ok = r1.get("kind") in ("hrr", "server_hello") and r1.get("selected_group") == GROUP_X25519_MLKEM768
        print(f"  [{'PASS' if p1_ok else 'FAIL'}] 0x11EC (X25519MLKEM768) probe -> {r1.get('detail')}")
        if not p1_ok:
            ok = False
    except OSError as exc:
        print(f"  [FAIL] 0x11EC probe socket error: {exc}")
        ok = False

    # 2. Classical-only X25519 (0x001D) with real 32-byte key_share -> rejected if strict_pqc
    ch_classic = build_tls13_client_hello(sni, [GROUP_X25519], [(GROUP_X25519, secrets.token_bytes(32))])
    try:
        r2 = send_tls_probe(host, port, ch_classic, timeout)
        rejected = r2.get("kind") in ("alert", "eof", "reset")
        if strict_pqc:
            p2_ok = rejected
            tag = "PASS" if p2_ok else "FAIL"
            note = " (expected reject under strict PQC)"
        else:
            p2_ok = True
            tag = "INFO"
            note = " (hybrid/non-strict mode allows classical fallback)"
        print(f"  [{tag}] 0x001D (X25519-only) probe -> {r2.get('detail')}{note}")
        if not p2_ok:
            ok = False
    except OSError as exc:
        print(f"  [FAIL] 0x001D probe socket error: {exc}")
        ok = False

    # 3. Deprecated draft X25519Kyber768Draft00 (0x6399) -> must always be rejected
    ch_draft = build_tls13_client_hello(sni, [GROUP_KYBER_DRAFT00], [])
    try:
        r3 = send_tls_probe(host, port, ch_draft, timeout)
        p3_ok = r3.get("kind") in ("alert", "eof", "reset")
        print(f"  [{'PASS' if p3_ok else 'FAIL'}] 0x6399 (Kyber draft) probe -> {r3.get('detail')} (expected reject)")
        if not p3_ok:
            ok = False
    except OSError as exc:
        print(f"  [FAIL] 0x6399 probe socket error: {exc}")
        ok = False

    # 4. Full TLS 1.3 HTTP GET if local Python links OpenSSL >= 3.5 (honest skip otherwise)
    maj, min_, pat = openssl_tuple()
    if (maj, min_) >= (3, 5):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with tcp_connect(host, port, timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                    req = f"GET / HTTP/1.1\r\nHost: {format_host_header(sni, port)}\r\nConnection: close\r\n\r\n"
                    tls.sendall(req.encode("ascii"))
                    resp = recv_exact_eof(tls, 4096)
                    first_line = resp.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
                    print(f"  [PASS] Full TLS 1.3 GET ({tls.version()}, {tls.cipher()[0]}) -> {first_line}")
        except OSError as exc:
            print(f"  [FAIL] Full TLS 1.3 GET error: {exc}")
            ok = False
    else:
        print(f"  [SKIP] Full OpenSSL TLS 1.3 X25519MLKEM768 GET requires OpenSSL >= 3.5 (this Python has {ssl.OPENSSL_VERSION})")

    return ok


def run_http_suite(host: str, port: int, timeout: float) -> bool:
    print(f"\n[SUITE http] L7 plaintext HTTP/1.1 & smuggling probes -> {host}:{port}")
    ok = True
    hh = format_host_header(host, port)
    nonce = secrets.token_hex(8)

    def send_raw(raw_req: bytes) -> bytes:
        with tcp_connect(host, port, timeout) as sock:
            sock.sendall(raw_req)
            return recv_exact_eof(sock, 8192)

    try:
        good = send_raw(f"GET /?nonce={nonce} HTTP/1.1\r\nHost: {hh}\r\nConnection: close\r\n\r\n".encode("ascii"))
        status_line = good.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        g_ok = status_line.startswith("HTTP/1.1 200")
        print(f"  [{'PASS' if g_ok else 'FAIL'}] valid GET -> {status_line}")
        if not g_ok:
            ok = False
    except OSError as exc:
        print(f"  [FAIL] valid GET error: {exc}")
        ok = False

    bad_cases = [
        ("CL+TE smuggling", f"POST / HTTP/1.1\r\nHost: {hh}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
        ("conflicting Content-Length", f"POST / HTTP/1.1\r\nHost: {hh}\r\nContent-Length: 2\r\nContent-Length: 5\r\nConnection: close\r\n\r\n{{}}"),
        ("bare LF line ending", f"GET / HTTP/1.1\nHost: {hh}\nConnection: close\n\n"),
        ("bad HTTP version", f"GET / HTTP/9.9\r\nHost: {hh}\r\nConnection: close\r\n\r\n"),
        ("missing Host header", "GET / HTTP/1.1\r\nConnection: close\r\n\r\n"),
    ]
    for label, raw in bad_cases:
        try:
            resp = send_raw(raw.encode("ascii"))
            line = resp.split(b"\r\n", 1)[0].decode("latin-1", errors="replace") if resp else "(closed)"
            blocked = (not resp) or any(line.startswith(f"HTTP/1.1 {c}") for c in ("400", "403", "405", "411", "413", "415", "421", "431", "505"))
            print(f"  [{'PASS' if blocked else 'FAIL'}] {label} -> {line}")
            if not blocked:
                ok = False
        except OSError as exc:
            print(f"  [PASS] {label} -> closed/reset ({exc.__class__.__name__})")

    return ok


def run_fuzz_suite(host: str, port: int, count: int, timeout: float, check_l4_echo: bool) -> bool:
    print(f"\n[SUITE fuzz] Random garbage & malformed packet resilience -> {host}:{port} ({count} packets)")
    probes: List[bytes] = [
        b"",
        b"\x00" * 64,
        b"\x16\x03\x01\x00\x05\x01\x00",                 # truncated TLS handshake
        b"\x16\x03\x01\x7f\xff" + secrets.token_bytes(32), # oversized TLS record claim
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",             # HTTP/2 preface
        b"GET / HTTP/1.1\r\n" + (b"X-A: " + b"A" * 5000 + b"\r\n\r\n"),  # huge header
    ]
    for _ in range(count):
        sz = 1 + secrets.randbelow(4096)
        probes.append(secrets.token_bytes(sz))

    sent = 0
    for idx, pkt in enumerate(probes):
        try:
            with tcp_connect(host, port, min(timeout, 2.0)) as sock:
                if pkt:
                    sock.sendall(pkt)
                if idx % 3 == 0:
                    linger_fmt = "HH" if os.name == "nt" else "ii"
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(linger_fmt, 1, 0))
                else:
                    try:
                        sock.recv(256)
                    except OSError:
                        pass
            sent += 1
        except OSError:
            sent += 1

    # Liveness verification right after fuzzing
    try:
        if check_l4_echo:
            check_payload = b"sxiaum-post-fuzz-" + secrets.token_bytes(64)
            got, ms = roundtrip_echo(host, port, check_payload, timeout)
            alive = got == check_payload
            print(f"  [{'PASS' if alive else 'FAIL'}] sent={sent}/{len(probes)} malformed/random packets; post-fuzz echo={'OK' if alive else 'MISMATCH'} ({ms:.2f} ms)")
            return alive
        with tcp_connect(host, port, timeout):
            pass
        print(f"  [PASS] sent={sent}/{len(probes)} malformed/random packets; proxy still accepting connections")
        return True
    except OSError as exc:
        print(f"  [FAIL] post-fuzz liveness check failed: {exc}")
        return False


def fetch_metrics_snapshot(base_url: str, token: Optional[str]) -> Optional[Dict[str, str]]:
    trimmed = base_url.strip().rstrip("/")
    if not trimmed.startswith("http://"):
        raise ValueError("--metrics must start with http://")
    rest = trimmed[len("http://"):]
    host, port = parse_host_port(rest)
    headers = {"Connection": "close"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    snap: Dict[str, str] = {}
    for ep in ("/healthz", "/readyz", "/metrics"):
        conn = http.client.HTTPConnection(host, port, timeout=3.0)
        try:
            conn.request("GET", ep, headers=headers)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if ep == "/metrics" and resp.status == 200:
                for line in body.splitlines():
                    if line.startswith(("pqc_proxy_", "pqc_")) and " " in line:
                        k, v = line.split(" ", 1)
                        snap[k] = v.strip()
            else:
                snap[ep] = f"HTTP {resp.status} {body.strip()[:120]}"
        finally:
            conn.close()
    return snap


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Send & receive real PQC (0x11EC), random binary, HTTP, and malformed packets against pqc-proxy."
    )
    parser.add_argument("cmd", nargs="?", default="test", choices=("test", "serve-echo", "serve-http"))
    parser.add_argument("--bind", default="127.0.0.1:18081", help="Bind host:port for serve-echo / serve-http")
    parser.add_argument("--proxy", default="127.0.0.1:18080", help="Target pqc-proxy host:port")
    parser.add_argument("--upstream", default="", help="Optional host:port to start built-in echo/http upstream automatically")
    parser.add_argument("--start-echo", action="store_true", help="Start built-in TCP echo server on --upstream (default 127.0.0.1:18081)")
    parser.add_argument("--start-http", action="store_true", help="Start built-in HTTP 200 server on --upstream (default 127.0.0.1:18081)")
    parser.add_argument("--suite", default="l4,fuzz", help="Comma-separated suites: l4, pqc, http, fuzz, all")
    parser.add_argument("--sni", default="localhost", help="TLS SNI / Host name for pqc suite")
    parser.add_argument("--strict-pqc", action="store_true", default=True, help="Expect classical-only X25519 ClientHello to be rejected (default: true)")
    parser.add_argument("--allow-classical", action="store_true", help="Allow classical X25519 fallback in pqc suite")
    parser.add_argument("--count", type=int, default=40, help="Burst / fuzz packet count (1..2000)")
    parser.add_argument("--concurrency", type=int, default=8, help="Concurrent workers for l4 burst (1..64)")
    parser.add_argument("--timeout", type=float, default=4.0, help="Per-socket timeout seconds")
    parser.add_argument("--metrics", default="", help="Optional http://127.0.0.1:9090 control URL for before/after metric deltas")
    parser.add_argument("--metrics-token", default="", help="Optional bearer token for /metrics")
    parser.add_argument("--allow-remote", action="store_true", help="Explicitly allow non-loopback target hosts")
    args = parser.parse_args(argv)

    if args.cmd in ("serve-echo", "serve-http"):
        host, port = parse_host_port(args.bind)
        kind = "echo" if args.cmd == "serve-echo" else "http"
        srv = _ThreadedTCPServer((host, port), _EchoHandler if kind == "echo" else _SimpleHttpHandler)
        print(f"[OK] Listening ({kind}) on {host}:{port} — press Ctrl+C to stop.")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    host, port = parse_host_port(args.proxy)
    if not is_loopback_host(host) and not args.allow_remote:
        print(f"ERROR: Refusing non-loopback target '{host}' without --allow-remote.", file=sys.stderr)
        return 2

    count = max(1, min(2000, args.count))
    concurrency = max(1, min(64, args.concurrency))
    strict_pqc = not args.allow_classical

    raw_suites = [s.strip().lower() for s in args.suite.split(",") if s.strip()]
    if "all" in raw_suites:
        suites = ["l4", "pqc", "http", "fuzz"]
    else:
        valid = {"l4", "pqc", "http", "fuzz"}
        bad = [s for s in raw_suites if s not in valid]
        if bad or not raw_suites:
            print(f"ERROR: Invalid --suite entries {bad}; expected l4, pqc, http, fuzz, or all.", file=sys.stderr)
            return 2
        suites = raw_suites

    bg_srv = None
    if args.start_echo or args.start_http:
        up_raw = args.upstream or "127.0.0.1:18081"
        uh, up = parse_host_port(up_raw)
        kind = "http" if args.start_http else "echo"
        bg_srv = start_background_server(uh, up, kind)
        print(f"[OK] Built-in {kind} upstream listening on {uh}:{up}")

    before = None
    if args.metrics:
        try:
            before = fetch_metrics_snapshot(args.metrics, args.metrics_token or None)
            print(f"[METRICS BEFORE] healthz={before.get('/healthz', '--')} readyz={before.get('/readyz', '--')}")
        except Exception as exc:
            print(f"[WARN] Could not read metrics before test: {exc}")

    all_ok = True
    try:
        if "l4" in suites:
            all_ok &= run_l4_suite(host, port, count, concurrency, args.timeout)
        if "pqc" in suites:
            all_ok &= run_pqc_suite(host, port, args.sni, strict_pqc, args.timeout)
        if "http" in suites:
            all_ok &= run_http_suite(host, port, args.timeout)
        if "fuzz" in suites:
            all_ok &= run_fuzz_suite(host, port, count, args.timeout, check_l4_echo=("l4" in suites))
    finally:
        if bg_srv is not None:
            bg_srv.shutdown()
            bg_srv.server_close()

    if args.metrics and before is not None:
        try:
            after = fetch_metrics_snapshot(args.metrics, args.metrics_token or None)
            print("\n[METRICS DELTA]")
            keys = sorted({
                k for k in (set(before) | set(after))
                if not k.startswith("/")
            })
            for k in keys:
                if before.get(k) != after.get(k):
                    print(f"  {k}: {before.get(k, '0')} -> {after.get(k, '0')}")
        except Exception as exc:
            print(f"[WARN] Could not read metrics after test: {exc}")

    print(f"\n=== RESULT: {'PASS' if all_ok else 'FAIL'} ===")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
