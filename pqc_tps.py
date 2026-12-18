#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "certifi>=2024.0.0",
#     "h11>=0.14.0",
#     "h2>=4.1.0",
#     "pyopenssl>=26.0.0",
#     "rich>=13.0.0",
# ]
# ///
"""Benchmark Transactions Per Second (TPS) of a Post-Quantum Cryptography (PQC) enabled website.

Supports TLS 1.3 PQC hybrid and pure ML-KEM key exchange groups (via OpenSSL 3.5+/4.x
bundled in pyOpenSSL/cryptography), full handshake vs. keep-alive vs. TLS session
resumption modes, HTTP/1.1 and HTTP/2, multi-process worker scaling, and side-by-side
PQC vs. classical group comparisons.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import concurrent.futures
from collections import Counter
from dataclasses import asdict, dataclass, field
import getpass
import hmac
import ipaddress
import json
import math
import multiprocessing
import os
import random
import re
import shlex
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlparse
import urllib.error
import urllib.request
import zlib

import certifi
import h11
import h2.config
import h2.connection
import h2.events
import OpenSSL.SSL as ossl
from OpenSSL._util import lib as ossl_lib
from rich import box
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

# Preferred PQC-first TLS 1.3 group list (falls back to classical only if server lacks PQC)
DEFAULT_GROUPS = (
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:"
    "MLKEM768:MLKEM1024:MLKEM512:X25519:prime256v1:secp384r1"
)
PQC_ONLY_GROUPS = (
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:"
    "X448MLKEM1024:MLKEM768:MLKEM1024:MLKEM512"
)
CLASSICAL_GROUPS = "X25519:prime256v1:secp384r1:secp521r1"

_PQC_HYBRID_TOKENS = ("x25519mlkem", "secp256r1mlkem", "secp384r1mlkem", "x448mlkem", "kyber")
_PQC_PURE_TOKENS = ("mlkem", "ml-kem")
_PQC_SIG_TOKENS = ("mldsa", "ml-dsa", "slhdsa", "slh-dsa", "dilithium", "falcon", "sphincs")

DEFAULT_AGENT_PORT = 9723
DEFAULT_MAX_LATENCY_SAMPLES = 200_000
_FRAME_STRUCT = struct.Struct("!IB")
_FRAME_FLAG_ZLIB = 1
_MAX_FRAME_BYTES = 128 * 1024 * 1024


def classify_group(group: str | None) -> str:
    """Classify a negotiated TLS key-exchange / KEM group."""
    if not group:
        return "unknown"
    lowered = group.lower()
    if any(tok in lowered for tok in _PQC_HYBRID_TOKENS):
        return "pqc-hybrid"
    if any(tok in lowered for tok in _PQC_PURE_TOKENS):
        return "pqc-pure"
    return "classical"


def is_pqc_group(group: str | None) -> bool:
    """Return True if the negotiated group uses post-quantum key exchange."""
    return classify_group(group) in {"pqc-hybrid", "pqc-pure"}


def is_pqc_signature(sig_alg: str | None) -> bool:
    """Return True if the certificate signature algorithm is post-quantum."""
    if not sig_alg:
        return False
    lowered = sig_alg.lower()
    return any(tok in lowered for tok in _PQC_SIG_TOKENS)


def percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from a pre-sorted non-empty list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    k = (len(sorted_values) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_values[int(k)]
    return sorted_values[f] * (c - k) + sorted_values[c] * (k - f)


def summarize_latencies(values: list[float]) -> dict[str, float]:
    """Return summary statistics (in ms) for a list of latency samples."""
    if not values:
        return {
            "count": 0,
            "min_ms": 0.0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p90_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    s = sorted(values)
    return {
        "count": len(s),
        "min_ms": round(s[0], 3),
        "mean_ms": round(statistics.fmean(s), 3),
        "p50_ms": round(percentile(s, 50.0), 3),
        "p90_ms": round(percentile(s, 90.0), 3),
        "p95_ms": round(percentile(s, 95.0), 3),
        "p99_ms": round(percentile(s, 99.0), 3),
        "max_ms": round(s[-1], 3),
    }


@dataclass(frozen=True)
class TargetConfig:
    url: str
    scheme: str
    host: str
    port: int
    path_and_query: str
    sni: str
    host_header: str
    connect_ips: tuple[str, ...]
    method: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    mode: str  # "handshake", "keepalive", "resumption"
    http_version: str  # "1.1", "2", "auto"
    groups: str | None
    tls13_only: bool
    insecure: bool
    cacert: str | None
    timeout: float
    require_pqc: bool


@dataclass
class PreflightResult:
    tls_version: str
    cipher_name: str
    cipher_bits: int
    negotiated_group: str | None
    group_classification: str
    alpn: str
    cert_subject: str
    cert_issuer: str
    cert_sig_alg: str
    cert_sig_pqc: bool
    http_status: int
    bytes_received: int
    tcp_ms: float
    tls_ms: float
    http_ms: float
    total_ms: float
    openssl_version: str


@dataclass
class WorkerResult:
    elapsed_s: float = 0.0
    attempted: int = 0
    succeeded: int = 0
    failed: int = 0
    bytes_received: int = 0
    handshakes: int = 0
    resumed_handshakes: int = 0
    status_counts: dict[int, int] = field(default_factory=dict)
    group_counts: dict[str, int] = field(default_factory=dict)
    error_counts: dict[str, int] = field(default_factory=dict)
    total_latencies_ms: list[float] = field(default_factory=list)
    tls_latencies_ms: list[float] = field(default_factory=list)
    http_latencies_ms: list[float] = field(default_factory=list)


@dataclass
class HostSummary:
    host: str
    elapsed_s: float
    attempted: int
    succeeded: int
    failed: int
    tps: float
    handshakes: int
    handshake_tps: float
    tls_p50_ms: float
    tls_p95_ms: float
    total_p50_ms: float
    total_p99_ms: float
    error_counts: dict[str, int] = field(default_factory=dict)


@dataclass
class BigIpTmmSnapshot:
    timestamp_s: float
    avg_5s_pct: float
    max_tmm_5s_pct: float
    avg_1m_pct: float | None
    avg_5m_pct: float | None
    per_tmm_5s: dict[str, float]


@dataclass
class BigIpCpuReport:
    target: str
    tmm_count: int
    baseline_5s_pct: float
    baseline_1m_pct: float | None
    sample_count: int
    mean_5s_pct: float
    peak_5s_pct: float
    peak_single_tmm_5s_pct: float
    delta_mean_5s_pct: float
    delta_peak_5s_pct: float
    end_1m_pct: float | None
    tps_per_cpu_pct: float | None
    cpu_pct_per_1k_tps: float | None
    per_tmm_mean_5s: dict[str, float] = field(default_factory=dict)
    per_tmm_peak_5s: dict[str, float] = field(default_factory=dict)
    poll_errors: int = 0
    last_error: str | None = None
    samples: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class BenchmarkSummary:
    label: str
    groups_requested: str
    elapsed_s: float
    attempted: int
    succeeded: int
    failed: int
    tps: float
    attempted_tps: float
    throughput_mb_s: float
    bytes_received: int
    handshakes: int
    handshake_tps: float
    resumed_handshakes: int
    status_counts: dict[int, int]
    group_counts: dict[str, int]
    error_counts: dict[str, int]
    total_latency: dict[str, float]
    tls_latency: dict[str, float]
    http_latency: dict[str, float]
    hosts: list[HostSummary] = field(default_factory=list)
    bigip_cpu: BigIpCpuReport | None = None


def create_ssl_context(cfg: TargetConfig) -> ossl.Context:
    """Create and configure a pyOpenSSL Context with PQC group preferences."""
    ctx = ossl.Context(ossl.TLS_CLIENT_METHOD)

    if cfg.tls13_only:
        ctx.set_min_proto_version(ossl.TLS1_3_VERSION)
        ctx.set_max_proto_version(ossl.TLS1_3_VERSION)
    else:
        ctx.set_min_proto_version(ossl.TLS1_2_VERSION)

    if cfg.groups and cfg.groups != "default":
        rc = ossl_lib.SSL_CTX_set1_curves_list(ctx._context, cfg.groups.encode("ascii"))
        if rc != 1:
            raise ValueError(
                f"OpenSSL rejected TLS group list {cfg.groups!r}. "
                "Check group names (e.g. X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, X25519)."
            )

    if cfg.insecure:
        ctx.set_verify(ossl.VERIFY_NONE)
    else:
        ctx.set_verify(ossl.VERIFY_PEER)
        cafile = cfg.cacert or certifi.where()
        ctx.load_verify_locations(cafile=cafile)

    if cfg.http_version == "2":
        ctx.set_alpn_protos([b"h2"])
    elif cfg.http_version == "1.1":
        ctx.set_alpn_protos([b"http/1.1"])
    else:
        ctx.set_alpn_protos([b"h2", b"http/1.1"])

    if cfg.mode == "resumption":
        ctx.set_session_cache_mode(ossl.SESS_CACHE_CLIENT)
    else:
        # Disable TLS tickets and client cache so handshake mode forces full KEM handshakes.
        ctx.set_session_cache_mode(ossl.SESS_CACHE_OFF)
        ctx.set_options(ossl.OP_NO_TICKET)

    return ctx


class AsyncOpenSSLProtocol(asyncio.Protocol):
    """Asyncio Protocol driving pyOpenSSL in non-blocking Memory BIO mode."""

    def __init__(self, conn: ossl.Connection, loop: asyncio.AbstractEventLoop) -> None:
        self.conn = conn
        self.loop = loop
        self.transport: asyncio.Transport | None = None
        self.handshake_future: asyncio.Future[None] = loop.create_future()
        self._recv_buffer = bytearray()
        self._read_waiter: asyncio.Future[None] | None = None
        self._eof = False
        self._error: BaseException | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.Transport)
        self.transport = transport
        self._pump()

    def _flush_bio_out(self) -> None:
        if self.transport is None:
            return
        while True:
            try:
                out = self.conn.bio_read(65536)
                if out:
                    self.transport.write(out)
            except ossl.WantReadError:
                break

    def _notify_reader(self) -> None:
        if self._read_waiter is not None and not self._read_waiter.done():
            self._read_waiter.set_result(None)
            self._read_waiter = None

    def _fail(self, exc: BaseException) -> None:
        if self._error is None:
            self._error = exc
        if not self.handshake_future.done():
            self.handshake_future.set_exception(exc)
        if self._read_waiter is not None and not self._read_waiter.done():
            self._read_waiter.set_exception(exc)
            self._read_waiter = None
        if self.transport is not None:
            self.transport.close()

    def _pump(self) -> None:
        if self._error is not None:
            return

        if not self.handshake_future.done():
            try:
                self.conn.do_handshake()
                self._flush_bio_out()
                self.handshake_future.set_result(None)
            except (ossl.WantReadError, ossl.WantWriteError):
                self._flush_bio_out()
                return
            except BaseException as exc:
                self._flush_bio_out()
                self._fail(exc)
                return

        got_data = False
        while True:
            try:
                chunk = self.conn.recv(65536)
                if not chunk:
                    break
                self._recv_buffer.extend(chunk)
                got_data = True
            except (ossl.WantReadError, ossl.WantWriteError):
                break
            except ossl.ZeroReturnError:
                self._eof = True
                break
            except BaseException as exc:
                self._flush_bio_out()
                self._fail(exc)
                return

        self._flush_bio_out()
        if got_data or self._eof:
            self._notify_reader()

    def data_received(self, data: bytes) -> None:
        self.conn.bio_write(data)
        self._pump()

    def eof_received(self) -> bool:
        self._eof = True
        self._notify_reader()
        return False

    def connection_lost(self, exc: BaseException | None) -> None:
        self._eof = True
        if exc is not None:
            self._fail(exc)
        elif not self.handshake_future.done():
            self._fail(ConnectionResetError("Connection closed during TLS handshake"))
        else:
            self._notify_reader()

    def write_plaintext(self, data: bytes) -> None:
        """Encrypt and write plaintext bytes to the underlying transport."""
        if self._error is not None:
            raise self._error
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            try:
                n = self.conn.send(view[sent:])
                sent += n
                self._flush_bio_out()
            except (ossl.WantReadError, ossl.WantWriteError):
                before = sent
                self._flush_bio_out()
                # Prevent busy-spin if OpenSSL needs peer input before accepting more plaintext
                if before == sent and not self.conn.pending():
                    raise RuntimeError("TLS connection stalled waiting for peer data during write")

    async def read_plaintext(self) -> bytes:
        """Await and consume decrypted plaintext bytes; returns b'' on EOF."""
        while not self._recv_buffer:
            if self._error is not None:
                raise self._error
            if self._eof:
                return b""
            self._read_waiter = self.loop.create_future()
            await self._read_waiter
        data = bytes(self._recv_buffer)
        self._recv_buffer.clear()
        return data

    def close(self) -> None:
        if self.transport is not None and not self.transport.is_closing():
            self.transport.close()


def _configure_conn_hostname_verify(conn: ossl.Connection, sni: str, insecure: bool) -> None:
    """Attach SNI and OpenSSL hostname/IP verification parameters to a connection."""
    conn.set_tlsext_host_name(sni.encode("ascii"))
    if insecure:
        return
    param = ossl_lib.SSL_get0_param(conn._ssl)
    try:
        ip_obj = ipaddress.ip_address(sni)
    except ValueError:
        host_bytes = sni.encode("idna")
        if ossl_lib.X509_VERIFY_PARAM_set1_host(param, host_bytes, len(host_bytes)) != 1:
            raise ValueError(f"Failed to configure hostname verification for {sni!r}")
    else:
        packed = ip_obj.packed
        if ossl_lib.X509_VERIFY_PARAM_set1_ip(param, packed, len(packed)) != 1:
            raise ValueError(f"Failed to configure IP verification for {sni!r}")


async def open_tls_connection(
    cfg: TargetConfig,
    ctx: ossl.Context,
    ip_addr: str,
    session: ossl.Session | None = None,
) -> tuple[AsyncOpenSSLProtocol, float, float]:
    """Open a TCP+TLS connection and return (protocol, tcp_ms, tls_ms)."""
    loop = asyncio.get_running_loop()
    conn = ossl.Connection(ctx, None)
    conn.set_connect_state()
    _configure_conn_hostname_verify(conn, cfg.sni, cfg.insecure)
    if session is not None:
        conn.set_session(session)

    t0 = time.perf_counter()
    transport, proto = await loop.create_connection(
        lambda: AsyncOpenSSLProtocol(conn, loop),
        host=ip_addr,
        port=cfg.port,
    )
    t_tcp = time.perf_counter()

    try:
        await proto.handshake_future
    except BaseException:
        transport.close()
        raise
    t_tls = time.perf_counter()

    return proto, (t_tcp - t0) * 1000.0, (t_tls - t_tcp) * 1000.0


def _build_http_headers(cfg: TargetConfig, connection_close: bool) -> list[tuple[str, str]]:
    """Build normalized HTTP/1.1 headers."""
    hdrs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for k, v in cfg.headers:
        kl = k.lower()
        seen.add(kl)
        hdrs.append((k, v))
    if "host" not in seen:
        hdrs.append(("Host", cfg.host_header))
    if "user-agent" not in seen:
        hdrs.append(("User-Agent", "pqc-tps/1.0"))
    if "accept" not in seen:
        hdrs.append(("Accept", "*/*"))
    if cfg.body and "content-length" not in seen:
        hdrs.append(("Content-Length", str(len(cfg.body))))
    if connection_close and "connection" not in seen:
        hdrs.append(("Connection", "close"))
    elif not connection_close and "connection" not in seen:
        hdrs.append(("Connection", "keep-alive"))
    return hdrs


async def run_http1_transaction(
    proto: AsyncOpenSSLProtocol,
    cfg: TargetConfig,
    connection_close: bool,
) -> tuple[int, int, bool]:
    """Execute one HTTP/1.1 request/response over an established TLS connection.

    Returns (status_code, body_bytes_received, server_requested_close).
    """
    h11_conn = h11.Connection(h11.CLIENT)
    req = h11.Request(
        method=cfg.method,
        target=cfg.path_and_query,
        headers=_build_http_headers(cfg, connection_close=connection_close),
    )
    wire_out = bytearray(h11_conn.send(req))
    if cfg.body:
        wire_out.extend(h11_conn.send(h11.Data(data=cfg.body)))
    wire_out.extend(h11_conn.send(h11.EndOfMessage()))
    proto.write_plaintext(bytes(wire_out))

    status_code = 0
    bytes_received = 0
    server_close = connection_close

    while True:
        event = h11_conn.next_event()
        if event is h11.NEED_DATA:
            chunk = await proto.read_plaintext()
            if not chunk:
                h11_conn.receive_data(b"")
                if status_code == 0:
                    raise ConnectionError("Unexpected EOF before HTTP/1.1 response headers")
                break
            h11_conn.receive_data(chunk)
        elif isinstance(event, h11.Response):
            status_code = event.status_code
            for name, val in event.headers:
                if name.lower() == b"connection" and val.lower() == b"close":
                    server_close = True
        elif isinstance(event, h11.Data):
            bytes_received += len(event.data)
        elif isinstance(event, h11.EndOfMessage):
            break

    return status_code, bytes_received, server_close


class Http2Session:
    """Single-connection HTTP/2 state machine over AsyncOpenSSLProtocol."""

    def __init__(self, proto: AsyncOpenSSLProtocol) -> None:
        self.proto = proto
        self.h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        )
        self.h2_conn.initiate_connection()
        self._flush()

    def _flush(self) -> None:
        pending = self.h2_conn.data_to_send()
        if pending:
            self.proto.write_plaintext(pending)

    async def request(self, cfg: TargetConfig) -> tuple[int, int]:
        """Send one HTTP/2 request and await its complete response."""
        stream_id = self.h2_conn.get_next_available_stream_id()
        headers: list[tuple[str, str]] = [
            (":method", cfg.method),
            (":authority", cfg.host_header),
            (":scheme", cfg.scheme),
            (":path", cfg.path_and_query),
        ]
        seen = {"host", "connection"}
        for k, v in cfg.headers:
            kl = k.lower()
            if kl in seen or kl.startswith(":"):
                continue
            seen.add(kl)
            headers.append((kl, v))
        if "user-agent" not in seen:
            headers.append(("user-agent", "pqc-tps/1.0"))
        if "accept" not in seen:
            headers.append(("accept", "*/*"))
        if cfg.body and "content-length" not in seen:
            headers.append(("content-length", str(len(cfg.body))))

        self.h2_conn.send_headers(stream_id, headers, end_stream=not bool(cfg.body))
        if cfg.body:
            self.h2_conn.send_data(stream_id, cfg.body, end_stream=True)
        self._flush()

        status_code = 0
        bytes_received = 0
        done = False

        while not done:
            chunk = await self.proto.read_plaintext()
            if not chunk:
                raise ConnectionError("Unexpected EOF on HTTP/2 stream")
            events = self.h2_conn.receive_data(chunk)
            for ev in events:
                if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == stream_id:
                    for name, val in ev.headers:
                        if name == ":status":
                            status_code = int(val)
                elif isinstance(ev, h2.events.DataReceived) and ev.stream_id == stream_id:
                    bytes_received += len(ev.data)
                    self.h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id == stream_id:
                    done = True
                elif isinstance(ev, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                    raise ConnectionError(f"HTTP/2 stream/connection terminated: {ev}")
            self._flush()

        return status_code, bytes_received


def _extract_cert_info(cert: Any) -> tuple[str, str, str]:
    """Extract (subject, issuer, signature_algorithm) via cryptography X.509 API."""
    if cert is None:
        return "N/A", "N/A", "N/A"
    crypto_cert = cert.to_cryptography()
    subject = crypto_cert.subject.rfc4514_string() or "N/A"
    issuer = crypto_cert.issuer.rfc4514_string() or "N/A"
    try:
        sig_alg = crypto_cert.signature_algorithm_oid._name
    except Exception:
        sig_alg = crypto_cert.signature_algorithm_oid.dotted_string
    return subject, issuer, sig_alg


def _negotiated_alpn(conn: ossl.Connection) -> str:
    alpn = conn.get_alpn_proto_negotiated()
    return alpn.decode("ascii", errors="replace") if alpn else "http/1.1"


async def run_preflight(cfg: TargetConfig) -> PreflightResult:
    """Execute a single TLS + HTTP probe to inspect PQC negotiation and parameters."""
    ctx = create_ssl_context(cfg)
    ip_addr = cfg.connect_ips[0]

    async with asyncio.timeout(cfg.timeout):
        t0 = time.perf_counter()
        proto, tcp_ms, tls_ms = await open_tls_connection(cfg, ctx, ip_addr)
        try:
            conn = proto.conn
            tls_version = conn.get_protocol_version_name() or "unknown"
            cipher_name = conn.get_cipher_name() or "unknown"
            cipher_bits = conn.get_cipher_bits() or 0
            group = conn.get_group_name()
            alpn = _negotiated_alpn(conn)

            cert = conn.get_peer_certificate()
            cert_subject, cert_issuer, cert_sig_alg = _extract_cert_info(cert)

            t_http_start = time.perf_counter()
            if alpn == "h2":
                h2_sess = Http2Session(proto)
                status, nbytes = await h2_sess.request(cfg)
            else:
                status, nbytes, _ = await run_http1_transaction(proto, cfg, connection_close=True)
            t_end = time.perf_counter()

            return PreflightResult(
                tls_version=tls_version,
                cipher_name=cipher_name,
                cipher_bits=cipher_bits,
                negotiated_group=group,
                group_classification=classify_group(group),
                alpn=alpn,
                cert_subject=cert_subject,
                cert_issuer=cert_issuer,
                cert_sig_alg=cert_sig_alg,
                cert_sig_pqc=is_pqc_signature(cert_sig_alg),
                http_status=status,
                bytes_received=nbytes,
                tcp_ms=round(tcp_ms, 3),
                tls_ms=round(tls_ms, 3),
                http_ms=round((t_end - t_http_start) * 1000.0, 3),
                total_ms=round((t_end - t0) * 1000.0, 3),
                openssl_version=ossl.SSLeay_version(ossl.SSLEAY_VERSION).decode("ascii", errors="replace"),
            )
        finally:
            proto.close()


def _record_success(
    res: WorkerResult,
    status: int,
    nbytes: int,
    total_ms: float,
    http_ms: float,
    tls_ms: float | None,
    group: str | None,
    reused: bool,
) -> None:
    res.attempted += 1
    res.succeeded += 1
    res.bytes_received += nbytes
    res.status_counts[status] = res.status_counts.get(status, 0) + 1
    res.total_latencies_ms.append(total_ms)
    res.http_latencies_ms.append(http_ms)
    if tls_ms is not None:
        res.handshakes += 1
        res.tls_latencies_ms.append(tls_ms)
        if reused:
            res.resumed_handshakes += 1
        gname = group or ("resumed-psk" if reused else "unknown")
        res.group_counts[gname] = res.group_counts.get(gname, 0) + 1


def _record_failure(res: WorkerResult, exc: BaseException) -> None:
    res.attempted += 1
    res.failed += 1
    msg = str(exc).strip()
    label = f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__
    if len(label) > 120:
        label = label[:117] + "..."
    res.error_counts[label] = res.error_counts.get(label, 0) + 1


async def _worker_coro(
    worker_id: int,
    cfg: TargetConfig,
    concurrency: int,
    warmup_s: float,
    duration_s: float,
    max_requests: int | None,
    progress_queue: Any | None = None,
) -> WorkerResult:
    """Run concurrent async load tasks inside one worker process."""
    ctx = create_ssl_context(cfg)
    result = WorkerResult()
    start_ts = time.perf_counter()
    measure_start = start_ts + warmup_s
    end_ts = (measure_start + duration_s) if max_requests is None else float("inf")

    # Shared request budget counter when --requests is specified
    remaining = [max_requests if max_requests is not None else 0]
    warmup_done = warmup_s <= 0.0
    reported_completed = 0

    def take_budget(recording: bool) -> bool:
        if max_requests is None:
            return time.perf_counter() < end_ts
        if not recording:
            return time.perf_counter() < measure_start
        if remaining[0] <= 0:
            return False
        remaining[0] -= 1
        return True

    async def task_loop(task_idx: int) -> None:
        nonlocal reported_completed
        ip_idx = (worker_id * concurrency + task_idx) % len(cfg.connect_ips)
        ip_addr = cfg.connect_ips[ip_idx]

        persistent_proto: AsyncOpenSSLProtocol | None = None
        persistent_h2: Http2Session | None = None
        saved_session: ossl.Session | None = None

        try:
            while True:
                now = time.perf_counter()
                recording = now >= measure_start
                if not take_budget(recording):
                    break

                try:
                    async with asyncio.timeout(cfg.timeout):
                        t0 = time.perf_counter()

                        if cfg.mode == "keepalive":
                            new_conn = persistent_proto is None
                            tls_ms_val: float | None = None
                            group_val: str | None = None
                            if persistent_proto is None:
                                persistent_proto, _, tls_ms_val = await open_tls_connection(
                                    cfg, ctx, ip_addr
                                )
                                group_val = persistent_proto.conn.get_group_name()
                                alpn = _negotiated_alpn(persistent_proto.conn)
                                if cfg.require_pqc and not is_pqc_group(group_val):
                                    raise RuntimeError(
                                        f"PQC required, but server negotiated classical group {group_val!r}"
                                    )
                                if alpn == "h2":
                                    persistent_h2 = Http2Session(persistent_proto)
                                else:
                                    persistent_h2 = None

                            t_http0 = time.perf_counter()
                            if persistent_h2 is not None:
                                status, nbytes = await persistent_h2.request(cfg)
                                should_close = False
                            else:
                                status, nbytes, should_close = await run_http1_transaction(
                                    persistent_proto, cfg, connection_close=False
                                )
                            t_end = time.perf_counter()

                            if should_close:
                                persistent_proto.close()
                                persistent_proto = None
                                persistent_h2 = None

                            if recording:
                                _record_success(
                                    result,
                                    status=status,
                                    nbytes=nbytes,
                                    total_ms=(t_end - t0) * 1000.0,
                                    http_ms=(t_end - t_http0) * 1000.0,
                                    tls_ms=tls_ms_val if new_conn else None,
                                    group=group_val if new_conn else None,
                                    reused=False,
                                )

                        else:
                            # "handshake" or "resumption" mode: fresh TCP+TLS connection per request
                            session_arg = saved_session if cfg.mode == "resumption" else None
                            proto, _, tls_ms = await open_tls_connection(
                                cfg, ctx, ip_addr, session=session_arg
                            )
                            try:
                                conn = proto.conn
                                reused = bool(ossl_lib.SSL_session_reused(conn._ssl))
                                group_val = conn.get_group_name()
                                if cfg.require_pqc and not reused and not is_pqc_group(group_val):
                                    raise RuntimeError(
                                        f"PQC required, but server negotiated classical group {group_val!r}"
                                    )
                                alpn = _negotiated_alpn(conn)

                                t_http0 = time.perf_counter()
                                if alpn == "h2":
                                    h2_sess = Http2Session(proto)
                                    status, nbytes = await h2_sess.request(cfg)
                                else:
                                    status, nbytes, _ = await run_http1_transaction(
                                        proto, cfg, connection_close=True
                                    )
                                t_end = time.perf_counter()

                                if cfg.mode == "resumption":
                                    sess = conn.get_session()
                                    if sess is not None:
                                        saved_session = sess
                            finally:
                                proto.close()

                            if recording:
                                _record_success(
                                    result,
                                    status=status,
                                    nbytes=nbytes,
                                    total_ms=(t_end - t0) * 1000.0,
                                    http_ms=(t_end - t_http0) * 1000.0,
                                    tls_ms=tls_ms,
                                    group=group_val,
                                    reused=reused,
                                )

                except BaseException as exc:
                    if isinstance(exc, asyncio.CancelledError):
                        raise
                    if persistent_proto is not None:
                        persistent_proto.close()
                        persistent_proto = None
                        persistent_h2 = None
                    if recording:
                        _record_failure(result, exc)

                if progress_queue is not None and recording:
                    delta = result.attempted - reported_completed
                    if delta >= 25:
                        reported_completed = result.attempted
                        try:
                            progress_queue.put_nowait(delta)
                        except Exception:
                            pass
        finally:
            if persistent_proto is not None:
                persistent_proto.close()

    await asyncio.gather(*(task_loop(i) for i in range(concurrency)))
    result.elapsed_s = max(0.001, time.perf_counter() - measure_start)
    if progress_queue is not None and result.attempted > reported_completed:
        try:
            progress_queue.put_nowait(result.attempted - reported_completed)
        except Exception:
            pass
    return result


def _worker_entrypoint(
    worker_id: int,
    cfg: TargetConfig,
    concurrency: int,
    warmup_s: float,
    duration_s: float,
    max_requests: int | None,
    progress_queue: Any | None,
) -> WorkerResult:
    """Process pool entry point for running an async worker."""
    return asyncio.run(
        _worker_coro(
            worker_id=worker_id,
            cfg=cfg,
            concurrency=concurrency,
            warmup_s=warmup_s,
            duration_s=duration_s,
            max_requests=max_requests,
            progress_queue=progress_queue,
        )
    )


def _downsample_list(values: list[float], max_samples: int, rng: random.Random) -> list[float]:
    """Uniformly downsample a list of samples to at most max_samples entries."""
    if max_samples <= 0 or len(values) <= max_samples:
        return list(values)
    return rng.sample(values, max_samples)


def cap_worker_result(res: WorkerResult, max_samples: int) -> WorkerResult:
    """Return a WorkerResult whose latency lists are capped to max_samples."""
    if max_samples <= 0:
        return res
    rng = random.Random(42)
    return WorkerResult(
        elapsed_s=res.elapsed_s,
        attempted=res.attempted,
        succeeded=res.succeeded,
        failed=res.failed,
        bytes_received=res.bytes_received,
        handshakes=res.handshakes,
        resumed_handshakes=res.resumed_handshakes,
        status_counts=dict(res.status_counts),
        group_counts=dict(res.group_counts),
        error_counts=dict(res.error_counts),
        total_latencies_ms=_downsample_list(res.total_latencies_ms, max_samples, rng),
        tls_latencies_ms=_downsample_list(res.tls_latencies_ms, max_samples, rng),
        http_latencies_ms=_downsample_list(res.http_latencies_ms, max_samples, rng),
    )


def serialize_worker_result(res: WorkerResult, max_samples: int = 0) -> dict[str, Any]:
    """Convert WorkerResult into a JSON-serializable dictionary."""
    capped = cap_worker_result(res, max_samples)
    return {
        "elapsed_s": capped.elapsed_s,
        "attempted": capped.attempted,
        "succeeded": capped.succeeded,
        "failed": capped.failed,
        "bytes_received": capped.bytes_received,
        "handshakes": capped.handshakes,
        "resumed_handshakes": capped.resumed_handshakes,
        "status_counts": {str(k): v for k, v in capped.status_counts.items()},
        "group_counts": capped.group_counts,
        "error_counts": capped.error_counts,
        "total_latencies_ms": capped.total_latencies_ms,
        "tls_latencies_ms": capped.tls_latencies_ms,
        "http_latencies_ms": capped.http_latencies_ms,
    }


def deserialize_worker_result(data: dict[str, Any]) -> WorkerResult:
    """Reconstruct a WorkerResult from a JSON dictionary."""
    return WorkerResult(
        elapsed_s=float(data.get("elapsed_s", 0.0)),
        attempted=int(data.get("attempted", 0)),
        succeeded=int(data.get("succeeded", 0)),
        failed=int(data.get("failed", 0)),
        bytes_received=int(data.get("bytes_received", 0)),
        handshakes=int(data.get("handshakes", 0)),
        resumed_handshakes=int(data.get("resumed_handshakes", 0)),
        status_counts={int(k): int(v) for k, v in data.get("status_counts", {}).items()},
        group_counts={str(k): int(v) for k, v in data.get("group_counts", {}).items()},
        error_counts={str(k): int(v) for k, v in data.get("error_counts", {}).items()},
        total_latencies_ms=[float(x) for x in data.get("total_latencies_ms", [])],
        tls_latencies_ms=[float(x) for x in data.get("tls_latencies_ms", [])],
        http_latencies_ms=[float(x) for x in data.get("http_latencies_ms", [])],
    )


def serialize_target_config(
    cfg: TargetConfig,
    keep_connect_ips: bool = False,
    cacert_pem: str | None = None,
) -> dict[str, Any]:
    """Serialize TargetConfig for remote agent execution."""
    return {
        "url": cfg.url,
        "scheme": cfg.scheme,
        "host": cfg.host,
        "port": cfg.port,
        "path_and_query": cfg.path_and_query,
        "sni": cfg.sni,
        "host_header": cfg.host_header,
        "connect_ips": list(cfg.connect_ips) if keep_connect_ips else [],
        "method": cfg.method,
        "headers": [list(h) for h in cfg.headers],
        "body_b64": base64.b64encode(cfg.body).decode("ascii"),
        "mode": cfg.mode,
        "http_version": cfg.http_version,
        "groups": cfg.groups,
        "tls13_only": cfg.tls13_only,
        "insecure": cfg.insecure,
        "cacert_pem": cacert_pem,
        "timeout": cfg.timeout,
        "require_pqc": cfg.require_pqc,
    }


def deserialize_target_config(
    data: dict[str, Any],
    cacert_path: str | None = None,
) -> TargetConfig:
    """Reconstruct TargetConfig on a remote agent, resolving host locally if needed."""
    raw_ips = tuple(str(x) for x in data.get("connect_ips", []))
    host = str(data["host"])
    port = int(data["port"])
    connect_ips = raw_ips if raw_ips else resolve_target_ips(host, port, None)
    return TargetConfig(
        url=str(data["url"]),
        scheme=str(data["scheme"]),
        host=host,
        port=port,
        path_and_query=str(data["path_and_query"]),
        sni=str(data["sni"]),
        host_header=str(data["host_header"]),
        connect_ips=connect_ips,
        method=str(data["method"]),
        headers=tuple((str(k), str(v)) for k, v in data.get("headers", [])),
        body=base64.b64decode(data.get("body_b64", "")),
        mode=str(data["mode"]),
        http_version=str(data["http_version"]),
        groups=data.get("groups"),
        tls13_only=bool(data["tls13_only"]),
        insecure=bool(data["insecure"]),
        cacert=cacert_path,
        timeout=float(data["timeout"]),
        require_pqc=bool(data["require_pqc"]),
    )


def merge_worker_results(results: list[WorkerResult]) -> WorkerResult:
    """Aggregate WorkerResult metrics across workers or hosts, preserving unbiased percentiles."""
    merged = WorkerResult()
    status_counter: Counter[int] = Counter()
    group_counter: Counter[str] = Counter()
    error_counter: Counter[str] = Counter()

    # Determine minimum sampling rate per latency type so capped hosts don't skew global percentiles.
    total_rates = [
        len(r.total_latencies_ms) / r.succeeded
        for r in results
        if r.succeeded > 0 and r.total_latencies_ms
    ]
    tls_rates = [
        len(r.tls_latencies_ms) / r.handshakes
        for r in results
        if r.handshakes > 0 and r.tls_latencies_ms
    ]
    http_rates = [
        len(r.http_latencies_ms) / r.succeeded
        for r in results
        if r.succeeded > 0 and r.http_latencies_ms
    ]
    min_total_rate = min(total_rates, default=1.0)
    min_tls_rate = min(tls_rates, default=1.0)
    min_http_rate = min(http_rates, default=1.0)
    rng = random.Random(42)

    for r in results:
        merged.attempted += r.attempted
        merged.succeeded += r.succeeded
        merged.failed += r.failed
        merged.bytes_received += r.bytes_received
        merged.handshakes += r.handshakes
        merged.resumed_handshakes += r.resumed_handshakes
        status_counter.update(r.status_counts)
        group_counter.update(r.group_counts)
        error_counter.update(r.error_counts)

        if min_total_rate < 0.9999 and r.succeeded > 0 and r.total_latencies_ms:
            target_n = max(1, round(r.succeeded * min_total_rate))
            merged.total_latencies_ms.extend(_downsample_list(r.total_latencies_ms, target_n, rng))
        else:
            merged.total_latencies_ms.extend(r.total_latencies_ms)

        if min_tls_rate < 0.9999 and r.handshakes > 0 and r.tls_latencies_ms:
            target_n = max(1, round(r.handshakes * min_tls_rate))
            merged.tls_latencies_ms.extend(_downsample_list(r.tls_latencies_ms, target_n, rng))
        else:
            merged.tls_latencies_ms.extend(r.tls_latencies_ms)

        if min_http_rate < 0.9999 and r.succeeded > 0 and r.http_latencies_ms:
            target_n = max(1, round(r.succeeded * min_http_rate))
            merged.http_latencies_ms.extend(_downsample_list(r.http_latencies_ms, target_n, rng))
        else:
            merged.http_latencies_ms.extend(r.http_latencies_ms)

    merged.elapsed_s = max((r.elapsed_s for r in results), default=0.0)
    merged.status_counts = dict(status_counter)
    merged.group_counts = dict(group_counter)
    merged.error_counts = dict(error_counter)
    return merged


def build_summary(
    label: str,
    groups_requested: str,
    worker_results: list[WorkerResult],
    fallback_elapsed_s: float,
    hosts: list[HostSummary] | None = None,
) -> BenchmarkSummary:
    """Compute a BenchmarkSummary from a list of WorkerResult objects."""
    merged = merge_worker_results(worker_results)
    elapsed_s = max(merged.elapsed_s if merged.elapsed_s > 0 else fallback_elapsed_s, 0.001)
    return BenchmarkSummary(
        label=label,
        groups_requested=groups_requested,
        elapsed_s=round(elapsed_s, 3),
        attempted=merged.attempted,
        succeeded=merged.succeeded,
        failed=merged.failed,
        tps=round(merged.succeeded / elapsed_s, 2),
        attempted_tps=round(merged.attempted / elapsed_s, 2),
        throughput_mb_s=round((merged.bytes_received / (1024 * 1024)) / elapsed_s, 3),
        bytes_received=merged.bytes_received,
        handshakes=merged.handshakes,
        handshake_tps=round(merged.handshakes / elapsed_s, 2),
        resumed_handshakes=merged.resumed_handshakes,
        status_counts=merged.status_counts,
        group_counts=merged.group_counts,
        error_counts=merged.error_counts,
        total_latency=summarize_latencies(merged.total_latencies_ms),
        tls_latency=summarize_latencies(merged.tls_latencies_ms),
        http_latency=summarize_latencies(merged.http_latencies_ms),
        hosts=hosts or [],
    )


def summarize_host_result(host_label: str, res: WorkerResult) -> HostSummary:
    """Summarize a single host's WorkerResult for per-host cluster breakdowns."""
    elapsed_s = max(res.elapsed_s, 0.001)
    total_stats = summarize_latencies(res.total_latencies_ms)
    tls_stats = summarize_latencies(res.tls_latencies_ms)
    return HostSummary(
        host=host_label,
        elapsed_s=round(elapsed_s, 3),
        attempted=res.attempted,
        succeeded=res.succeeded,
        failed=res.failed,
        tps=round(res.succeeded / elapsed_s, 2),
        handshakes=res.handshakes,
        handshake_tps=round(res.handshakes / elapsed_s, 2),
        tls_p50_ms=tls_stats["p50_ms"],
        tls_p95_ms=tls_stats["p95_ms"],
        total_p50_ms=total_stats["p50_ms"],
        total_p99_ms=total_stats["p99_ms"],
        error_counts=dict(res.error_counts),
    )


def run_local_workers(
    cfg: TargetConfig,
    concurrency: int,
    workers: int,
    warmup_s: float,
    duration_s: float,
    max_requests: int | None,
    on_progress: Any | None = None,
) -> tuple[WorkerResult, float]:
    """Execute local async/multi-process workers and return (merged WorkerResult, wall elapsed_s)."""
    per_worker_reqs: list[int | None] = [None] * workers
    if max_requests is not None:
        base, rem = divmod(max_requests, workers)
        per_worker_reqs = [base + (1 if i < rem else 0) for i in range(workers)]

    mp_ctx = multiprocessing.get_context("spawn")

    if on_progress is None:
        t_start = time.perf_counter()
        if workers == 1:
            res = [
                asyncio.run(
                    _worker_coro(
                        0, cfg, concurrency, warmup_s, duration_s, per_worker_reqs[0], None
                    )
                )
            ]
        else:
            with concurrent.futures.ProcessPoolExecutor(
                max_workers=workers, mp_context=mp_ctx
            ) as pool:
                futs = [
                    pool.submit(
                        _worker_entrypoint,
                        i,
                        cfg,
                        concurrency,
                        warmup_s,
                        duration_s,
                        per_worker_reqs[i],
                        None,
                    )
                    for i in range(workers)
                ]
                res = [f.result() for f in futs]
        elapsed = max(0.001, time.perf_counter() - t_start - warmup_s)
        return merge_worker_results(res), elapsed

    if workers == 1:
        t_start = time.perf_counter()

        async def _single_runner() -> WorkerResult:
            q: asyncio.Queue[int] = asyncio.Queue()
            worker_task = asyncio.create_task(
                _worker_coro(0, cfg, concurrency, warmup_s, duration_s, per_worker_reqs[0], q)
            )
            done_reqs = 0
            while not worker_task.done():
                delta = 0
                while not q.empty():
                    delta += q.get_nowait()
                done_reqs += delta
                on_progress(delta, done_reqs, max(0.0, time.perf_counter() - (t_start + warmup_s)))
                await asyncio.sleep(0.1)
            delta = 0
            while not q.empty():
                delta += q.get_nowait()
            done_reqs += delta
            if delta > 0:
                on_progress(delta, done_reqs, max(0.0, time.perf_counter() - (t_start + warmup_s)))
            return await worker_task

        res = [asyncio.run(_single_runner())]
        elapsed = max(0.001, time.perf_counter() - t_start - warmup_s)
        return merge_worker_results(res), elapsed

    with mp_ctx.Manager() as manager:
        mq = manager.Queue()
        t_start = time.perf_counter()
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=workers, mp_context=mp_ctx
        ) as pool:
            futs = [
                pool.submit(
                    _worker_entrypoint,
                    i,
                    cfg,
                    concurrency,
                    warmup_s,
                    duration_s,
                    per_worker_reqs[i],
                    mq,
                )
                for i in range(workers)
            ]
            done_reqs = 0
            while not all(f.done() for f in futs):
                delta = 0
                while not mq.empty():
                    delta += mq.get_nowait()
                done_reqs += delta
                on_progress(delta, done_reqs, max(0.0, time.perf_counter() - (t_start + warmup_s)))
                time.sleep(0.1)
            delta = 0
            while not mq.empty():
                delta += mq.get_nowait()
            done_reqs += delta
            if delta > 0:
                on_progress(delta, done_reqs, max(0.0, time.perf_counter() - (t_start + warmup_s)))
            res = [f.result() for f in futs]
        elapsed = max(0.001, time.perf_counter() - t_start - warmup_s)
        return merge_worker_results(res), elapsed


def run_benchmark(
    label: str,
    cfg: TargetConfig,
    concurrency: int,
    workers: int,
    warmup_s: float,
    duration_s: float,
    max_requests: int | None,
    console: Console | None,
    bigip_monitor: BigIpCpuMonitor | None = None,
) -> BenchmarkSummary:
    """Execute one benchmark run locally across workers and compute summary metrics."""
    if console is None:
        merged, elapsed = run_local_workers(
            cfg, concurrency, workers, warmup_s, duration_s, max_requests, on_progress=None
        )
        return build_summary(label, cfg.groups or "default", [merged], elapsed)

    total_goal = max_requests if max_requests is not None else duration_s
    unit_desc = "reqs" if max_requests is not None else "s"
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("• {task.fields[stats]}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(
            f"Benchmarking {label}",
            total=total_goal,
            stats="warming up..." if warmup_s > 0 else "running...",
        )
        t_start = time.perf_counter()

        def _cpu_suffix() -> str:
            if bigip_monitor is None:
                return ""
            val = bigip_monitor.latest_5s_pct()
            return f" • TMM {val:.1f}%" if val is not None else ""

        def _on_prog(_delta: int, done_reqs: int, _elapsed_meas: float) -> None:
            now = time.perf_counter()
            elapsed_meas = max(0.0, now - (t_start + warmup_s))
            if now < t_start + warmup_s:
                progress.update(task, completed=0, stats="warming up...")
            elif max_requests is not None:
                tps_est = done_reqs / elapsed_meas if elapsed_meas > 0 else 0.0
                progress.update(
                    task,
                    completed=min(done_reqs, max_requests),
                    stats=f"{done_reqs}/{max_requests} reqs ({tps_est:,.1f} TPS){_cpu_suffix()}",
                )
            else:
                tps_est = done_reqs / elapsed_meas if elapsed_meas > 0 else 0.0
                progress.update(
                    task,
                    completed=min(elapsed_meas, duration_s),
                    stats=f"{elapsed_meas:.1f}/{duration_s:.1f}{unit_desc} • {done_reqs:,} tx ({tps_est:,.1f} TPS){_cpu_suffix()}",
                )

        merged, elapsed = run_local_workers(
            cfg, concurrency, workers, warmup_s, duration_s, max_requests, on_progress=_on_prog
        )

    return build_summary(label, cfg.groups or "default", [merged], elapsed)


async def send_frame(
    writer: asyncio.StreamWriter,
    payload: dict[str, Any],
    compress: bool = False,
) -> None:
    """Write a length-prefixed JSON frame over an asyncio StreamWriter."""
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    flags = 0
    if compress:
        raw = zlib.compress(raw, level=3)
        flags |= _FRAME_FLAG_ZLIB
    if len(raw) > _MAX_FRAME_BYTES:
        raise ValueError(f"Frame size {len(raw)} exceeds maximum {_MAX_FRAME_BYTES}")
    writer.write(_FRAME_STRUCT.pack(len(raw), flags) + raw)
    await writer.drain()


async def recv_frame(reader: asyncio.StreamReader) -> dict[str, Any] | None:
    """Read a length-prefixed JSON frame from an asyncio StreamReader; None on clean EOF."""
    try:
        hdr = await reader.readexactly(_FRAME_STRUCT.size)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise ConnectionError("Truncated frame header from peer") from exc
    length, flags = _FRAME_STRUCT.unpack(hdr)
    if length > _MAX_FRAME_BYTES:
        raise ValueError(f"Incoming frame size {length} exceeds maximum {_MAX_FRAME_BYTES}")
    raw = await reader.readexactly(length)
    if flags & _FRAME_FLAG_ZLIB:
        raw = zlib.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def parse_listen_addr(listen: str) -> tuple[str, int]:
    """Parse 'host:port' or ':port' into (host, port)."""
    if ":" not in listen:
        return listen, DEFAULT_AGENT_PORT
    host, port_str = listen.rsplit(":", 1)
    return (host or "0.0.0.0"), int(port_str)


def parse_agent_endpoints(agents_arg: str) -> list[tuple[str, int, str]]:
    """Parse comma-separated 'host[:port]' into [(host, port, label), ...]."""
    endpoints: list[tuple[str, int, str]] = []
    for raw in agents_arg.split(","):
        item = raw.strip()
        if not item:
            continue
        if item.startswith("[") and "]" in item:
            # IPv6 literal [::1]:9723
            host_part, rest = item[1:].split("]", 1)
            port = int(rest[1:]) if rest.startswith(":") else DEFAULT_AGENT_PORT
            endpoints.append((host_part, port, item))
        elif item.count(":") == 1:
            host_part, port_str = item.split(":", 1)
            endpoints.append((host_part, int(port_str), item))
        else:
            endpoints.append((item, DEFAULT_AGENT_PORT, f"{item}:{DEFAULT_AGENT_PORT}"))
    return endpoints


async def _handle_agent_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    auth_token: str | None,
    default_workers: int,
    console: Console,
) -> None:
    """Handle one coordinator TCP session on a worker agent."""
    peer = writer.get_extra_info("peername")
    loop = asyncio.get_running_loop()
    try:
        auth_msg = await recv_frame(reader)
        if auth_msg is None or auth_msg.get("type") != "auth":
            await send_frame(writer, {"type": "error", "message": "Expected auth handshake"})
            return
        if auth_token is not None:
            supplied = str(auth_msg.get("token") or "")
            if not hmac.compare_digest(supplied, auth_token):
                await send_frame(writer, {"type": "error", "message": "Invalid auth token"})
                return
        await send_frame(
            writer,
            {
                "type": "auth_ok",
                "hostname": socket.gethostname(),
                "cpu_count": os.cpu_count() or 1,
                "openssl": ossl.SSLeay_version(ossl.SSLEAY_VERSION).decode("ascii", errors="replace"),
            },
        )

        while True:
            msg = await recv_frame(reader)
            if msg is None:
                break
            mtype = msg.get("type")

            if mtype == "ping":
                await send_frame(
                    writer,
                    {
                        "type": "pong",
                        "hostname": socket.gethostname(),
                        "cpu_count": os.cpu_count() or 1,
                    },
                )
                continue

            if mtype == "preflight":
                tmp_ca: str | None = None
                try:
                    cacert_pem = msg["cfg"].get("cacert_pem")
                    if cacert_pem:
                        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                            tf.write(cacert_pem)
                            tmp_ca = tf.name
                    cfg = deserialize_target_config(msg["cfg"], cacert_path=tmp_ca)
                    pre = await run_preflight(cfg)
                    await send_frame(writer, {"type": "preflight_result", "preflight": asdict(pre)})
                except Exception as exc:
                    await send_frame(writer, {"type": "error", "message": f"Preflight failed: {exc}"})
                finally:
                    if tmp_ca and os.path.exists(tmp_ca):
                        os.unlink(tmp_ca)
                continue

            if mtype == "run":
                tmp_ca = None
                try:
                    cacert_pem = msg["cfg"].get("cacert_pem")
                    if cacert_pem:
                        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                            tf.write(cacert_pem)
                            tmp_ca = tf.name
                    cfg = deserialize_target_config(msg["cfg"], cacert_path=tmp_ca)
                    concurrency = int(msg["concurrency"])
                    workers = int(msg.get("workers") or default_workers)
                    warmup_s = float(msg["warmup_s"])
                    duration_s = float(msg["duration_s"])
                    max_requests = msg.get("max_requests")
                    if max_requests is not None:
                        max_requests = int(max_requests)
                    max_samples = int(msg.get("max_latency_samples", DEFAULT_MAX_LATENCY_SAMPLES))
                    start_in_s = float(msg.get("start_in_s", 0.0))

                    console.print(
                        f"[cyan][agent][/] Job from {peer}: {cfg.url} "
                        f"mode={cfg.mode} groups={cfg.groups} w={workers} c={concurrency}"
                    )
                    if start_in_s > 0:
                        await asyncio.sleep(start_in_s)

                    last_prog_ts = [0.0]

                    def _on_prog(delta: int, _done: int, _el: float) -> None:
                        if delta <= 0:
                            return
                        now = time.perf_counter()
                        if now - last_prog_ts[0] < 0.2:
                            return
                        last_prog_ts[0] = now
                        asyncio.run_coroutine_threadsafe(
                            send_frame(writer, {"type": "progress", "delta": delta}),
                            loop,
                        )

                    # Run blocking multiprocessing/asyncio worker pool in an executor thread.
                    merged, _ = await loop.run_in_executor(
                        None,
                        run_local_workers,
                        cfg,
                        concurrency,
                        workers,
                        warmup_s,
                        duration_s,
                        max_requests,
                        _on_prog,
                    )
                    await send_frame(
                        writer,
                        {
                            "type": "result",
                            "hostname": socket.gethostname(),
                            "worker_result": serialize_worker_result(merged, max_samples=max_samples),
                        },
                        compress=True,
                    )
                    console.print(
                        f"[green][agent][/] Done: {merged.succeeded:,} ok / {merged.failed:,} err "
                        f"in {merged.elapsed_s:.2f}s ({merged.succeeded / max(merged.elapsed_s, 0.001):,.1f} TPS)"
                    )
                except Exception as exc:
                    await send_frame(writer, {"type": "error", "message": str(exc)})
                finally:
                    if tmp_ca and os.path.exists(tmp_ca):
                        os.unlink(tmp_ca)
                continue

            await send_frame(writer, {"type": "error", "message": f"Unknown message type: {mtype}"})
    except Exception as exc:
        console.print(f"[yellow][agent][/] Session {peer} ended: {exc}")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def run_agent_server(
    listen: str,
    auth_token: str | None,
    default_workers: int,
    console: Console,
) -> int:
    """Start the PQC-TPS remote worker agent TCP server."""
    host, port = parse_listen_addr(listen)
    server = await asyncio.start_server(
        lambda r, w: _handle_agent_client(r, w, auth_token, default_workers, console),
        host=host,
        port=port,
    )
    openssl_ver = ossl.SSLeay_version(ossl.SSLEAY_VERSION).decode("ascii", errors="replace")
    console.print(
        Panel(
            f"[bold green]Listening on {host}:{port}[/]\n"
            f"Hostname: {socket.gethostname()}  •  CPUs: {os.cpu_count() or 1}\n"
            f"OpenSSL: {openssl_ver}\n"
            f"Auth Token: {'enabled' if auth_token else 'disabled (use --auth-token or PQC_TPS_AUTH_TOKEN to protect)'}",
            title="[bold]PQC-TPS Worker Agent[/]",
            border_style="green",
        )
    )
    async with server:
        await server.serve_forever()
    return 0


class AgentClient:
    """Persistent coordinator connection to a remote PQC-TPS agent."""

    def __init__(self, host: str, port: int, label: str, auth_token: str | None) -> None:
        self.host = host
        self.port = port
        self.label = label
        self.auth_token = auth_token
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.remote_hostname: str = label
        self.cpu_count: int = 1

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        await send_frame(self.writer, {"type": "auth", "token": self.auth_token or ""})
        resp = await recv_frame(self.reader)
        if resp is None or resp.get("type") != "auth_ok":
            msg = resp.get("message") if resp else "Connection closed"
            raise RuntimeError(f"Agent {self.label} auth failed: {msg}")
        self.remote_hostname = str(resp.get("hostname") or self.label)
        self.cpu_count = int(resp.get("cpu_count") or 1)

    async def preflight(self, cfg_dict: dict[str, Any]) -> PreflightResult:
        assert self.reader is not None and self.writer is not None
        await send_frame(self.writer, {"type": "preflight", "cfg": cfg_dict})
        resp = await recv_frame(self.reader)
        if resp is None:
            raise RuntimeError(f"Agent {self.label} disconnected during preflight")
        if resp.get("type") == "error":
            raise RuntimeError(f"Agent {self.label}: {resp.get('message')}")
        return PreflightResult(**resp["preflight"])

    async def run_job(
        self,
        job_payload: dict[str, Any],
        progress_cb: Any | None = None,
    ) -> tuple[str, WorkerResult]:
        assert self.reader is not None and self.writer is not None
        await send_frame(self.writer, job_payload)
        while True:
            msg = await recv_frame(self.reader)
            if msg is None:
                raise RuntimeError(f"Agent {self.label} disconnected mid-benchmark")
            mtype = msg.get("type")
            if mtype == "progress":
                if progress_cb is not None:
                    progress_cb(int(msg.get("delta", 0)))
            elif mtype == "result":
                host_tag = f"{self.label} ({msg.get('hostname', self.remote_hostname)})"
                return host_tag, deserialize_worker_result(msg["worker_result"])
            elif mtype == "error":
                raise RuntimeError(f"Agent {self.label} failed: {msg.get('message')}")

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                pass


def _split_requests_across_hosts(max_requests: int | None, host_count: int) -> list[int | None]:
    if max_requests is None:
        return [None] * host_count
    base, rem = divmod(max_requests, host_count)
    return [base + (1 if i < rem else 0) for i in range(host_count)]


async def run_distributed_agents_pass(
    label: str,
    clients: list[AgentClient],
    cfg: TargetConfig,
    keep_connect_ips: bool,
    cacert_pem: str | None,
    include_local: bool,
    concurrency: int,
    workers: int,
    warmup_s: float,
    duration_s: float,
    max_requests: int | None,
    max_samples: int,
    console: Console | None,
    bigip_monitor: BigIpCpuMonitor | None = None,
) -> BenchmarkSummary:
    """Dispatch a synchronized benchmark pass across connected agents (and optional local host)."""
    host_count = len(clients) + (1 if include_local else 0)
    per_host_reqs = _split_requests_across_hosts(max_requests, host_count)
    cfg_dict = serialize_target_config(cfg, keep_connect_ips=keep_connect_ips, cacert_pem=cacert_pem)
    start_delay_s = 0.25 if host_count > 1 else 0.0

    done_counter = [0]
    t_start = time.perf_counter()

    async def _run_all(progress_update: Any | None) -> list[tuple[str, WorkerResult]]:
        def _prog_cb(delta: int) -> None:
            done_counter[0] += delta
            if progress_update is not None:
                progress_update(done_counter[0])

        tasks = []
        for idx, client in enumerate(clients):
            payload = {
                "type": "run",
                "cfg": cfg_dict,
                "concurrency": concurrency,
                "workers": workers,
                "warmup_s": warmup_s,
                "duration_s": duration_s,
                "max_requests": per_host_reqs[idx],
                "max_latency_samples": max_samples,
                "start_in_s": start_delay_s,
            }
            tasks.append(client.run_job(payload, progress_cb=_prog_cb))

        if include_local:
            local_reqs = per_host_reqs[-1]

            async def _run_local() -> tuple[str, WorkerResult]:
                if start_delay_s > 0:
                    await asyncio.sleep(start_delay_s)
                loop = asyncio.get_running_loop()

                def _local_prog(delta: int, _d: int, _el: float) -> None:
                    if delta > 0:
                        loop.call_soon_threadsafe(_prog_cb, delta)

                local_cfg = cfg
                if not local_cfg.connect_ips:
                    local_cfg = TargetConfig(
                        **{**asdict(cfg), "connect_ips": resolve_target_ips(cfg.host, cfg.port, None)}
                    )
                res, _ = await loop.run_in_executor(
                    None,
                    run_local_workers,
                    local_cfg,
                    concurrency,
                    workers,
                    warmup_s,
                    duration_s,
                    local_reqs,
                    _local_prog,
                )
                return f"local ({socket.gethostname()})", cap_worker_result(res, max_samples)

            tasks.append(_run_local())

        return await asyncio.gather(*tasks)

    if console is None:
        host_pairs = await _run_all(None)
        fallback_elapsed = max(0.001, time.perf_counter() - t_start - start_delay_s - warmup_s)
    else:
        total_goal = max_requests if max_requests is not None else duration_s
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TextColumn("• {task.fields[stats]}"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:
            task_id = progress.add_task(
                f"Cluster {label} ({host_count} hosts)",
                total=total_goal,
                stats="warming up..." if warmup_s > 0 else "starting agents...",
            )
            stop_ticker = asyncio.Event()

            def _cpu_suffix() -> str:
                if bigip_monitor is None:
                    return ""
                val = bigip_monitor.latest_5s_pct()
                return f" • TMM {val:.1f}%" if val is not None else ""

            def _refresh(done_reqs: int) -> None:
                now = time.perf_counter()
                meas_start = t_start + start_delay_s + warmup_s
                elapsed_meas = max(0.0, now - meas_start)
                if now < meas_start:
                    progress.update(task_id, completed=0, stats="warming up...")
                elif max_requests is not None:
                    tps_est = done_reqs / elapsed_meas if elapsed_meas > 0 else 0.0
                    progress.update(
                        task_id,
                        completed=min(done_reqs, max_requests),
                        stats=f"{done_reqs}/{max_requests} reqs ({tps_est:,.1f} TPS){_cpu_suffix()}",
                    )
                else:
                    tps_est = done_reqs / elapsed_meas if elapsed_meas > 0 else 0.0
                    progress.update(
                        task_id,
                        completed=min(elapsed_meas, duration_s),
                        stats=f"{elapsed_meas:.1f}/{duration_s:.1f}s • {done_reqs:,} tx ({tps_est:,.1f} TPS){_cpu_suffix()}",
                    )

            async def _ticker() -> None:
                while not stop_ticker.is_set():
                    _refresh(done_counter[0])
                    await asyncio.sleep(0.15)

            ticker_task = asyncio.create_task(_ticker())
            try:
                host_pairs = await _run_all(_refresh)
            finally:
                stop_ticker.set()
                await ticker_task
            fallback_elapsed = max(0.001, time.perf_counter() - t_start - start_delay_s - warmup_s)

    host_summaries = [summarize_host_result(h_name, w_res) for h_name, w_res in host_pairs]
    worker_results = [w_res for _, w_res in host_pairs]
    return build_summary(label, cfg.groups or "default", worker_results, fallback_elapsed, hosts=host_summaries)


async def _run_ssh_command(target: str, remote_cmd: str) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        "ssh",
        "-o",
        "BatchMode=yes",
        target,
        remote_cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out_b, err_b = await proc.communicate()
    return proc.returncode or 0, out_b.decode("utf-8", errors="replace"), err_b.decode("utf-8", errors="replace")


async def sync_ssh_hosts(
    ssh_hosts: list[str],
    remote_dir: str,
    console: Console | None,
) -> None:
    """Copy pqc_tps.py and pqc_tps.py.lock to each SSH host."""
    script_path = os.path.abspath(__file__)
    lock_path = f"{script_path}.lock"
    files_to_copy = [script_path] + ([lock_path] if os.path.exists(lock_path) else [])

    async def _sync_one(host: str) -> None:
        rc, _, err = await _run_ssh_command(host, f"mkdir -p {shlex.quote(remote_dir)}")
        if rc != 0:
            raise RuntimeError(f"ssh mkdir failed on {host}: {err.strip()}")
        proc = await asyncio.create_subprocess_exec(
            "scp",
            "-q",
            *files_to_copy,
            f"{host}:{remote_dir}/",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, scp_err = await proc.communicate()
        if proc.returncode != 0:
            raise RuntimeError(f"scp failed to {host}: {scp_err.decode(errors='replace').strip()}")

    if console:
        console.print(f"[cyan]Syncing script to {len(ssh_hosts)} SSH host(s) ({remote_dir})...[/]")
    await asyncio.gather(*(_sync_one(h) for h in ssh_hosts))


def _build_remote_ssh_args(
    cfg: TargetConfig,
    concurrency: int,
    workers: int,
    warmup_s: float,
    duration_s: float,
    max_requests: int | None,
    max_samples: int,
    preflight_only: bool = False,
) -> list[str]:
    args: list[str] = [
        cfg.url,
        "-c",
        str(concurrency),
        "-w",
        str(workers),
        "-d",
        str(duration_s),
        "--warmup",
        str(warmup_s),
        "-m",
        cfg.mode,
        "--http-version",
        cfg.http_version,
        "-X",
        cfg.method,
        "--timeout",
        str(cfg.timeout),
        "--max-latency-samples",
        str(max_samples),
    ]
    if cfg.groups:
        args.extend(["--groups", cfg.groups])
    if cfg.tls13_only:
        args.append("--tls13-only")
    if cfg.require_pqc:
        args.append("--require-pqc")
    if cfg.insecure:
        args.append("-k")
    if cfg.cacert:
        args.extend(["--cacert", cfg.cacert])
    if cfg.sni and cfg.sni != cfg.host:
        args.extend(["--sni", cfg.sni])
    if cfg.connect_ips:
        args.extend(["--target-ip", cfg.connect_ips[0]])
    for k, v in cfg.headers:
        args.extend(["-H", f"{k}: {v}"])
    if cfg.body:
        args.extend(["--body-b64", base64.b64encode(cfg.body).decode("ascii")])
    if max_requests is not None:
        args.extend(["-n", str(max_requests)])
    if preflight_only:
        args.append("--preflight-only-json")
    else:
        args.extend(["--no-preflight", "--emit-worker-json"])
    return args


def _extract_marked_json(stdout_text: str, marker_key: str) -> dict[str, Any]:
    for line in reversed(stdout_text.splitlines()):
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if marker_key in obj:
            return obj
    raise RuntimeError(f"Expected JSON marker {marker_key!r} in remote output; got:\n{stdout_text[:500]}")


async def run_ssh_preflight(
    ssh_host: str,
    remote_dir: str,
    ssh_uv: str,
    cfg: TargetConfig,
    keep_target_ip: bool,
) -> PreflightResult:
    """Run preflight check on the first SSH host."""
    remote_cfg = cfg if keep_target_ip else TargetConfig(**{**asdict(cfg), "connect_ips": ()})
    cli_args = _build_remote_ssh_args(remote_cfg, 1, 1, 0.0, 1.0, 1, 0, preflight_only=True)
    quoted_args = " ".join(shlex.quote(a) for a in cli_args)
    remote_script = f"{remote_dir.rstrip('/')}/pqc_tps.py"
    cmd = (
        f'PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH" '
        f"{shlex.quote(ssh_uv)} run --script {shlex.quote(remote_script)} {quoted_args}"
    )
    rc, out, err = await _run_ssh_command(ssh_host, cmd)
    if rc != 0:
        raise RuntimeError(f"SSH preflight failed on {ssh_host} (exit {rc}): {err.strip() or out.strip()}")
    payload = _extract_marked_json(out, "pqc_tps_preflight")
    return PreflightResult(**payload["pqc_tps_preflight"])


async def run_distributed_ssh_pass(
    label: str,
    ssh_hosts: list[str],
    remote_dir: str,
    ssh_uv: str,
    cfg: TargetConfig,
    keep_target_ip: bool,
    include_local: bool,
    concurrency: int,
    workers: int,
    warmup_s: float,
    duration_s: float,
    max_requests: int | None,
    max_samples: int,
    console: Console | None,
) -> BenchmarkSummary:
    """Run a benchmark pass across multiple hosts via SSH (and optional local host)."""
    host_count = len(ssh_hosts) + (1 if include_local else 0)
    per_host_reqs = _split_requests_across_hosts(max_requests, host_count)
    remote_script = f"{remote_dir.rstrip('/')}/pqc_tps.py"
    remote_cfg = cfg if keep_target_ip else TargetConfig(**{**asdict(cfg), "connect_ips": ()})

    async def _run_one_ssh(idx: int, host: str) -> tuple[str, WorkerResult]:
        cli_args = _build_remote_ssh_args(
            remote_cfg, concurrency, workers, warmup_s, duration_s, per_host_reqs[idx], max_samples
        )
        quoted_args = " ".join(shlex.quote(a) for a in cli_args)
        cmd = (
            f'PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH" '
            f"{shlex.quote(ssh_uv)} run --script {shlex.quote(remote_script)} {quoted_args}"
        )
        rc, out, err = await _run_ssh_command(host, cmd)
        if rc != 0:
            raise RuntimeError(f"SSH run failed on {host} (exit {rc}): {err.strip() or out.strip()}")
        payload = _extract_marked_json(out, "pqc_tps_worker_b64")
        raw_bytes = zlib.decompress(base64.b64decode(payload["pqc_tps_worker_b64"]))
        w_dict = json.loads(raw_bytes.decode("utf-8"))
        return host, deserialize_worker_result(w_dict)

    async def _run_all() -> list[tuple[str, WorkerResult]]:
        tasks = [_run_one_ssh(i, h) for i, h in enumerate(ssh_hosts)]
        if include_local:
            loop = asyncio.get_running_loop()
            local_reqs = per_host_reqs[-1]
            local_cfg = cfg
            if not local_cfg.connect_ips:
                local_cfg = TargetConfig(
                    **{**asdict(cfg), "connect_ips": resolve_target_ips(cfg.host, cfg.port, None)}
                )

            async def _run_local() -> tuple[str, WorkerResult]:
                res, _ = await loop.run_in_executor(
                    None,
                    run_local_workers,
                    local_cfg,
                    concurrency,
                    workers,
                    warmup_s,
                    duration_s,
                    local_reqs,
                    None,
                )
                return f"local ({socket.gethostname()})", cap_worker_result(res, max_samples)

            tasks.append(_run_local())
        return await asyncio.gather(*tasks)

    t_start = time.perf_counter()
    if console is None:
        host_pairs = await _run_all()
    else:
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold cyan]{task.description}"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:
            progress.add_task(
                f"Running {label} across {host_count} SSH host(s) (~{warmup_s + duration_s:.1f}s)...",
                total=None,
            )
            host_pairs = await _run_all()
    fallback_elapsed = max(0.001, time.perf_counter() - t_start - warmup_s)

    host_summaries = [summarize_host_result(h_name, w_res) for h_name, w_res in host_pairs]
    worker_results = [w_res for _, w_res in host_pairs]
    return build_summary(label, cfg.groups or "default", worker_results, fallback_elapsed, hosts=host_summaries)


def render_preflight(console: Console, cfg: TargetConfig, pre: PreflightResult) -> None:
    """Render preflight TLS/PQC inspection details."""
    grp = pre.negotiated_group or "unknown"
    if pre.group_classification == "pqc-hybrid":
        grp_badge = f"[bold green]{grp} (PQC Hybrid)[/]"
    elif pre.group_classification == "pqc-pure":
        grp_badge = f"[bold green]{grp} (Pure PQC)[/]"
    else:
        grp_badge = f"[bold yellow]{grp} (Classical — NOT PQC)[/]"

    sig_badge = (
        f"[bold green]{pre.cert_sig_alg} (PQC)[/]"
        if pre.cert_sig_pqc
        else f"{pre.cert_sig_alg}"
    )

    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    table.add_row(
        "Target URL",
        f"{cfg.url}  (IPs: {', '.join(cfg.connect_ips) or 'resolved on remote host'}, SNI: {cfg.sni})",
    )
    table.add_row("Client OpenSSL", pre.openssl_version)
    table.add_row("TLS / Cipher", f"{pre.tls_version}  •  {pre.cipher_name} ({pre.cipher_bits}-bit)")
    table.add_row("Negotiated KEM Group", grp_badge)
    table.add_row("ALPN / HTTP", f"{pre.alpn}  •  HTTP {pre.http_status} ({pre.bytes_received:,} bytes)")
    table.add_row("Certificate Subject", pre.cert_subject)
    table.add_row("Certificate Sig Alg", sig_badge)
    table.add_row(
        "Probe Timings",
        f"TCP {pre.tcp_ms:.2f} ms  |  TLS {pre.tls_ms:.2f} ms  |  HTTP {pre.http_ms:.2f} ms  |  Total {pre.total_ms:.2f} ms",
    )

    console.print(Panel(table, title="[bold]PQC TLS Preflight Check[/]", border_style="cyan"))


def render_summary(console: Console, summary: BenchmarkSummary, mode: str) -> None:
    """Render detailed TPS and latency report for a benchmark run."""
    overview = Table(box=box.ROUNDED, title=f"Benchmark Summary — {summary.label} ({mode} mode)")
    overview.add_column("Metric", style="bold cyan")
    overview.add_column("Value", justify="right")

    overview.add_row("Successful TPS", f"[bold green]{summary.tps:,.2f} tx/s[/]")
    if summary.failed > 0:
        overview.add_row("Attempted TPS", f"{summary.attempted_tps:,.2f} tx/s")
    overview.add_row("TLS Handshake TPS", f"[bold]{summary.handshake_tps:,.2f} hs/s[/]")
    overview.add_row("Elapsed Time", f"{summary.elapsed_s:.2f} s")
    overview.add_row(
        "Transactions",
        f"{summary.succeeded:,} ok / {summary.failed:,} failed ({summary.attempted:,} total)",
    )
    overview.add_row("TLS Handshakes", f"{summary.handshakes:,} ({summary.resumed_handshakes:,} resumed)")
    overview.add_row("Throughput", f"{summary.throughput_mb_s:.3f} MiB/s ({summary.bytes_received:,} B)")

    group_parts = []
    for g, cnt in sorted(summary.group_counts.items(), key=lambda x: -x[1]):
        cls = classify_group(g)
        tag = "PQC" if cls.startswith("pqc") else cls
        group_parts.append(f"{g} [{tag}]: {cnt:,}")
    overview.add_row("Negotiated Groups", ", ".join(group_parts) or "N/A")

    status_parts = [f"HTTP {code}: {cnt:,}" for code, cnt in sorted(summary.status_counts.items())]
    overview.add_row("HTTP Statuses", ", ".join(status_parts) or "N/A")

    lat_table = Table(box=box.ROUNDED, title="Latency Distribution (ms)")
    lat_table.add_column("Phase", style="bold cyan")
    lat_table.add_column("Min", justify="right")
    lat_table.add_column("Mean", justify="right")
    lat_table.add_column("p50", justify="right")
    lat_table.add_column("p90", justify="right")
    lat_table.add_column("p95", justify="right")
    lat_table.add_column("p99", justify="right")
    lat_table.add_column("Max", justify="right")

    for name, stats in [
        ("Total Transaction", summary.total_latency),
        ("TLS Handshake", summary.tls_latency),
        ("HTTP Exchange", summary.http_latency),
    ]:
        if stats["count"] == 0:
            continue
        lat_table.add_row(
            name,
            f"{stats['min_ms']:.2f}",
            f"{stats['mean_ms']:.2f}",
            f"{stats['p50_ms']:.2f}",
            f"{stats['p90_ms']:.2f}",
            f"{stats['p95_ms']:.2f}",
            f"{stats['p99_ms']:.2f}",
            f"{stats['max_ms']:.2f}",
        )

    console.print(overview)
    console.print(lat_table)

    if summary.hosts:
        render_host_breakdown(console, summary.hosts)

    if summary.bigip_cpu is not None:
        render_bigip_cpu(console, summary.bigip_cpu)

    if summary.error_counts:
        err_table = Table(box=box.SIMPLE, title="[bold red]Errors[/]")
        err_table.add_column("Error", style="red")
        err_table.add_column("Count", justify="right")
        for err, cnt in sorted(summary.error_counts.items(), key=lambda x: -x[1])[:10]:
            err_table.add_row(err, f"{cnt:,}")
        console.print(err_table)


def _extract_nested_stat_num(entries: dict[str, Any], candidate_keys: tuple[str, ...]) -> float | None:
    """Extract numeric stat value from BIG-IP iControl REST nestedStats entries."""
    for key in candidate_keys:
        if key not in entries:
            continue
        item = entries[key]
        if isinstance(item, dict):
            if "value" in item and item["value"] is not None:
                return float(item["value"])
            if "description" in item and item["description"] is not None:
                try:
                    return float(str(item["description"]).rstrip("%"))
                except ValueError:
                    pass
        elif isinstance(item, (int, float)):
            return float(item)
    return None


def parse_bigip_tmm_rest(data: dict[str, Any], timestamp_s: float = 0.0) -> BigIpTmmSnapshot:
    """Parse F5 BIG-IP /mgmt/tm/sys/tmm-info/stats JSON payload into a BigIpTmmSnapshot."""
    per_tmm_5s: dict[str, float] = {}
    vals_1m: list[float] = []
    vals_5m: list[float] = []

    raw_entries = data.get("entries")
    if not isinstance(raw_entries, dict) and "nestedStats" in data:
        raw_entries = {"0.0": data}
    if not isinstance(raw_entries, dict):
        raise ValueError("Unexpected BIG-IP tmm-info JSON structure: missing 'entries'")

    keys_5s = ("fiveSecAvgUsageRatio", "usageRatio5s", "last5Sec", "fiveSecAvg", "cpuUsageRatio5s")
    keys_1m = ("oneMinAvgUsageRatio", "usageRatio1m", "last1Min", "oneMinAvg", "cpuUsageRatio1m")
    keys_5m = ("fiveMinAvgUsageRatio", "usageRatio5m", "last5Min", "fiveMinAvg", "cpuUsageRatio5m")

    for idx, (entry_url, entry_obj) in enumerate(raw_entries.items()):
        if not isinstance(entry_obj, dict):
            continue
        nested = entry_obj.get("nestedStats", {}).get("entries", entry_obj)
        if not isinstance(nested, dict):
            continue

        val_5s = _extract_nested_stat_num(nested, keys_5s)
        if val_5s is None:
            continue

        tmm_id: str | None = None
        for id_key in ("tmmId", "id", "tmName", "cpu"):
            if id_key in nested and isinstance(nested[id_key], dict):
                desc = nested[id_key].get("description") or nested[id_key].get("value")
                if desc is not None:
                    tmm_id = str(desc)
                    break
        if tmm_id is None:
            m = re.search(r"/tmm-info/([^/?]+)", str(entry_url))
            tmm_id = m.group(1) if m else f"tmm-{idx}"

        per_tmm_5s[tmm_id] = val_5s
        v1m = _extract_nested_stat_num(nested, keys_1m)
        if v1m is not None:
            vals_1m.append(v1m)
        v5m = _extract_nested_stat_num(nested, keys_5m)
        if v5m is not None:
            vals_5m.append(v5m)

    if not per_tmm_5s:
        raise ValueError("No TMM CPU usage metrics found in BIG-IP REST response")

    vals_5s = list(per_tmm_5s.values())
    return BigIpTmmSnapshot(
        timestamp_s=round(timestamp_s, 3),
        avg_5s_pct=round(statistics.fmean(vals_5s), 2),
        max_tmm_5s_pct=round(max(vals_5s), 2),
        avg_1m_pct=round(statistics.fmean(vals_1m), 2) if vals_1m else None,
        avg_5m_pct=round(statistics.fmean(vals_5m), 2) if vals_5m else None,
        per_tmm_5s=per_tmm_5s,
    )


def parse_bigip_tmm_tmsh(text: str, timestamp_s: float = 0.0) -> BigIpTmmSnapshot:
    """Parse `tmsh show sys tmm-info` CLI output into a BigIpTmmSnapshot."""
    per_tmm_5s: dict[str, float] = {}
    vals_1m: list[float] = []
    vals_5m: list[float] = []

    current_tmm: str | None = None
    for line in text.splitlines():
        m_tmm = re.search(r"Sys::TMM:\s*(\S+)", line)
        if m_tmm:
            current_tmm = m_tmm.group(1)
            continue
        if current_tmm is None:
            continue
        m_5s = re.search(r"Last\s+5\s+Seconds\s+([0-9]+(?:\.[0-9]+)?)", line)
        if m_5s:
            per_tmm_5s[current_tmm] = float(m_5s.group(1))
            continue
        m_1m = re.search(r"Last\s+1\s+Minute\s+([0-9]+(?:\.[0-9]+)?)", line)
        if m_1m:
            vals_1m.append(float(m_1m.group(1)))
            continue
        m_5m = re.search(r"Last\s+5\s+Minutes\s+([0-9]+(?:\.[0-9]+)?)", line)
        if m_5m:
            vals_5m.append(float(m_5m.group(1)))

    if not per_tmm_5s:
        raise ValueError("No TMM CPU usage blocks found in tmsh output")

    vals_5s = list(per_tmm_5s.values())
    return BigIpTmmSnapshot(
        timestamp_s=round(timestamp_s, 3),
        avg_5s_pct=round(statistics.fmean(vals_5s), 2),
        max_tmm_5s_pct=round(max(vals_5s), 2),
        avg_1m_pct=round(statistics.fmean(vals_1m), 2) if vals_1m else None,
        avg_5m_pct=round(statistics.fmean(vals_5m), 2) if vals_5m else None,
        per_tmm_5s=per_tmm_5s,
    )


class BigIpCpuMonitor:
    """Polls F5 BIG-IP TMM CPU utilization via iControl REST or SSH tmsh during benchmarks."""

    def __init__(
        self,
        bigip_host: str | None = None,
        username: str | None = None,
        password: str | None = None,
        token: str | None = None,
        insecure: bool = False,
        cacert: str | None = None,
        bigip_ssh: str | None = None,
        interval_s: float = 2.0,
    ) -> None:
        if bigip_host:
            cleaned = re.sub(r"^https?://", "", bigip_host.strip()).rstrip("/")
            bigip_host = cleaned.split("/", 1)[0]
        self.bigip_host = bigip_host
        self.username = username
        self.password = password
        self.token = token
        self.insecure = insecure
        self.cacert = cacert
        self.bigip_ssh = bigip_ssh
        self.interval_s = max(0.5, interval_s)
        self.target_label = f"ssh://{bigip_ssh}" if bigip_ssh else f"rest://{bigip_host}"

        self._ssh_cmd = "tmsh show sys tmm-info"
        self._ssl_ctx: ssl.SSLContext | None = None
        if bigip_host:
            if insecure:
                self._ssl_ctx = ssl._create_unverified_context()
            else:
                self._ssl_ctx = ssl.create_default_context(cafile=cacert or certifi.where())

        self.baseline: BigIpTmmSnapshot | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._samples: list[BigIpTmmSnapshot] = []
        self._poll_errors = 0
        self._last_error: str | None = None
        self._pass_start_ts = 0.0
        self._measure_start_ts = 0.0

    def _rest_request(
        self,
        path: str,
        method: str = "GET",
        body_obj: dict[str, Any] | None = None,
        use_basic: bool = False,
    ) -> dict[str, Any]:
        assert self.bigip_host is not None
        url = f"https://{self.bigip_host}{path}"
        headers: dict[str, str] = {"Accept": "application/json"}
        data_bytes: bytes | None = None
        if body_obj is not None:
            data_bytes = json.dumps(body_obj).encode("utf-8")
            headers["Content-Type"] = "application/json"

        if self.token and not use_basic:
            headers["X-F5-Auth-Token"] = self.token
        elif self.username is not None and self.password is not None:
            cred = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {cred}"

        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=5.0, context=self._ssl_ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _login_rest_token(self) -> None:
        if not self.username or self.password is None:
            raise RuntimeError("BIG-IP REST returned 401 and no username/password available for token login")
        resp = self._rest_request(
            "/mgmt/shared/authn/login",
            method="POST",
            body_obj={
                "username": self.username,
                "password": self.password,
                "loginProviderName": "tmos",
            },
            use_basic=True,
        )
        tok = resp.get("token", {}).get("token")
        if not tok:
            raise RuntimeError("BIG-IP token login succeeded without returning token.token")
        self.token = str(tok)

    def fetch_snapshot(self, timestamp_s: float = 0.0) -> BigIpTmmSnapshot:
        """Fetch a single TMM CPU snapshot synchronously."""
        if self.bigip_ssh:
            res = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", self.bigip_ssh, self._ssh_cmd],
                capture_output=True,
                text=True,
                timeout=8.0,
                check=False,
            )
            combined = f"{res.stdout}\n{res.stderr}"
            if res.returncode != 0 and self._ssh_cmd.startswith("tmsh ") and (
                "Syntax Error" in combined or "unexpected argument" in combined
            ):
                # Login shell is already tmsh rather than bash.
                self._ssh_cmd = "show sys tmm-info"
                res = subprocess.run(
                    ["ssh", "-o", "BatchMode=yes", self.bigip_ssh, self._ssh_cmd],
                    capture_output=True,
                    text=True,
                    timeout=8.0,
                    check=False,
                )
            if res.returncode != 0:
                raise RuntimeError(f"BIG-IP SSH failed (exit {res.returncode}): {res.stderr.strip()}")
            return parse_bigip_tmm_tmsh(res.stdout, timestamp_s=timestamp_s)

        try:
            payload = self._rest_request("/mgmt/tm/sys/tmm-info/stats")
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code == 401 and self.username and self.password is not None:
                self._login_rest_token()
                payload = self._rest_request("/mgmt/tm/sys/tmm-info/stats")
            else:
                raise
        return parse_bigip_tmm_rest(payload, timestamp_s=timestamp_s)

    def latest_5s_pct(self) -> float | None:
        """Return the latest active-pass 5s TMM CPU %, or None if no sample yet."""
        with self._lock:
            return self._samples[-1].avg_5s_pct if self._samples else None

    def abort_pass(self) -> None:
        """Stop background polling thread cleanly if a benchmark pass raises an exception."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def capture_baseline(self) -> BigIpTmmSnapshot:
        """Capture pre-load baseline TMM CPU utilization."""
        snap = self.fetch_snapshot(timestamp_s=0.0)
        self.baseline = snap
        return snap

    def start_pass(self, warmup_s: float) -> None:
        """Begin background TMM CPU polling for a benchmark pass."""
        self._stop_event.clear()
        with self._lock:
            self._samples = []
            self._poll_errors = 0
            self._last_error = None
        now = time.perf_counter()
        self._pass_start_ts = now
        self._measure_start_ts = now + max(0.0, warmup_s)
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def _record_poll(self) -> None:
        now = time.perf_counter()
        if now < self._measure_start_ts:
            return
        try:
            snap = self.fetch_snapshot(timestamp_s=now - self._measure_start_ts)
            with self._lock:
                self._samples.append(snap)
        except Exception as exc:
            with self._lock:
                self._poll_errors += 1
                self._last_error = str(exc)

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(self.interval_s):
            self._record_poll()

    def stop_pass(self, tps: float) -> BigIpCpuReport:
        """Stop polling, capture final snapshot, and compute CPU impact summary."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

        # Always capture an end-of-run sample so short benchmarks have active-window telemetry.
        try:
            end_snap = self.fetch_snapshot(
                timestamp_s=max(0.0, time.perf_counter() - self._measure_start_ts)
            )
            with self._lock:
                self._samples.append(end_snap)
        except Exception as exc:
            with self._lock:
                self._poll_errors += 1
                self._last_error = str(exc)

        with self._lock:
            samples = list(self._samples)
            poll_errors = self._poll_errors
            last_error = self._last_error

        base_5s = self.baseline.avg_5s_pct if self.baseline else 0.0
        base_1m = self.baseline.avg_1m_pct if self.baseline else None

        if not samples:
            return BigIpCpuReport(
                target=self.target_label,
                tmm_count=len(self.baseline.per_tmm_5s) if self.baseline else 0,
                baseline_5s_pct=base_5s,
                baseline_1m_pct=base_1m,
                sample_count=0,
                mean_5s_pct=0.0,
                peak_5s_pct=0.0,
                peak_single_tmm_5s_pct=0.0,
                delta_mean_5s_pct=0.0,
                delta_peak_5s_pct=0.0,
                end_1m_pct=None,
                tps_per_cpu_pct=None,
                cpu_pct_per_1k_tps=None,
                poll_errors=poll_errors,
                last_error=last_error,
            )

        mean_5s = round(statistics.fmean(s.avg_5s_pct for s in samples), 2)
        peak_5s = round(max(s.avg_5s_pct for s in samples), 2)
        peak_single = round(max(s.max_tmm_5s_pct for s in samples), 2)
        delta_mean = round(mean_5s - base_5s, 2)
        delta_peak = round(peak_5s - base_5s, 2)
        end_1m = next((s.avg_1m_pct for s in reversed(samples) if s.avg_1m_pct is not None), None)

        per_tmm_series: dict[str, list[float]] = {}
        for s in samples:
            for tid, val in s.per_tmm_5s.items():
                per_tmm_series.setdefault(tid, []).append(val)

        per_tmm_mean = {tid: round(statistics.fmean(vals), 2) for tid, vals in sorted(per_tmm_series.items())}
        per_tmm_peak = {tid: round(max(vals), 2) for tid, vals in sorted(per_tmm_series.items())}

        tps_per_cpu = round(tps / delta_mean, 2) if delta_mean > 0.05 and tps > 0 else None
        cpu_per_1k = round((max(0.0, delta_mean) / tps) * 1000.0, 3) if tps > 0 else None

        return BigIpCpuReport(
            target=self.target_label,
            tmm_count=len(per_tmm_mean) or (len(self.baseline.per_tmm_5s) if self.baseline else 0),
            baseline_5s_pct=base_5s,
            baseline_1m_pct=base_1m,
            sample_count=len(samples),
            mean_5s_pct=mean_5s,
            peak_5s_pct=peak_5s,
            peak_single_tmm_5s_pct=peak_single,
            delta_mean_5s_pct=delta_mean,
            delta_peak_5s_pct=delta_peak,
            end_1m_pct=end_1m,
            tps_per_cpu_pct=tps_per_cpu,
            cpu_pct_per_1k_tps=cpu_per_1k,
            per_tmm_mean_5s=per_tmm_mean,
            per_tmm_peak_5s=per_tmm_peak,
            poll_errors=poll_errors,
            last_error=last_error,
            samples=[asdict(s) for s in samples],
        )


def render_bigip_cpu(console: Console, cpu: BigIpCpuReport) -> None:
    """Render F5 BIG-IP TMM CPU utilization impact table."""
    table = Table(box=box.ROUNDED, title=f"F5 BIG-IP TMM CPU Impact ({cpu.target})")
    table.add_column("Metric", style="bold cyan")
    table.add_column("Value", justify="right")

    table.add_row("TMM Instances", f"{cpu.tmm_count} ({cpu.sample_count} samples)")
    table.add_row("Baseline TMM CPU (5s)", f"{cpu.baseline_5s_pct:.2f}%")
    table.add_row(
        "Mean TMM CPU (5s)",
        f"[bold]{cpu.mean_5s_pct:.2f}%[/] ({cpu.delta_mean_5s_pct:+.2f}% vs baseline)",
    )
    table.add_row(
        "Peak TMM CPU (5s)",
        f"[bold yellow]{cpu.peak_5s_pct:.2f}%[/] ({cpu.delta_peak_5s_pct:+.2f}% vs baseline)",
    )
    table.add_row("Hottest Single TMM (5s Peak)", f"{cpu.peak_single_tmm_5s_pct:.2f}%")
    if cpu.end_1m_pct is not None:
        table.add_row("End-of-Run 1m Avg", f"{cpu.end_1m_pct:.2f}%")
    if cpu.tps_per_cpu_pct is not None:
        table.add_row("Efficiency (TPS / 1% ΔCPU)", f"{cpu.tps_per_cpu_pct:,.2f} tx/s")
    if cpu.cpu_pct_per_1k_tps is not None:
        table.add_row("Cost (ΔCPU / 1,000 TPS)", f"{cpu.cpu_pct_per_1k_tps:.3f}%")
    if cpu.per_tmm_mean_5s:
        per_tmm_str = ", ".join(
            f"{tid}: {cpu.per_tmm_mean_5s[tid]:.1f}% (pk {cpu.per_tmm_peak_5s[tid]:.1f}%)"
            for tid in sorted(cpu.per_tmm_mean_5s)
        )
        table.add_row("Per-TMM Mean (Peak)", per_tmm_str)
    if cpu.poll_errors > 0:
        table.add_row(
            "Poll Errors",
            f"[red]{cpu.poll_errors}[/] ({rich_escape(cpu.last_error or 'unknown')})",
        )

    console.print(table)


def render_host_breakdown(console: Console, hosts: list[HostSummary]) -> None:
    """Render per-host TPS and latency breakdown for distributed runs."""
    table = Table(box=box.ROUNDED, title="Per-Host Cluster Breakdown")
    table.add_column("Host", style="bold cyan", no_wrap=True)
    table.add_column("Elapsed (s)", justify="right")
    table.add_column("Succeeded", justify="right")
    table.add_column("Failed", justify="right")
    table.add_column("TPS", justify="right")
    table.add_column("HS TPS", justify="right")
    table.add_column("TLS p50/p95 (ms)", justify="right")
    table.add_column("Total p50/p99 (ms)", justify="right")

    for h in hosts:
        table.add_row(
            h.host,
            f"{h.elapsed_s:.2f}",
            f"{h.succeeded:,}",
            f"{h.failed:,}",
            f"[bold]{h.tps:,.2f}[/]",
            f"{h.handshake_tps:,.2f}",
            f"{h.tls_p50_ms:.2f} / {h.tls_p95_ms:.2f}",
            f"{h.total_p50_ms:.2f} / {h.total_p99_ms:.2f}",
        )
    console.print(table)


def render_comparison(console: Console, summaries: list[BenchmarkSummary]) -> None:
    """Render side-by-side comparison table across tested TLS groups."""
    has_cpu = any(s.bigip_cpu is not None for s in summaries)
    table = Table(box=box.ROUNDED, title="PQC vs. Classical TLS Group Comparison")
    table.add_column("Group", style="bold cyan", no_wrap=True)
    table.add_column("Type")
    table.add_column("TPS", justify="right")
    table.add_column("Δ vs Baseline", justify="right")
    table.add_column("TLS p50 (ms)", justify="right")
    table.add_column("TLS p95 (ms)", justify="right")
    table.add_column("Total p50 (ms)", justify="right")
    table.add_column("Total p99 (ms)", justify="right")
    if has_cpu:
        table.add_column("TMM Mean/Peak", justify="right", no_wrap=True)
        table.add_column("Δ TMM CPU", justify="right", no_wrap=True)
    table.add_column("Errors", justify="right")

    baseline_tps = summaries[0].tps if summaries and summaries[0].tps > 0 else None
    for idx, s in enumerate(summaries):
        top_group = max(s.group_counts.items(), key=lambda x: x[1])[0] if s.group_counts else s.label
        gtype = classify_group(top_group)
        if idx == 0 or baseline_tps is None:
            delta_str = "baseline"
        else:
            pct = ((s.tps - baseline_tps) / baseline_tps) * 100.0
            color = "green" if pct >= 0 else "yellow"
            delta_str = f"[{color}]{pct:+.1f}%[/]"
        row = [
            s.label,
            gtype,
            f"[bold]{s.tps:,.2f}[/]",
            delta_str,
            f"{s.tls_latency['p50_ms']:.2f}",
            f"{s.tls_latency['p95_ms']:.2f}",
            f"{s.total_latency['p50_ms']:.2f}",
            f"{s.total_latency['p99_ms']:.2f}",
        ]
        if has_cpu:
            if s.bigip_cpu is not None and s.bigip_cpu.sample_count > 0:
                row.append(f"{s.bigip_cpu.mean_5s_pct:.1f}% / {s.bigip_cpu.peak_5s_pct:.1f}%")
                row.append(f"{s.bigip_cpu.delta_mean_5s_pct:+.1f}%")
            else:
                row.append("N/A")
                row.append("N/A")
        row.append(f"{s.failed:,}")
        table.add_row(*row)
    console.print(table)


def resolve_target_ips(host: str, port: int, target_ip: str | None) -> tuple[str, ...]:
    """Resolve target host to unique IP addresses once before benchmarking."""
    if target_ip:
        return (target_ip,)
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for _, _, _, _, sockaddr in infos:
        ip = sockaddr[0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise RuntimeError(f"Could not resolve host {host!r}")
    return tuple(ips)


def parse_headers(header_args: list[str]) -> tuple[tuple[str, str], ...]:
    """Parse repeatable 'Name: Value' header arguments."""
    parsed: list[tuple[str, str]] = []
    for raw in header_args:
        if ":" not in raw:
            raise ValueError(f"Invalid header {raw!r}; expected 'Name: Value'")
        name, val = raw.split(":", 1)
        parsed.append((name.strip(), val.strip()))
    return tuple(parsed)


def load_body(body_arg: str | None) -> bytes:
    """Load inline body or @file body bytes."""
    if not body_arg:
        return b""
    if body_arg.startswith("@"):
        with open(body_arg[1:], "rb") as f:
            return f.read()
    return body_arg.encode("utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc_tps.py",
        description="Benchmark Transactions Per Second (TPS) of a PQC-enabled HTTPS website.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "url",
        nargs="?",
        default=None,
        help="Target HTTPS URL (e.g., https://pqc.example.com/health); omit when using --agent",
    )
    parser.add_argument(
        "-c", "--concurrency", type=int, default=20, help="Concurrent tasks per worker process"
    )
    parser.add_argument(
        "-w", "--workers", type=int, default=1, help="Number of worker processes per host"
    )
    parser.add_argument(
        "-d", "--duration", type=float, default=10.0, help="Measurement duration in seconds"
    )
    parser.add_argument(
        "-n",
        "--requests",
        type=int,
        default=None,
        help="Fixed total requests to execute across all hosts instead of time-based duration",
    )
    parser.add_argument(
        "--warmup", type=float, default=1.0, help="Warmup duration in seconds before measuring"
    )
    parser.add_argument(
        "-m",
        "--mode",
        choices=["handshake", "keepalive", "resumption"],
        default="handshake",
        help=(
            "Transaction mode: 'handshake' (full TLS+PQC KEM per tx), "
            "'keepalive' (persistent TLS connection), or 'resumption' (TLS PSK session reuse)"
        ),
    )
    parser.add_argument(
        "--groups",
        default=DEFAULT_GROUPS,
        help="OpenSSL colon-separated TLS key-exchange groups (or 'default')",
    )
    parser.add_argument(
        "--pqc-only",
        action="store_true",
        help=f"Restrict TLS groups strictly to PQC/hybrid KEMs ({PQC_ONLY_GROUPS})",
    )
    parser.add_argument(
        "--require-pqc",
        action="store_true",
        help="Fail if the server negotiates a classical (non-PQC) key-exchange group",
    )
    parser.add_argument(
        "--compare",
        default=None,
        help="Comma-separated list of groups to benchmark sequentially (e.g. X25519MLKEM768,X25519)",
    )
    parser.add_argument(
        "--compare-classical",
        action="store_true",
        help="Run a side-by-side comparison of X25519MLKEM768 vs. classical X25519",
    )
    parser.add_argument(
        "--http-version",
        choices=["1.1", "2", "auto"],
        default="1.1",
        help="HTTP protocol version via ALPN",
    )
    parser.add_argument("--tls13-only", action="store_true", help="Require TLS 1.3 only")
    parser.add_argument("-X", "--method", default="GET", help="HTTP request method")
    parser.add_argument(
        "-H", "--header", action="append", default=[], help="Custom HTTP header ('Name: Value')"
    )
    parser.add_argument("--body", default=None, help="Request body string or @filepath")
    parser.add_argument("--body-b64", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-transaction timeout (s)")
    parser.add_argument(
        "-k", "--insecure", action="store_true", help="Skip TLS certificate verification"
    )
    parser.add_argument("--cacert", default=None, help="Path to custom CA bundle PEM")
    parser.add_argument("--sni", default=None, help="Override TLS SNI hostname")
    parser.add_argument(
        "--target-ip", default=None, help="Connect to specific IP while keeping URL Host/SNI"
    )
    parser.add_argument(
        "--no-preflight", action="store_true", help="Skip initial single-request PQC inspection"
    )
    parser.add_argument(
        "--json", action="store_true", help="Print structured JSON output to stdout only"
    )
    parser.add_argument("--json-out", default=None, help="Write JSON report to file path")

    dist = parser.add_argument_group("distributed / multi-host options")
    dist.add_argument(
        "--agent",
        action="store_true",
        help="Run as a remote worker agent daemon waiting for coordinator benchmark jobs",
    )
    dist.add_argument(
        "--listen",
        default=f"0.0.0.0:{DEFAULT_AGENT_PORT}",
        help="Bind host:port for --agent mode",
    )
    dist.add_argument(
        "--auth-token",
        default=None,
        help="Shared secret for agent/coordinator auth (or set PQC_TPS_AUTH_TOKEN)",
    )
    dist.add_argument(
        "--agents",
        default=None,
        help=f"Comma-separated remote agent host[:port] list (default port {DEFAULT_AGENT_PORT})",
    )
    dist.add_argument(
        "--ssh-hosts",
        default=None,
        help="Comma-separated SSH targets (e.g. ubuntu@host1,ubuntu@host2) to orchestrate over SSH",
    )
    dist.add_argument(
        "--ssh-sync",
        action="store_true",
        help="Copy pqc_tps.py and lockfile to --ssh-remote-dir via scp before running",
    )
    dist.add_argument(
        "--ssh-remote-dir",
        default="/tmp/pqc-tps",
        help="Remote working directory on --ssh-hosts",
    )
    dist.add_argument(
        "--ssh-uv",
        default="uv",
        help="Path or command name for uv on --ssh-hosts",
    )
    dist.add_argument(
        "--include-local",
        action="store_true",
        help="Also generate traffic from the coordinator host alongside --agents or --ssh-hosts",
    )
    dist.add_argument(
        "--max-latency-samples",
        type=int,
        default=DEFAULT_MAX_LATENCY_SAMPLES,
        help="Max latency samples returned per host (0 = unlimited; uniform sampling above limit)",
    )
    dist.add_argument("--emit-worker-json", action="store_true", help=argparse.SUPPRESS)
    dist.add_argument("--preflight-only-json", action="store_true", help=argparse.SUPPRESS)

    bigip = parser.add_argument_group("F5 BIG-IP TMM CPU monitoring")
    bigip.add_argument(
        "--bigip-host",
        default=None,
        help="BIG-IP management host[:port] to poll /mgmt/tm/sys/tmm-info/stats via iControl REST",
    )
    bigip.add_argument(
        "--bigip-user",
        default=None,
        help="BIG-IP iControl REST username (or set BIGIP_USER; defaults to 'admin' when password given)",
    )
    bigip.add_argument(
        "--bigip-pass",
        default=None,
        help="BIG-IP iControl REST password (or set BIGIP_PASS; prompts if omitted)",
    )
    bigip.add_argument(
        "--bigip-token",
        default=None,
        help="BIG-IP X-F5-Auth-Token (or set BIGIP_TOKEN)",
    )
    bigip.add_argument(
        "--bigip-ssh",
        default=None,
        help="Poll BIG-IP via SSH (`tmsh show sys tmm-info`), e.g. root@10.1.1.10",
    )
    bigip.add_argument(
        "--bigip-interval",
        type=float,
        default=2.0,
        help="BIG-IP TMM CPU polling interval in seconds",
    )
    bigip.add_argument(
        "--bigip-insecure",
        action="store_true",
        help="Skip TLS verification for BIG-IP management REST API (also implied by -k/--insecure)",
    )
    bigip.add_argument(
        "--bigip-cacert",
        default=None,
        help="Path to custom CA PEM for BIG-IP management REST API",
    )
    bigip.add_argument(
        "--bigip-cooldown",
        type=float,
        default=5.0,
        help="Cooldown seconds between --compare passes so BIG-IP 5s CPU average resets",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    auth_token = args.auth_token or os.environ.get("PQC_TPS_AUTH_TOKEN")

    if args.agent:
        if args.workers < 1:
            parser.error("--workers must be >= 1")
        console = Console()
        try:
            return asyncio.run(run_agent_server(args.listen, auth_token, args.workers, console))
        except KeyboardInterrupt:
            console.print("\n[dim]Agent stopped.[/]")
            return 0

    if not args.url:
        parser.error("the following arguments are required: url (unless --agent is specified)")
    if args.agents and args.ssh_hosts:
        parser.error("Use either --agents or --ssh-hosts, not both")

    parsed_url = urlparse(args.url)
    if parsed_url.scheme.lower() != "https" or not parsed_url.hostname:
        parser.error("URL must be an https:// URL with a valid hostname (e.g. https://example.com)")
    if args.concurrency < 1 or args.workers < 1:
        parser.error("--concurrency and --workers must be >= 1")
    if args.duration <= 0 and args.requests is None:
        parser.error("--duration must be > 0")
    if args.requests is not None and args.requests < 1:
        parser.error("--requests must be >= 1")

    host = parsed_url.hostname
    port = parsed_url.port or 443
    path = parsed_url.path or "/"
    if parsed_url.query:
        path = f"{path}?{parsed_url.query}"

    sni = args.sni or host
    default_host_hdr = host if port == 443 else f"{host}:{port}"

    agent_endpoints = parse_agent_endpoints(args.agents) if args.agents else []
    ssh_hosts = [h.strip() for h in args.ssh_hosts.split(",") if h.strip()] if args.ssh_hosts else []
    is_distributed = bool(agent_endpoints or ssh_hosts)

    # In distributed mode without --include-local and without --target-ip, let each remote host resolve DNS.
    if args.target_ip or not is_distributed or args.include_local:
        connect_ips = resolve_target_ips(host, port, args.target_ip)
    else:
        connect_ips = ()

    groups_str = PQC_ONLY_GROUPS if args.pqc_only else args.groups
    tls13_only = args.tls13_only or args.pqc_only
    body_bytes = base64.b64decode(args.body_b64) if args.body_b64 else load_body(args.body)

    cacert_pem: str | None = None
    if args.cacert and agent_endpoints:
        with open(args.cacert, "r", encoding="utf-8") as cf:
            cacert_pem = cf.read()

    base_cfg = TargetConfig(
        url=args.url,
        scheme="https",
        host=host,
        port=port,
        path_and_query=path,
        sni=sni,
        host_header=default_host_hdr,
        connect_ips=connect_ips,
        method=args.method.upper(),
        headers=parse_headers(args.header),
        body=body_bytes,
        mode=args.mode,
        http_version=args.http_version,
        groups=groups_str,
        tls13_only=tls13_only,
        insecure=args.insecure,
        cacert=args.cacert,
        timeout=args.timeout,
        require_pqc=args.require_pqc,
    )

    if args.preflight_only_json:
        pre = asyncio.run(run_preflight(base_cfg))
        print(json.dumps({"pqc_tps_preflight": asdict(pre)}))
        return 0

    if args.emit_worker_json:
        merged, _ = run_local_workers(
            base_cfg,
            args.concurrency,
            args.workers,
            args.warmup,
            args.duration,
            args.requests,
            on_progress=None,
        )
        w_dict = serialize_worker_result(merged, max_samples=args.max_latency_samples)
        encoded = base64.b64encode(
            zlib.compress(json.dumps(w_dict, separators=(",", ":")).encode("utf-8"), level=3)
        ).decode("ascii")
        print(json.dumps({"pqc_tps_worker_b64": encoded}))
        return 0

    console = None if args.json else Console()

    if args.compare_classical:
        group_runs = ["X25519MLKEM768", "X25519"]
    elif args.compare:
        group_runs = [g.strip() for g in args.compare.split(",") if g.strip()]
    else:
        group_runs = []

    def _check_preflight(pre: PreflightResult) -> int | None:
        if console:
            render_preflight(console, base_cfg, pre)
        if args.require_pqc and not is_pqc_group(pre.negotiated_group):
            msg = (
                f"Target negotiated {pre.negotiated_group!r} "
                f"({pre.group_classification}), which is not PQC (--require-pqc set)."
            )
            if console:
                console.print(f"[bold red]Aborting:[/] {msg}")
            else:
                print(json.dumps({"error": msg, "preflight": asdict(pre)}))
            return 2
        return None

    if args.bigip_host and args.bigip_ssh:
        parser.error("Use either --bigip-host or --bigip-ssh, not both")

    bigip_monitor: BigIpCpuMonitor | None = None
    if args.bigip_host or args.bigip_ssh:
        if args.bigip_host:
            b_token = args.bigip_token or os.environ.get("BIGIP_TOKEN")
            b_user = args.bigip_user or os.environ.get("BIGIP_USER") or "admin"
            b_pass = args.bigip_pass or os.environ.get("BIGIP_PASS")
            if not b_token and b_pass is None:
                if sys.stdin.isatty():
                    b_pass = getpass.getpass(f"BIG-IP password for {b_user}@{args.bigip_host}: ")
                else:
                    parser.error("--bigip-pass, BIGIP_PASS, or --bigip-token is required for --bigip-host")
            bigip_monitor = BigIpCpuMonitor(
                bigip_host=args.bigip_host,
                username=b_user,
                password=b_pass,
                token=b_token,
                insecure=args.bigip_insecure or args.insecure,
                cacert=args.bigip_cacert or args.cacert,
                interval_s=args.bigip_interval,
            )
        else:
            bigip_monitor = BigIpCpuMonitor(
                bigip_ssh=args.bigip_ssh,
                interval_s=args.bigip_interval,
            )

        try:
            base_snap = bigip_monitor.capture_baseline()
            if console:
                console.print(
                    f"[cyan]BIG-IP TMM Baseline ({bigip_monitor.target_label}):[/] "
                    f"{len(base_snap.per_tmm_5s)} TMMs • 5s avg {base_snap.avg_5s_pct:.2f}%"
                    + (f" • 1m avg {base_snap.avg_1m_pct:.2f}%" if base_snap.avg_1m_pct is not None else "")
                )
        except Exception as exc:
            if console:
                console.print(f"[bold red]BIG-IP baseline check failed:[/] {exc}")
            else:
                print(json.dumps({"error": f"BIG-IP baseline check failed: {exc}"}))
            return 1

    def _build_pass_configs(pre_res: PreflightResult | None) -> list[tuple[str, TargetConfig]]:
        if group_runs:
            items: list[tuple[str, TargetConfig]] = []
            for grp in group_runs:
                grp_has_pqc = any(is_pqc_group(g.strip()) for g in grp.split(":"))
                run_cfg = TargetConfig(
                    **{
                        **asdict(base_cfg),
                        "groups": grp,
                        "require_pqc": base_cfg.require_pqc if grp_has_pqc else False,
                    }
                )
                items.append((grp, run_cfg))
            return items
        label = "PQC-Only" if args.pqc_only else (
            pre_res.negotiated_group if pre_res and pre_res.negotiated_group else "Default"
        )
        return [(label, base_cfg)]

    def _cooldown_if_needed(idx: int, total_passes: int) -> None:
        if bigip_monitor is None or idx >= total_passes - 1 or args.bigip_cooldown <= 0:
            return
        if console:
            with console.status(
                f"[cyan]Cooling down {args.bigip_cooldown:.1f}s for BIG-IP 5s CPU window...[/]"
            ):
                time.sleep(args.bigip_cooldown)
        else:
            time.sleep(args.bigip_cooldown)

    async def _cooldown_if_needed_async(idx: int, total_passes: int) -> None:
        if bigip_monitor is None or idx >= total_passes - 1 or args.bigip_cooldown <= 0:
            return
        if console:
            with console.status(
                f"[cyan]Cooling down {args.bigip_cooldown:.1f}s for BIG-IP 5s CPU window...[/]"
            ):
                await asyncio.sleep(args.bigip_cooldown)
        else:
            await asyncio.sleep(args.bigip_cooldown)

    preflight_result: PreflightResult | None = None
    summaries: list[BenchmarkSummary] = []

    if agent_endpoints:
        async def _orchestrate_agents() -> tuple[PreflightResult | None, list[BenchmarkSummary], int]:
            clients = [AgentClient(h, p, lbl, auth_token) for h, p, lbl in agent_endpoints]
            try:
                await asyncio.gather(*(c.connect() for c in clients))
                if console:
                    host_desc = ", ".join(f"{c.label} ({c.remote_hostname}, {c.cpu_count}c)" for c in clients)
                    if args.include_local:
                        host_desc += f", local ({socket.gethostname()})"
                    console.print(f"[cyan]Connected to agents:[/] {host_desc}")

                pre_res: PreflightResult | None = None
                if not args.no_preflight:
                    if args.include_local:
                        pre_res = await run_preflight(base_cfg)
                    else:
                        pre_cfg = serialize_target_config(
                            base_cfg, keep_connect_ips=bool(args.target_ip), cacert_pem=cacert_pem
                        )
                        pre_res = await clients[0].preflight(pre_cfg)
                    rc = _check_preflight(pre_res)
                    if rc is not None:
                        return pre_res, [], rc

                passes = _build_pass_configs(pre_res)
                runs: list[BenchmarkSummary] = []
                for idx, (label, run_cfg) in enumerate(passes):
                    if bigip_monitor is not None:
                        bigip_monitor.start_pass(args.warmup)
                    try:
                        s = await run_distributed_agents_pass(
                            label=label,
                            clients=clients,
                            cfg=run_cfg,
                            keep_connect_ips=bool(args.target_ip),
                            cacert_pem=cacert_pem,
                            include_local=args.include_local,
                            concurrency=args.concurrency,
                            workers=args.workers,
                            warmup_s=args.warmup,
                            duration_s=args.duration,
                            max_requests=args.requests,
                            max_samples=args.max_latency_samples,
                            console=console,
                            bigip_monitor=bigip_monitor,
                        )
                    except BaseException:
                        if bigip_monitor is not None:
                            bigip_monitor.abort_pass()
                        raise
                    if bigip_monitor is not None:
                        s.bigip_cpu = bigip_monitor.stop_pass(s.tps)
                    runs.append(s)
                    if console:
                        render_summary(console, s, mode=args.mode)
                    await _cooldown_if_needed_async(idx, len(passes))
                if console and len(runs) > 1:
                    render_comparison(console, runs)
                return pre_res, runs, 0
            finally:
                await asyncio.gather(*(c.close() for c in clients), return_exceptions=True)

        try:
            preflight_result, summaries, rc = asyncio.run(_orchestrate_agents())
        except Exception as exc:
            if console:
                console.print(f"[bold red]Cluster error:[/] {exc}")
            else:
                print(json.dumps({"error": f"Cluster error: {exc}"}))
            return 1
        if rc != 0:
            return rc

    elif ssh_hosts:
        async def _orchestrate_ssh() -> tuple[PreflightResult | None, list[BenchmarkSummary], int]:
            if args.ssh_sync:
                await sync_ssh_hosts(ssh_hosts, args.ssh_remote_dir, console)

            pre_res: PreflightResult | None = None
            if not args.no_preflight:
                if args.include_local:
                    pre_res = await run_preflight(base_cfg)
                else:
                    pre_res = await run_ssh_preflight(
                        ssh_hosts[0], args.ssh_remote_dir, args.ssh_uv, base_cfg, bool(args.target_ip)
                    )
                rc = _check_preflight(pre_res)
                if rc is not None:
                    return pre_res, [], rc

            passes = _build_pass_configs(pre_res)
            runs: list[BenchmarkSummary] = []
            for idx, (label, run_cfg) in enumerate(passes):
                if bigip_monitor is not None:
                    bigip_monitor.start_pass(args.warmup)
                try:
                    s = await run_distributed_ssh_pass(
                        label=label,
                        ssh_hosts=ssh_hosts,
                        remote_dir=args.ssh_remote_dir,
                        ssh_uv=args.ssh_uv,
                        cfg=run_cfg,
                        keep_target_ip=bool(args.target_ip),
                        include_local=args.include_local,
                        concurrency=args.concurrency,
                        workers=args.workers,
                        warmup_s=args.warmup,
                        duration_s=args.duration,
                        max_requests=args.requests,
                        max_samples=args.max_latency_samples,
                        console=console,
                    )
                except BaseException:
                    if bigip_monitor is not None:
                        bigip_monitor.abort_pass()
                    raise
                if bigip_monitor is not None:
                    s.bigip_cpu = bigip_monitor.stop_pass(s.tps)
                runs.append(s)
                if console:
                    render_summary(console, s, mode=args.mode)
                await _cooldown_if_needed_async(idx, len(passes))
            if console and len(runs) > 1:
                render_comparison(console, runs)
            return pre_res, runs, 0

        try:
            preflight_result, summaries, rc = asyncio.run(_orchestrate_ssh())
        except Exception as exc:
            if console:
                console.print(f"[bold red]SSH cluster error:[/] {exc}")
            else:
                print(json.dumps({"error": f"SSH cluster error: {exc}"}))
            return 1
        if rc != 0:
            return rc

    else:
        if not args.no_preflight:
            try:
                preflight_result = asyncio.run(run_preflight(base_cfg))
            except Exception as exc:
                if console:
                    console.print(f"[bold red]Preflight failed:[/] {exc}")
                else:
                    print(json.dumps({"error": f"Preflight failed: {exc}"}))
                return 1
            rc = _check_preflight(preflight_result)
            if rc is not None:
                return rc

        passes = _build_pass_configs(preflight_result)
        for idx, (label, run_cfg) in enumerate(passes):
            if bigip_monitor is not None:
                bigip_monitor.start_pass(args.warmup)
            try:
                summary = run_benchmark(
                    label=label,
                    cfg=run_cfg,
                    concurrency=args.concurrency,
                    workers=args.workers,
                    warmup_s=args.warmup,
                    duration_s=args.duration,
                    max_requests=args.requests,
                    console=console,
                    bigip_monitor=bigip_monitor,
                )
            except BaseException:
                if bigip_monitor is not None:
                    bigip_monitor.abort_pass()
                raise
            if bigip_monitor is not None:
                summary.bigip_cpu = bigip_monitor.stop_pass(summary.tps)
            summaries.append(summary)
            if console:
                render_summary(console, summary, mode=args.mode)
            _cooldown_if_needed(idx, len(passes))
        if console and len(summaries) > 1:
            render_comparison(console, summaries)

    host_count = (
        len(agent_endpoints) + (1 if args.include_local else 0)
        if agent_endpoints
        else (len(ssh_hosts) + (1 if args.include_local else 0) if ssh_hosts else 1)
    )
    payload = {
        "target": args.url,
        "mode": args.mode,
        "hosts_count": host_count,
        "concurrency_per_worker": args.concurrency,
        "workers_per_host": args.workers,
        "total_concurrency": args.concurrency * args.workers * host_count,
        "warmup_s": args.warmup,
        "preflight": asdict(preflight_result) if preflight_result else None,
        "results": [asdict(s) for s in summaries],
    }

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        if console:
            console.print(f"[dim]JSON report written to {args.json_out}[/]")

    if args.json:
        print(json.dumps(payload, indent=2))

    return 0 if all(s.succeeded > 0 for s in summaries) else 1


if __name__ == "__main__":
    raise SystemExit(main())
