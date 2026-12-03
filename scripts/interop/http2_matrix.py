#!/usr/bin/env python3
"""HTTP/2 bidirectional cross-validation matrix runner and metrics aggregator.

Axes:
  - server: h2spec (TLS/h2c) + curl (nghttp2) + h2load -> http2_probe --mode server
  - client: http2_probe --mode client / pool -> Nginx 1.31.3 (and Phase 3 Go Framer)
  - hpack:  http2jp/hpack-test-case <-> http2_hpack_probe via h2harness
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ILLEGAL_XML_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def deterministic_bytes(size: int, seed: int = 0x9E3779B97F4A7C15) -> bytes:
    """Matches fill_deterministic_bytes() in example/http2_probe.cpp."""
    state = seed & 0xFFFFFFFFFFFFFFFF
    out = bytearray(size)
    pos = 0
    while pos < size:
        state ^= (state >> 12) & 0xFFFFFFFFFFFFFFFF
        state ^= (state << 25) & 0xFFFFFFFFFFFFFFFF
        state ^= (state >> 27) & 0xFFFFFFFFFFFFFFFF
        word = (state * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF
        raw = struct.pack("<Q", word)
        take = min(8, size - pos)
        out[pos : pos + take] = raw[:take]
        pos += take
    return bytes(out)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            blk = f.read(65536)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


def alloc_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def cmd_first_line(cmd: list[str], env: dict[str, str] | None = None) -> str:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, env=env)
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        return lines[0] if lines else "unknown"
    except Exception:
        return "unknown"


def generate_self_signed_cert(work: Path) -> tuple[Path, Path]:
    cert = work / "server.crt"
    key = work / "server.key"
    if cert.exists() and key.exists():
        return cert, key
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


class ManagedProcesses:
    def __init__(self) -> None:
        self._procs: list[subprocess.Popen[Any]] = []

    def track(self, proc: subprocess.Popen[Any]) -> subprocess.Popen[Any]:
        self._procs.append(proc)
        return proc

    def stop(self, proc: subprocess.Popen[Any], timeout: float = 5.0) -> None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)

    def cleanup(self) -> None:
        for p in reversed(self._procs):
            if p.poll() is None:
                p.terminate()
        for p in reversed(self._procs):
            if p.poll() is None:
                try:
                    p.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=1.0)
        self._procs.clear()


def start_probe_server(
    procs: ManagedProcesses,
    probe_bin: Path,
    work: Path,
    name: str,
    extra_args: list[str],
) -> tuple[subprocess.Popen[Any], int, Path]:
    out_log = work / f"{name}.stdout"
    err_log = work / f"{name}.stderr"
    stats_file = work / f"{name}.stats.json"
    cmd = [str(probe_bin), "--mode", "server", "--listen", "127.0.0.1:0", "--stats-file", str(stats_file), *extra_args]
    out_f = open(out_log, "wb")
    err_f = open(err_log, "wb")
    proc = procs.track(subprocess.Popen(cmd, stdout=out_f, stderr=err_f))
    out_f.close()
    err_f.close()

    deadline = time.monotonic() + 5.0
    port: int | None = None
    while time.monotonic() < deadline:
        if out_log.exists():
            text = out_log.read_text(encoding="utf-8", errors="replace")
            for line in text.splitlines():
                if line.startswith("READY "):
                    port = int(json.loads(line[6:])["port"])
                    break
            if port is not None:
                break
        if proc.poll() is not None:
            err_text = err_log.read_text(encoding="utf-8", errors="replace")
            raise RuntimeError(f"http2_probe ({name}) exited prematurely: {err_text}")
        time.sleep(0.03)
    if port is None:
        err_text = err_log.read_text(encoding="utf-8", errors="replace")
        raise RuntimeError(f"timed out waiting for http2_probe ({name}) READY: {err_text}")
    return proc, port, stats_file


def start_nginx(
    procs: ManagedProcesses,
    nginx_bin: Path,
    work: Path,
    cert: Path,
    key: Path,
) -> tuple[subprocess.Popen[Any], dict[str, int], dict[str, tuple[int, str]]]:
    ng_dir = work / "nginx"
    html_dir = ng_dir / "html"
    logs_dir = ng_dir / "logs"
    tmp_dir = ng_dir / "tmp"
    for d in (html_dir, logs_dir, tmp_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Create deterministic static payload files for cross-implementation SHA-256 verification.
    payloads: dict[str, tuple[int, str]] = {}
    for fname, sz in [
        ("small.bin", 1024),
        ("mid.bin", 65536),
        ("mid256.bin", 262144),
        ("big.bin", 2 * 1024 * 1024),
    ]:
        data = deterministic_bytes(sz, seed=0x123456789ABCDEF0 ^ sz)
        fpath = html_dir / fname
        fpath.write_bytes(data)
        payloads[f"/{fname}"] = (sz, sha256_bytes(data))

    ports = {
        "tls": alloc_free_port(),
        "h2c": alloc_free_port(),
        "goaway": alloc_free_port(),
    }

    conf_path = ng_dir / "nginx.conf"
    conf_path.write_text(
        f"""
worker_processes 1;
daemon off;
pid {ng_dir}/nginx.pid;
error_log {logs_dir}/error.log warn;

events {{
    worker_connections 512;
}}

http {{
    access_log off;
    client_body_temp_path {tmp_dir}/body;
    proxy_temp_path {tmp_dir}/proxy;
    fastcgi_temp_path {tmp_dir}/fastcgi;
    uwsgi_temp_path {tmp_dir}/uwsgi;
    scgi_temp_path {tmp_dir}/scgi;

    default_type application/octet-stream;
    sendfile on;

    server {{
        listen 127.0.0.1:{ports["tls"]} ssl;
        http2 on;
        server_name localhost;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1.2 TLSv1.3;
        http2_max_concurrent_streams 128;

        root {html_dir};

        location /slow/ {{
            alias {html_dir}/;
            limit_rate 512k;
        }}
    }}

    server {{
        listen 127.0.0.1:{ports["h2c"]};
        http2 on;
        server_name localhost;
        http2_max_concurrent_streams 128;

        root {html_dir};
    }}

    server {{
        listen 127.0.0.1:{ports["goaway"]} ssl;
        http2 on;
        server_name localhost;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1.2 TLSv1.3;
        keepalive_requests 4;
        http2_max_concurrent_streams 16;

        root {html_dir};
    }}
}}
""",
        encoding="utf-8",
    )

    err_log = ng_dir / "stderr.log"
    err_f = open(err_log, "wb")
    proc = procs.track(
        subprocess.Popen([str(nginx_bin), "-p", str(ng_dir), "-c", str(conf_path)], stdout=err_f, stderr=err_f)
    )
    err_f.close()

    # Wait until all 3 ports accept TCP connections.
    deadline = time.monotonic() + 5.0
    for name, port in ports.items():
        ready = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"nginx exited prematurely: {err_log.read_text(errors='replace')}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        if not ready:
            raise RuntimeError(f"nginx port {name}={port} not ready: {err_log.read_text(errors='replace')}")

    return proc, ports, payloads


def load_exemptions(path: Path) -> dict[str, str]:
    exemptions: dict[str, str] = {}
    if not path.exists():
        return exemptions
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|", 1)]
        exemptions[parts[0]] = parts[1] if len(parts) > 1 else ""
    return exemptions


def parse_h2spec_junit(xml_path: Path, exemptions: dict[str, str]) -> dict[str, Any]:
    cleaned = ILLEGAL_XML_RE.sub("", xml_path.read_text(encoding="utf-8", errors="replace"))
    root = ET.fromstring(cleaned)
    total = 0
    passed = 0
    skipped = 0
    exempt_hits: list[dict[str, str]] = []
    unexpected_failures: list[dict[str, str]] = []

    for suite in root.findall(".//testsuite"):
        suite_id = suite.attrib.get("package", "").strip()
        for idx, tc in enumerate(suite.findall("testcase"), start=1):
            total += 1
            classname = tc.attrib.get("classname", "").strip()
            name = tc.attrib.get("name", "").strip()
            desc = name or classname
            case_id = f"{suite_id}/{idx}" if suite_id else f"{classname}/{idx}"
            failure = tc.find("failure")
            error = tc.find("error")
            skip_el = tc.find("skipped")
            if skip_el is not None:
                skipped += 1
                if case_id in exemptions:
                    exempt_hits.append({"id": case_id, "reason": exemptions[case_id]})
                continue
            if failure is not None or error is not None:
                el = failure if failure is not None else error
                msg = (el.text or el.attrib.get("message") or "").strip()
                if case_id in exemptions:
                    exempt_hits.append({"id": case_id, "reason": exemptions[case_id], "observed": msg})
                else:
                    unexpected_failures.append({"id": case_id, "name": desc, "detail": msg})
            else:
                passed += 1
    applicable = total - len(exempt_hits) - skipped
    rate = (passed / applicable) if applicable > 0 else 0.0
    return {
        "total": total,
        "passed": passed,
        "skipped": skipped,
        "exempt_hits": exempt_hits,
        "unexpected_failures": unexpected_failures,
        "applicable": applicable,
        "pass_rate": rate,
    }


SANITIZER_RE = re.compile(
    r"(ERROR:\s*(AddressSanitizer|LeakSanitizer|ThreadSanitizer|MemorySanitizer)|"
    r"SUMMARY:\s*(AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer)|"
    r"runtime error:)",
    re.IGNORECASE,
)


def read_json_optional(path: Path) -> dict[str, Any]:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


class MatrixRunner:
    def __init__(self, args: argparse.Namespace, repo_root: Path, work: Path) -> None:
        self.args = args
        self.repo_root = repo_root
        self.work = work
        self.tools_dir = repo_root / "temp" / "http2-interop-tools"
        self.probe_bin = Path(args.probe)
        self.hpack_probe_bin = Path(args.hpack_probe)
        self.h2spec_bin = self.tools_dir / "h2spec"
        self.harness_bin = self.tools_dir / "h2harness"
        self.hpack_corpus = self.tools_dir / "hpack-test-case"
        self.nginx_bin = repo_root / "temp" / "nginx-install" / "sbin" / "nginx"
        self.h2load_bin = repo_root / "temp" / "http-bench-tools" / "root" / "usr" / "bin" / "h2load"
        self.h2load_libdir = repo_root / "temp" / "http-bench-tools" / "root" / "usr" / "lib" / "x86_64-linux-gnu"
        self.exemptions = load_exemptions(repo_root / "scripts" / "interop" / "http2_h2spec_exemptions.txt")
        self.filter_re = re.compile(args.filter) if args.filter else None

        self.procs = ManagedProcesses()
        self.cases: list[dict[str, Any]] = []
        self.m1: dict[str, Any] = {}
        self.stream_integrity_mismatches = 0
        self.flow_control_stalls = 0
        self.goaway_inflight_losses = 0
        self.pool_failover_passed = 0
        self.pool_failover_total = 0
        self.neg_l1_passed = 0
        self.neg_l1_total = 0
        self.neg_l2_passed = 0
        self.neg_l2_total = 0
        self.l2_mismatches: list[dict[str, str]] = []
        self.client_conf_passed = 0
        self.client_conf_total = 0
        self.dangling_streams = 0
        self.post_close_open_conns = 0
        self.graceful_drain_max_ms = 0
        self.sanitizer_findings: list[dict[str, str]] = []

    def scan_sanitizer_text(self, source: str, text: str) -> None:
        if not text:
            return
        for line in text.splitlines():
            if SANITIZER_RE.search(line):
                self.sanitizer_findings.append({"source": source, "line": line.strip()[:300]})
                break

    def wants_case(self, case_id: str, axis: str, peer: str) -> bool:
        if self.args.axis != "all" and self.args.axis != axis:
            return False
        if self.args.peer != "all" and self.args.peer != peer:
            return False
        if self.filter_re and not self.filter_re.search(case_id):
            return False
        return True

    def record_case(
        self,
        case_id: str,
        axis: str,
        peer: str,
        domain: str,
        ok: bool,
        elapsed_ms: int,
        detail: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        item: dict[str, Any] = {
            "id": case_id,
            "axis": axis,
            "peer": peer,
            "domain": domain,
            "status": "pass" if ok else "fail",
            "elapsed_ms": elapsed_ms,
            "detail": detail,
        }
        if extra:
            item.update(extra)
        self.cases.append(item)
        tag = "PASS" if ok else "FAIL"
        print(f"  [{tag}] {case_id:9s} ({axis:6s}/{peer:7s}/{domain}) {elapsed_ms:4d}ms  {detail}")

    def run_curl(self, extra_args: list[str], out_path: Path | None = None, timeout: float = 15.0) -> tuple[int, dict[str, str], str]:
        cmd = [
            "curl",
            "-sS",
            "--noproxy",
            "127.0.0.1,localhost",
            "--max-time",
            str(int(timeout)),
            "-w",
            "\n__META__ %{http_version} %{http_code} %{size_download}",
            "-o",
            str(out_path) if out_path else "/dev/null",
            *extra_args,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        meta: dict[str, str] = {}
        for line in reversed(res.stdout.splitlines()):
            if line.startswith("__META__ "):
                parts = line.split()
                if len(parts) >= 4:
                    meta = {"http_version": parts[1], "http_code": parts[2], "size_download": parts[3]}
                break
        return res.returncode, meta, res.stderr.strip()

    def run_probe_client(self, mode: str, args: list[str], timeout: float = 20.0) -> tuple[int, dict[str, Any] | None, str]:
        cmd = [str(self.probe_bin), "--mode", mode, *args]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        self.scan_sanitizer_text(f"probe-{mode}", res.stderr)
        parsed = None
        for line in res.stdout.splitlines():
            line = line.strip()
            if line.startswith("{"):
                parsed = json.loads(line)
                break
        return res.returncode, parsed, res.stderr.strip()

    # ---------------- Axis A: Server ----------------

    def run_server_h2spec(self, cert: Path, key: Path) -> None:
        for cid, mode in [("S-D7-01", "tls"), ("S-D7-02", "h2c")]:
            if not self.wants_case(cid, "server", "h2spec"):
                continue
            junit_file = self.work / f"{cid}.junit.xml"
            log_file = self.work / f"{cid}.h2spec.log"
            srv_args = ["--allow-http1", "0", "--idle-timeout-ms", "5000", "--read-timeout-ms", "5000", "--write-timeout-ms", "5000"]
            h2s_args = ["-h", "127.0.0.1", "-o", "3", "-j", str(junit_file)]
            if mode == "tls":
                srv_args += ["--cert", str(cert), "--key", str(key)]
                h2s_args += ["-t", "-k"]

            t0 = time.monotonic()
            proc, port, stats_file = start_probe_server(self.procs, self.probe_bin, self.work, cid, srv_args)
            with open(log_file, "wb") as lf:
                subprocess.run([str(self.h2spec_bin), "-p", str(port), *h2s_args], stdout=lf, stderr=subprocess.STDOUT)
            self.procs.stop(proc)
            elapsed_ms = int((time.monotonic() - t0) * 1000)

            st = read_json_optional(stats_file)
            dangling = max(0, int(st.get("active_requests", 0)))
            drain_ms = int(st.get("drain_ms", 0))
            self.dangling_streams += dangling
            self.graceful_drain_max_ms = max(self.graceful_drain_max_ms, drain_ms)

            res = parse_h2spec_junit(junit_file, self.exemptions)
            metric_key = "server_h2spec_tls_pass_rate" if mode == "tls" else "server_h2spec_h2c_pass_rate"
            self.m1[metric_key] = round(res["pass_rate"], 6)
            self.m1[f"h2spec_{mode}_total"] = res["total"]
            self.m1[f"h2spec_{mode}_passed"] = res["passed"]
            self.m1[f"h2spec_{mode}_exempt"] = len(res["exempt_hits"])
            self.m1[f"h2spec_{mode}_failed"] = len(res["unexpected_failures"])

            ok = len(res["unexpected_failures"]) == 0
            detail = (
                f"{res['passed']}/{res['applicable']} passed "
                f"(total={res['total']}, exempt={len(res['exempt_hits'])}, fail={len(res['unexpected_failures'])}, "
                f"drain={drain_ms}ms, active={dangling})"
            )
            self.record_case(
                cid,
                "server",
                "h2spec",
                "D7",
                ok,
                elapsed_ms,
                detail,
                {
                    "total": res["total"],
                    "passed": res["passed"],
                    "exempt": len(res["exempt_hits"]),
                    "failed": len(res["unexpected_failures"]),
                    "unexpected_failures": res["unexpected_failures"],
                },
            )
            if self.args.verbose or not ok:
                for fitem in res["unexpected_failures"]:
                    first_ln = fitem["detail"].splitlines()[0] if fitem["detail"] else ""
                    print(f"      FAIL {fitem['id']}: {fitem['name']} -- {first_ln}")

    def run_server_curl_and_h2load(self, cert: Path, key: Path) -> None:
        need_tls_alpn = any(
            self.wants_case(c, "server", "curl")
            for c in ("S-D1-01", "S-D1-02", "S-D1-03", "S-D2-01", "S-D2-02", "S-D2-03")
        ) or self.wants_case("S-D6-01", "server", "h2load")

        if need_tls_alpn:
            proc, port, stats_file = start_probe_server(
                self.procs,
                self.probe_bin,
                self.work,
                "srv-tls-alpn",
                ["--cert", str(cert), "--key", str(key), "--allow-http1", "1", "--workers", "2"],
            )
            try:
                # S-D1-01: TLS 1.3 ALPN h2
                if self.wants_case("S-D1-01", "server", "curl"):
                    t0 = time.monotonic()
                    out = self.work / "S-D1-01.body"
                    rc, meta, err = self.run_curl(
                        ["--cacert", str(cert), "--http2", "--tlsv1.3", f"https://localhost:{port}/ping"], out
                    )
                    body = out.read_text(errors="replace") if out.exists() else ""
                    ok = rc == 0 and meta.get("http_version") == "2" and meta.get("http_code") == "200" and body == "ok"
                    if not ok:
                        self.stream_integrity_mismatches += 1
                    self.record_case(
                        "S-D1-01",
                        "server",
                        "curl",
                        "D1",
                        ok,
                        int((time.monotonic() - t0) * 1000),
                        f"tls1.3 ver={meta.get('http_version')} code={meta.get('http_code')} body={body!r} {err}",
                    )

                # S-D1-02: TLS 1.2 ALPN h2
                if self.wants_case("S-D1-02", "server", "curl"):
                    t0 = time.monotonic()
                    out = self.work / "S-D1-02.body"
                    rc, meta, err = self.run_curl(
                        ["--cacert", str(cert), "--http2", "--tlsv1.2", "--tls-max", "1.2", f"https://localhost:{port}/ping"],
                        out,
                    )
                    body = out.read_text(errors="replace") if out.exists() else ""
                    ok = rc == 0 and meta.get("http_version") == "2" and meta.get("http_code") == "200" and body == "ok"
                    if not ok:
                        self.stream_integrity_mismatches += 1
                    self.record_case(
                        "S-D1-02",
                        "server",
                        "curl",
                        "D1",
                        ok,
                        int((time.monotonic() - t0) * 1000),
                        f"tls1.2 ver={meta.get('http_version')} code={meta.get('http_code')} body={body!r} {err}",
                    )

                # S-D1-03: TLS downgrade to HTTP/1.1 when allow_http1=1
                if self.wants_case("S-D1-03", "server", "curl"):
                    t0 = time.monotonic()
                    out = self.work / "S-D1-03.body"
                    rc, meta, err = self.run_curl(
                        ["--cacert", str(cert), "--http1.1", f"https://localhost:{port}/ping"], out
                    )
                    body = out.read_text(errors="replace") if out.exists() else ""
                    ok = rc == 0 and meta.get("http_version") == "1.1" and meta.get("http_code") == "200" and body == "ok"
                    if not ok:
                        self.stream_integrity_mismatches += 1
                    self.record_case(
                        "S-D1-03",
                        "server",
                        "curl",
                        "D1",
                        ok,
                        int((time.monotonic() - t0) * 1000),
                        f"downgrade ver={meta.get('http_version')} code={meta.get('http_code')} {err}",
                    )

                # S-D2-01: GET /ping + HEAD /bytes?size=65536
                if self.wants_case("S-D2-01", "server", "curl"):
                    t0 = time.monotonic()
                    out_get = self.work / "S-D2-01-get.body"
                    out_head = self.work / "S-D2-01-head.body"
                    hdr_head = self.work / "S-D2-01-head.hdr"
                    rc1, m1, e1 = self.run_curl(["--cacert", str(cert), "--http2", f"https://localhost:{port}/ping"], out_get)
                    rc2, m2, e2 = self.run_curl(
                        ["--cacert", str(cert), "--http2", "-I", "-D", str(hdr_head), f"https://localhost:{port}/bytes?size=65536"],
                        out_head,
                    )
                    hdr_text = hdr_head.read_text(errors="replace").lower() if hdr_head.exists() else ""
                    ok = (
                        rc1 == 0
                        and m1.get("http_version") == "2"
                        and m1.get("http_code") == "200"
                        and out_get.read_text(errors="replace") == "ok"
                        and rc2 == 0
                        and m2.get("http_version") == "2"
                        and m2.get("http_code") == "200"
                        and m2.get("size_download") == "0"
                        and "content-length: 65536" in hdr_text
                    )
                    if not ok:
                        self.stream_integrity_mismatches += 1
                    self.record_case(
                        "S-D2-01",
                        "server",
                        "curl",
                        "D2",
                        ok,
                        int((time.monotonic() - t0) * 1000),
                        f"get={m1.get('http_code')} head={m2.get('http_code')} head_bytes={m2.get('size_download')} {e1} {e2}".strip(),
                    )

                # S-D2-02: GET 2 MiB cross-window stream
                if self.wants_case("S-D2-02", "server", "curl"):
                    t0 = time.monotonic()
                    size = 2 * 1024 * 1024
                    expected_sha = sha256_bytes(deterministic_bytes(size))
                    out = self.work / "S-D2-02.body"
                    rc, meta, err = self.run_curl(
                        ["--cacert", str(cert), "--http2", f"https://localhost:{port}/bytes?size={size}&chunk=24576"],
                        out,
                    )
                    got_size = out.stat().st_size if out.exists() else 0
                    got_sha = sha256_file(out) if out.exists() else ""
                    ok = rc == 0 and meta.get("http_version") == "2" and meta.get("http_code") == "200" and got_size == size and got_sha == expected_sha
                    if not ok:
                        self.stream_integrity_mismatches += 1
                    self.record_case(
                        "S-D2-02",
                        "server",
                        "curl",
                        "D2",
                        ok,
                        int((time.monotonic() - t0) * 1000),
                        f"bytes={got_size}/{size} sha_match={got_sha == expected_sha} {err}".strip(),
                    )

                # S-D2-03: POST /echo 1 MiB upload
                if self.wants_case("S-D2-03", "server", "curl"):
                    t0 = time.monotonic()
                    size = 1024 * 1024
                    payload = deterministic_bytes(size, seed=0xCAFEBABE12345678)
                    expected_sha = sha256_bytes(payload)
                    up_file = self.work / "S-D2-03.in"
                    up_file.write_bytes(payload)
                    out = self.work / "S-D2-03.out"
                    rc, meta, err = self.run_curl(
                        [
                            "--cacert",
                            str(cert),
                            "--http2",
                            "-X",
                            "POST",
                            "-H",
                            "Expect:",
                            "--data-binary",
                            f"@{up_file}",
                            f"https://localhost:{port}/echo",
                        ],
                        out,
                    )
                    got_size = out.stat().st_size if out.exists() else 0
                    got_sha = sha256_file(out) if out.exists() else ""
                    ok = rc == 0 and meta.get("http_version") == "2" and meta.get("http_code") == "200" and got_size == size and got_sha == expected_sha
                    if not ok:
                        self.stream_integrity_mismatches += 1
                    self.record_case(
                        "S-D2-03",
                        "server",
                        "curl",
                        "D2",
                        ok,
                        int((time.monotonic() - t0) * 1000),
                        f"echo_bytes={got_size}/{size} sha_match={got_sha == expected_sha} {err}".strip(),
                    )

                # S-D6-01: h2load 32 concurrent streams on 1 connection
                if self.wants_case("S-D6-01", "server", "h2load"):
                    if self.h2load_bin.exists():
                        t0 = time.monotonic()
                        env = os.environ.copy()
                        env["LD_LIBRARY_PATH"] = f"{self.h2load_libdir}:{env.get('LD_LIBRARY_PATH', '')}"
                        res = subprocess.run(
                            [str(self.h2load_bin), "-c", "1", "-m", "32", "-n", "128", f"https://127.0.0.1:{port}/bytes?size=16384"],
                            capture_output=True,
                            text=True,
                            env=env,
                            timeout=20,
                        )
                        combined = res.stdout + "\n" + res.stderr
                        m = re.search(r"(\d+)\s+succeeded,\s+(\d+)\s+failed,\s+(\d+)\s+errored,\s+(\d+)\s+timeout", combined)
                        ok = res.returncode == 0 and m is not None and m.groups() == ("128", "0", "0", "0")
                        if not ok:
                            self.stream_integrity_mismatches += 1
                        summary_line = m.group(0) if m else combined.strip().splitlines()[-1]
                        self.record_case(
                            "S-D6-01",
                            "server",
                            "h2load",
                            "D6",
                            ok,
                            int((time.monotonic() - t0) * 1000),
                            f"c=1 m=32 n=128 {summary_line}",
                        )
            finally:
                self.procs.stop(proc)
                st = read_json_optional(stats_file)
                self.dangling_streams += max(0, int(st.get("active_requests", 0)))
                self.graceful_drain_max_ms = max(self.graceful_drain_max_ms, int(st.get("drain_ms", 0)))

        # S-D1-04: TLS allow_http1=0 rejects HTTP/1.1 client
        if self.wants_case("S-D1-04", "server", "curl"):
            proc, port, stats_file = start_probe_server(
                self.procs,
                self.probe_bin,
                self.work,
                "srv-tls-h2only",
                ["--cert", str(cert), "--key", str(key), "--allow-http1", "0"],
            )
            try:
                t0 = time.monotonic()
                rc, meta, err = self.run_curl(["--cacert", str(cert), "--http1.1", f"https://localhost:{port}/ping"])
                self.neg_l1_total += 1
                ok = rc != 0
                if ok:
                    self.neg_l1_passed += 1
                self.record_case(
                    "S-D1-04",
                    "server",
                    "curl",
                    "D1",
                    ok,
                    int((time.monotonic() - t0) * 1000),
                    f"h2_only rejected http/1.1 rc={rc}",
                    {"l1_ok": ok},
                )
            finally:
                self.procs.stop(proc)
                st = read_json_optional(stats_file)
                self.dangling_streams += max(0, int(st.get("active_requests", 0)))

        # S-D1-05: Plaintext h2c prior-knowledge
        if self.wants_case("S-D1-05", "server", "curl"):
            proc, port, stats_file = start_probe_server(
                self.procs,
                self.probe_bin,
                self.work,
                "srv-h2c",
                ["--allow-http1", "0"],
            )
            try:
                t0 = time.monotonic()
                out = self.work / "S-D1-05.body"
                rc, meta, err = self.run_curl(["--http2-prior-knowledge", f"http://127.0.0.1:{port}/ping"], out)
                body = out.read_text(errors="replace") if out.exists() else ""
                ok = rc == 0 and meta.get("http_version") == "2" and meta.get("http_code") == "200" and body == "ok"
                if not ok:
                    self.stream_integrity_mismatches += 1
                self.record_case(
                    "S-D1-05",
                    "server",
                    "curl",
                    "D1",
                    ok,
                    int((time.monotonic() - t0) * 1000),
                    f"h2c ver={meta.get('http_version')} code={meta.get('http_code')} body={body!r} {err}".strip(),
                )
            finally:
                self.procs.stop(proc)
                st = read_json_optional(stats_file)
                self.dangling_streams += max(0, int(st.get("active_requests", 0)))

    # ---------------- Axis B: Client / Pool -> Nginx ----------------

    def run_client_nginx(self, cert: Path, key: Path) -> None:
        nginx_cases = ("C-D1-01", "C-D1-02", "C-D1-03", "C-D2-01", "C-D5-03", "C-D6-01", "C-D6-06", "C-D6-07")
        if not any(self.wants_case(c, "client", "nginx") for c in nginx_cases):
            return
        if not self.nginx_bin.exists():
            raise RuntimeError(f"nginx binary missing at {self.nginx_bin} (run scripts/build_nginx.sh)")

        proc, ports, payloads = start_nginx(self.procs, self.nginx_bin, self.work, cert, key)
        try:
            small_sz, small_sha = payloads["/small.bin"]
            mid_sz, mid_sha = payloads["/mid.bin"]
            mid256_sz, mid256_sha = payloads["/mid256.bin"]
            big_sz, big_sha = payloads["/big.bin"]

            def check_single_get(case_id: str, domain: str, extra_args: list[str], path: str, want_sz: int, want_sha: str, label: str) -> None:
                t0 = time.monotonic()
                rc, data, err = self.run_probe_client("client", [*extra_args, "--path", path])
                elapsed = int((time.monotonic() - t0) * 1000)
                if data:
                    self.dangling_streams += int(data.get("dangling_streams", 0))
                s0 = data["streams"][0] if data and data.get("streams") else {}
                ok = (
                    rc == 0
                    and data is not None
                    and data.get("connect_ok") is True
                    and s0.get("ok") is True
                    and s0.get("status_code") == 200
                    and s0.get("body_bytes") == want_sz
                    and s0.get("body_sha256") == want_sha
                )
                if not ok:
                    self.stream_integrity_mismatches += 1
                    if domain == "D5":
                        self.flow_control_stalls += 1
                self.record_case(
                    case_id,
                    "client",
                    "nginx",
                    domain,
                    ok,
                    elapsed,
                    f"{label} code={s0.get('status_code')} bytes={s0.get('body_bytes')}/{want_sz} sha_match={s0.get('body_sha256') == want_sha} err={s0.get('err', err)}",
                )

            if self.wants_case("C-D1-01", "client", "nginx"):
                check_single_get(
                    "C-D1-01",
                    "D1",
                    ["--host", "127.0.0.1", "--port", str(ports["tls"]), "--tls", "--ca", str(cert), "--sni", "localhost", "--tls-min", "1.3", "--tls-max", "1.3"],
                    "/small.bin",
                    small_sz,
                    small_sha,
                    "tls1.3",
                )

            if self.wants_case("C-D1-02", "client", "nginx"):
                check_single_get(
                    "C-D1-02",
                    "D1",
                    ["--host", "127.0.0.1", "--port", str(ports["tls"]), "--tls", "--ca", str(cert), "--sni", "localhost", "--tls-min", "1.2", "--tls-max", "1.2"],
                    "/small.bin",
                    small_sz,
                    small_sha,
                    "tls1.2",
                )

            if self.wants_case("C-D1-03", "client", "nginx"):
                check_single_get(
                    "C-D1-03",
                    "D1",
                    ["--host", "127.0.0.1", "--port", str(ports["h2c"]), "--sni", "localhost"],
                    "/small.bin",
                    small_sz,
                    small_sha,
                    "h2c",
                )

            if self.wants_case("C-D2-01", "client", "nginx"):
                t0 = time.monotonic()
                base = ["--host", "127.0.0.1", "--port", str(ports["tls"]), "--tls", "--ca", str(cert), "--sni", "localhost"]
                rc1, d1, e1 = self.run_probe_client("client", [*base, "--method", "HEAD", "--path", "/mid.bin"])
                rc2, d2, e2 = self.run_probe_client("client", [*base, "--method", "GET", "--path", "/big.bin"])
                elapsed = int((time.monotonic() - t0) * 1000)
                if d1:
                    self.dangling_streams += int(d1.get("dangling_streams", 0))
                if d2:
                    self.dangling_streams += int(d2.get("dangling_streams", 0))
                s1 = d1["streams"][0] if d1 and d1.get("streams") else {}
                s2 = d2["streams"][0] if d2 and d2.get("streams") else {}
                ok = (
                    rc1 == 0
                    and s1.get("status_code") == 200
                    and s1.get("body_bytes") == 0
                    and rc2 == 0
                    and s2.get("status_code") == 200
                    and s2.get("body_bytes") == big_sz
                    and s2.get("body_sha256") == big_sha
                )
                if not ok:
                    self.stream_integrity_mismatches += 1
                self.record_case(
                    "C-D2-01",
                    "client",
                    "nginx",
                    "D2",
                    ok,
                    elapsed,
                    f"head_bytes={s1.get('body_bytes')} big_bytes={s2.get('body_bytes')}/{big_sz} sha_match={s2.get('body_sha256') == big_sha} {e1} {e2}".strip(),
                )

            if self.wants_case("C-D5-03", "client", "nginx"):
                check_single_get(
                    "C-D5-03",
                    "D5",
                    [
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(ports["tls"]),
                        "--tls",
                        "--ca",
                        str(cert),
                        "--sni",
                        "localhost",
                        "--initial-stream-recv-window",
                        "8192",
                        "--timeout-ms",
                        "15000",
                    ],
                    "/slow/mid256.bin",
                    mid256_sz,
                    mid256_sha,
                    "win=8KiB limit_rate=512k",
                )

            if self.wants_case("C-D6-01", "client", "nginx"):
                t0 = time.monotonic()
                rc, data, err = self.run_probe_client(
                    "client",
                    [
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(ports["tls"]),
                        "--tls",
                        "--ca",
                        str(cert),
                        "--sni",
                        "localhost",
                        "--concurrency",
                        "32",
                        "--repeat",
                        "1",
                        "--path",
                        "/small.bin",
                        "--path",
                        "/mid.bin",
                        "--path",
                        "/big.bin",
                        "--timeout-ms",
                        "15000",
                    ],
                    timeout=25.0,
                )
                elapsed = int((time.monotonic() - t0) * 1000)
                if data:
                    self.dangling_streams += int(data.get("dangling_streams", 0))
                streams = data.get("streams", []) if data else []
                mismatches = 0
                for s in streams:
                    want_sz, want_sha = payloads.get(s.get("path", ""), (-1, ""))
                    if not (s.get("ok") and s.get("status_code") == 200 and s.get("body_bytes") == want_sz and s.get("body_sha256") == want_sha):
                        mismatches += 1
                self.stream_integrity_mismatches += mismatches
                ok = rc == 0 and len(streams) == 32 and mismatches == 0
                self.record_case(
                    "C-D6-01",
                    "client",
                    "nginx",
                    "D6",
                    ok,
                    elapsed,
                    f"32_concurrent_streams ok={32 - mismatches}/32 mismatches={mismatches} {err}".strip(),
                )

            if self.wants_case("C-D6-06", "client", "nginx"):
                t0 = time.monotonic()
                rc, data, err = self.run_probe_client(
                    "pool",
                    [
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(ports["goaway"]),
                        "--tls",
                        "--ca",
                        str(cert),
                        "--sni",
                        "localhost",
                        "--path",
                        "/small.bin",
                        "--max-connections-per-group",
                        "2",
                        "--concurrency",
                        "1",
                        "--repeat",
                        "12",
                        "--stagger-ms",
                        "10",
                    ],
                )
                elapsed = int((time.monotonic() - t0) * 1000)
                streams = data.get("streams", []) if data else []
                ok_streams = sum(1 for s in streams if s.get("ok") and s.get("status_code") == 200 and s.get("body_sha256") == small_sha)
                distinct_ports = int(data.get("distinct_local_ports", 0)) if data else 0
                post_conns = int(data.get("post_join_conn_total", 1)) if data else 1
                post_idle = int(data.get("post_join_idle_total", 1)) if data else 1
                self.post_close_open_conns += post_conns + post_idle
                self.pool_failover_total += 1
                ok = rc == 0 and ok_streams == 12 and distinct_ports >= 3 and post_conns == 0 and post_idle == 0
                if ok:
                    self.pool_failover_passed += 1
                else:
                    self.stream_integrity_mismatches += 12 - ok_streams
                self.record_case(
                    "C-D6-06",
                    "client",
                    "nginx",
                    "D6",
                    ok,
                    elapsed,
                    f"goaway_failover ok={ok_streams}/12 distinct_ports={distinct_ports} dials={data.get('dials_total') if data else '?'} post_conns={post_conns} {err}".strip(),
                )

            if self.wants_case("C-D6-07", "client", "nginx"):
                t0 = time.monotonic()
                rc, data, err = self.run_probe_client(
                    "pool",
                    [
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(ports["tls"]),
                        "--tls",
                        "--ca",
                        str(cert),
                        "--sni",
                        "localhost",
                        "--path",
                        "/small.bin",
                        "--concurrency",
                        "2",
                        "--repeat",
                        "1",
                        "--pool-idle-timeout-ms",
                        "150",
                        "--sleep-after-ms",
                        "450",
                    ],
                )
                elapsed = int((time.monotonic() - t0) * 1000)
                streams = data.get("streams", []) if data else []
                ok_streams = sum(1 for s in streams if s.get("ok") and s.get("status_code") == 200 and s.get("body_sha256") == small_sha)
                pre_conns = int(data.get("pre_shutdown_conn_total", 1)) if data else 1
                post_conns = int(data.get("post_join_conn_total", 1)) if data else 1
                post_idle = int(data.get("post_join_idle_total", 1)) if data else 1
                self.post_close_open_conns += post_conns + post_idle
                ok = rc == 0 and ok_streams == 2 and pre_conns == 0 and post_conns == 0 and post_idle == 0
                self.record_case(
                    "C-D6-07",
                    "client",
                    "nginx",
                    "D6",
                    ok,
                    elapsed,
                    f"idle_reap ok={ok_streams}/2 pre_shutdown_conns={pre_conns} post_join_conns={post_conns} {err}".strip(),
                )
        finally:
            self.procs.stop(proc)

    def start_harness_server(self, case_id: str, cert: Path | None = None, key: Path | None = None) -> tuple[subprocess.Popen[Any], int, Path]:
        out_log = self.work / f"hsrv-{case_id}.stdout"
        err_log = self.work / f"hsrv-{case_id}.stderr"
        rep_file = self.work / f"hsrv-{case_id}.json"
        cmd = [str(self.harness_bin), "server", "--case", case_id, "--listen", "127.0.0.1:0", "--out", str(rep_file)]
        if cert and key:
            cmd += ["--cert", str(cert), "--key", str(key)]
        out_f = open(out_log, "wb")
        err_f = open(err_log, "wb")
        proc = self.procs.track(subprocess.Popen(cmd, stdout=out_f, stderr=err_f))
        out_f.close()
        err_f.close()

        deadline = time.monotonic() + 5.0
        port: int | None = None
        while time.monotonic() < deadline:
            if out_log.exists():
                for line in out_log.read_text(errors="replace").splitlines():
                    if line.startswith("READY "):
                        port = int(json.loads(line[6:])["port"])
                        break
                if port is not None:
                    break
            if proc.poll() is not None:
                raise RuntimeError(f"h2harness server ({case_id}) exited early: {err_log.read_text(errors='replace')}")
            time.sleep(0.02)
        if port is None:
            raise RuntimeError(f"timed out waiting for h2harness server ({case_id}) READY")
        return proc, port, rep_file

    def run_harness_client(self, case_id: str, port: int, cert: Path | None = None) -> tuple[int, dict[str, Any]]:
        rep_file = self.work / f"hcli-{case_id}.json"
        cmd = [str(self.harness_bin), "client", "--case", case_id, "--target", f"127.0.0.1:{port}", "--out", str(rep_file)]
        if cert:
            cmd += ["--tls", "--ca", str(cert)]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return res.returncode, read_json_optional(rep_file)

    def record_l1_l2(self, case_id: str, l1_ok: bool, expected_code: str, observed_code: str) -> bool:
        self.neg_l1_total += 1
        if l1_ok:
            self.neg_l1_passed += 1
        self.neg_l2_total += 1
        l2_ok = bool(observed_code) and observed_code == expected_code
        if l2_ok:
            self.neg_l2_passed += 1
        else:
            self.l2_mismatches.append({
                "case_id": case_id,
                "expected": expected_code,
                "observed": observed_code or "NO_ERROR_FRAME",
            })
        return l2_ok

    def run_server_go_framer(self, cert: Path, key: Path) -> None:
        # Group 1: Standard TLS h2 server (allow_http1=0, enable_connect_protocol=1)
        std_cases = [
            ("S-D2-04", "D2"),
            ("S-D3-01", "D3"),
            ("S-D3-02", "D3"),
            ("S-D3-03", "D3"),
            ("S-D3-04", "D3"),
            ("S-D3-05", "D3"),
            ("S-D4-01", "D4"),
            ("S-D4-02", "D4"),
            ("S-D4-03", "D4"),
            ("S-D4-04", "D4"),
            ("S-D4-05-enabled", "D4"),
            ("S-D5-01", "D5"),
            ("S-D5-02", "D5"),
            ("S-D5-03", "D5"),
            ("S-D6-02", "D6"),
            ("S-D6-03", "D6"),
            ("S-D7-03", "D7"),
            ("S-D7-04", "D7"),
            ("S-D7-05", "D7"),
            ("S-D8-01", "D8"),
        ]
        if any(self.wants_case(cid, "server", "go-framer") for cid, _ in std_cases):
            proc, port, stats_file = start_probe_server(
                self.procs,
                self.probe_bin,
                self.work,
                "srv-go-std",
                ["--cert", str(cert), "--key", str(key), "--allow-http1", "0", "--enable-connect-protocol", "1"],
            )
            try:
                for cid, dom in std_cases:
                    if not self.wants_case(cid, "server", "go-framer"):
                        continue
                    t0 = time.monotonic()
                    rc, rep = self.run_harness_client(cid, port, cert)
                    elapsed = int((time.monotonic() - t0) * 1000)
                    ok = rc == 0 and bool(rep.get("ok"))
                    extra: dict[str, Any] = {}
                    if "l1_ok" in rep:
                        l1_ok = bool(rep["l1_ok"])
                        if rep.get("expected_code"):
                            l2_ok = self.record_l1_l2(cid, l1_ok, rep["expected_code"], rep.get("observed_code", ""))
                            extra["l1_ok"] = l1_ok
                            extra["l2_ok"] = l2_ok
                        else:
                            self.neg_l1_total += 1
                            if l1_ok:
                                self.neg_l1_passed += 1
                            extra["l1_ok"] = l1_ok
                    elif not ok:
                        if dom == "D5":
                            self.flow_control_stalls += 1
                        else:
                            self.stream_integrity_mismatches += 1
                    self.record_case(cid, "server", "go-framer", dom, ok, elapsed, rep.get("detail", f"rc={rc}"), extra)
            finally:
                self.procs.stop(proc)
                st = read_json_optional(stats_file)
                self.dangling_streams += max(0, int(st.get("active_requests", 0)))
                self.graceful_drain_max_ms = max(self.graceful_drain_max_ms, int(st.get("drain_ms", 0)))

        # S-D1-06: Plaintext h2c bad preface
        if self.wants_case("S-D1-06", "server", "go-framer"):
            proc, port, stats_file = start_probe_server(self.procs, self.probe_bin, self.work, "srv-go-badpref", ["--allow-http1", "0"])
            try:
                t0 = time.monotonic()
                rc, rep = self.run_harness_client("S-D1-06", port, None)
                elapsed = int((time.monotonic() - t0) * 1000)
                ok = rc == 0 and bool(rep.get("ok"))
                self.neg_l1_total += 1
                if ok:
                    self.neg_l1_passed += 1
                self.record_case("S-D1-06", "server", "go-framer", "D1", ok, elapsed, rep.get("detail", ""), {"l1_ok": ok})
            finally:
                self.procs.stop(proc)
                st = read_json_optional(stats_file)
                self.dangling_streams += max(0, int(st.get("active_requests", 0)))

        # S-D3-06: Small max_header_field_size=512 rejects oversized request header
        if self.wants_case("S-D3-06", "server", "go-framer"):
            proc, port, stats_file = start_probe_server(
                self.procs,
                self.probe_bin,
                self.work,
                "srv-go-hdrlim",
                ["--cert", str(cert), "--key", str(key), "--allow-http1", "0", "--max-header-field-size", "512"],
            )
            try:
                t0 = time.monotonic()
                rc, rep = self.run_harness_client("S-D3-06", port, cert)
                elapsed = int((time.monotonic() - t0) * 1000)
                l1_ok = bool(rep.get("l1_ok"))
                l2_ok = self.record_l1_l2("S-D3-06", l1_ok, "ENHANCE_YOUR_CALM", rep.get("observed_code", ""))
                self.record_case("S-D3-06", "server", "go-framer", "D3", rc == 0 and l1_ok, elapsed, rep.get("detail", ""), {"l1_ok": l1_ok, "l2_ok": l2_ok})
            finally:
                self.procs.stop(proc)
                st = read_json_optional(stats_file)
                self.dangling_streams += max(0, int(st.get("active_requests", 0)))

        # S-D4-05-disabled: enable_connect_protocol=0 rejects :protocol
        if self.wants_case("S-D4-05-disabled", "server", "go-framer"):
            proc, port, stats_file = start_probe_server(
                self.procs,
                self.probe_bin,
                self.work,
                "srv-go-noext",
                ["--cert", str(cert), "--key", str(key), "--allow-http1", "0", "--enable-connect-protocol", "0"],
            )
            try:
                t0 = time.monotonic()
                rc, rep = self.run_harness_client("S-D4-05-disabled", port, cert)
                elapsed = int((time.monotonic() - t0) * 1000)
                l1_ok = bool(rep.get("l1_ok"))
                l2_ok = self.record_l1_l2("S-D4-05-disabled", l1_ok, "PROTOCOL_ERROR", rep.get("observed_code", ""))
                self.record_case("S-D4-05-disabled", "server", "go-framer", "D4", rc == 0 and l1_ok, elapsed, rep.get("detail", ""), {"l1_ok": l1_ok, "l2_ok": l2_ok})
            finally:
                self.procs.stop(proc)
                st = read_json_optional(stats_file)
                self.dangling_streams += max(0, int(st.get("active_requests", 0)))

        # S-D6-04: idle_timeout graceful GOAWAY(NO_ERROR)
        if self.wants_case("S-D6-04", "server", "go-framer"):
            proc, port, stats_file = start_probe_server(
                self.procs,
                self.probe_bin,
                self.work,
                "srv-go-idle",
                ["--cert", str(cert), "--key", str(key), "--allow-http1", "0", "--idle-timeout-ms", "200"],
            )
            try:
                t0 = time.monotonic()
                rc, rep = self.run_harness_client("S-D6-04-idle", port, cert)
                elapsed = int((time.monotonic() - t0) * 1000)
                ok = rc == 0 and bool(rep.get("ok"))
                self.record_case("S-D6-04", "server", "go-framer", "D6", ok, elapsed, rep.get("detail", ""))
            finally:
                self.procs.stop(proc)
                st = read_json_optional(stats_file)
                self.dangling_streams += max(0, int(st.get("active_requests", 0)))
                self.graceful_drain_max_ms = max(self.graceful_drain_max_ms, int(st.get("drain_ms", 0)))

    def run_client_go_framer(self, cert: Path, key: Path) -> None:
        # Helper to run one h2harness server case paired with http2_probe client/pool.
        def run_pair(
            case_id: str,
            domain: str,
            harness_case: str,
            probe_mode: str,
            probe_args_fn: Any,
            validator: Any,
            use_tls: bool = True,
            is_conformance: bool = False,
        ) -> None:
            if not self.wants_case(case_id, "client", "go-framer"):
                return
            t0 = time.monotonic()
            hproc, port, hrep_path = self.start_harness_server(harness_case, cert if use_tls else None, key if use_tls else None)
            try:
                pargs = ["--host", "127.0.0.1", "--port", str(port), "--sni", "localhost"]
                if use_tls:
                    pargs += ["--tls", "--ca", str(cert)]
                pargs += probe_args_fn(port)
                prc, pdata, perr = self.run_probe_client(probe_mode, pargs, timeout=25.0)
                try:
                    hproc.wait(timeout=8.0)
                except subprocess.TimeoutExpired:
                    self.procs.stop(hproc)
                hrep = read_json_optional(hrep_path)
            finally:
                self.procs.stop(hproc)
            elapsed = int((time.monotonic() - t0) * 1000)
            if pdata:
                self.dangling_streams += int(pdata.get("dangling_streams", 0))
                if probe_mode == "pool":
                    self.post_close_open_conns += int(pdata.get("post_join_conn_total", 0)) + int(pdata.get("post_join_idle_total", 0))

            ok, detail, extra = validator(prc, pdata, perr, hrep)
            if is_conformance:
                self.client_conf_total += 1
                if ok:
                    self.client_conf_passed += 1
            if not ok and not extra.get("is_negative", False):
                if domain == "D5":
                    self.flow_control_stalls += 1
                else:
                    self.stream_integrity_mismatches += 1
            self.record_case(case_id, "client", "go-framer", domain, ok, elapsed, detail, extra)

        def check_neg(case_id: str, expected_code: str, prc: int, pdata: dict[str, Any] | None, hrep: dict[str, Any], require_connect_fail: bool = False) -> tuple[bool, str, dict[str, Any]]:
            obs = hrep.get("observed_error", {})
            if require_connect_fail:
                l1 = prc != 0 and (pdata is None or pdata.get("connect_ok") is False or any(not s.get("ok") for s in pdata.get("streams", [])))
            else:
                client_rejected = prc != 0 or (pdata is not None and any(not s.get("ok") for s in pdata.get("streams", [])))
                peer_saw_err = bool(obs.get("goaway_seen") or obs.get("rst_seen") or obs.get("closed_clean") or obs.get("read_err"))
                l1 = client_rejected and peer_saw_err
            obs_code = obs.get("goaway_code") or obs.get("rst_code") or ""
            extra: dict[str, Any] = {"is_negative": True, "l1_ok": l1}
            if expected_code:
                l2 = self.record_l1_l2(case_id, l1, expected_code, obs_code)
                extra["l2_ok"] = l2
                detail = f"l1={l1} l2={l2} expected={expected_code} observed={obs_code or 'CLOSE'} ({hrep.get('detail', '')})"
            else:
                self.neg_l1_total += 1
                if l1:
                    self.neg_l1_passed += 1
                detail = f"l1={l1} ({hrep.get('detail', '')})"
            return l1, detail, extra

        # C-D1-04: Bad server preface / HTTP/1.1 garbage
        run_pair(
            "C-D1-04", "D1", "C-D1-04", "client",
            lambda _p: ["--path", "/bad", "--timeout-ms", "2000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D1-04", "", prc, pdata, hrep, require_connect_fail=True),
            use_tls=False, is_conformance=True,
        )

        # C-D2-02: Full-duplex 1 MiB POST echo
        echo_size = 1024 * 1024
        echo_sha = sha256_bytes(deterministic_bytes(echo_size))
        run_pair(
            "C-D2-02", "D2", "C-D2-02", "client",
            lambda _p: ["--method", "POST", "--path", "/echo", "--body-size", str(echo_size), "--duplex-echo", "--timeout-ms", "15000"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and pdata is not None and pdata["streams"][0]["body_bytes"] == echo_size and pdata["streams"][0]["body_sha256"] == echo_sha,
                f"duplex_bytes={pdata['streams'][0]['body_bytes'] if pdata else 0}/{echo_size} sha_match={bool(pdata and pdata['streams'][0]['body_sha256'] == echo_sha)}",
                {},
            ),
        )

        # C-D2-03: 0-byte DATA + END_STREAM
        run_pair(
            "C-D2-03", "D2", "C-D2-03", "client",
            lambda _p: ["--path", "/zero"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and pdata is not None and pdata["streams"][0]["status_code"] == 200 and pdata["streams"][0]["body_bytes"] == 0,
                f"status={pdata['streams'][0]['status_code'] if pdata else 0} bytes={pdata['streams'][0]['body_bytes'] if pdata else -1}",
                {},
            ),
        )

        # C-D3-01: HPACK dynamic table high reuse + table size updates across 6 streams
        def val_c_d3_01(prc: int, pdata: dict[str, Any] | None, _pe: str, hrep: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
            streams = pdata.get("streams", []) if pdata else []
            ok = prc == 0 and bool(hrep.get("ok")) and len(streams) == 6
            for i, s in enumerate(streams):
                hmap = {k: v for k, v in s.get("headers", [])}
                if s.get("status_code") != 200 or hmap.get("x-shared-key") != "reusable-dynamic-value-0123456789abcdef" or hmap.get("x-stream-seq") != f"seq-{i}":
                    ok = False
            return ok, f"dynamic_hpack_streams={len(streams)}/6 ok={ok}", {}

        run_pair(
            "C-D3-01", "D3", "C-D3-01", "client",
            lambda _p: ["--path", "/dyn", "--concurrency", "1", "--repeat", "6"],
            val_c_d3_01,
        )

        # C-D3-02: Response HEADERS(PADDED) + 3 CONTINUATION + DATA(PADDED)
        def val_c_d3_02(prc: int, pdata: dict[str, Any] | None, _pe: str, hrep: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
            s0 = pdata["streams"][0] if pdata and pdata.get("streams") else {}
            hmap = {k: v for k, v in s0.get("headers", [])}
            matched = sum(1 for i in range(24) if hmap.get(f"x-cont-{i:02d}") == f"continuation-header-value-{i:02d}-abcdef")
            ok = prc == 0 and bool(hrep.get("ok")) and matched == 24 and s0.get("body_sha256") == sha256_bytes(b"padded-body")
            return ok, f"cont_headers={matched}/24 padded_body_ok={s0.get('body_sha256') == sha256_bytes(b'padded-body')}", {}

        run_pair("C-D3-02", "D3", "C-D3-02", "client", lambda _p: ["--path", "/cont"], val_c_d3_02)

        # C-D3-03: Client sends 200 large request headers -> server decodes all 200
        run_pair(
            "C-D3-03", "D3", "C-D3-03", "client",
            lambda _p: ["--path", "/large-req", "--large-headers-count", "200", "--large-headers-vlen", "128"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")),
                hrep.get("detail", f"rc={prc}"),
                {},
            ),
        )

        # C-D3-04: Oversized response header > max_header_field_size(512)
        run_pair(
            "C-D3-04", "D3", "C-D3-04", "client",
            lambda _p: ["--path", "/big-hdr", "--max-header-field-size", "512", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D3-04", "ENHANCE_YOUR_CALM", prc, pdata, hrep),
            is_conformance=True,
        )

        # C-D3-05: Malformed response headers (missing :status)
        run_pair(
            "C-D3-05", "D3", "C-D3-05", "client",
            lambda _p: ["--path", "/bad-hdr", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D3-05", "PROTOCOL_ERROR", prc, pdata, hrep),
            is_conformance=True,
        )

        # C-D4-01: 100 + 103 Informational then 200 Final
        run_pair(
            "C-D4-01", "D4", "C-D4-01", "client",
            lambda _p: ["--path", "/1xx"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and pdata is not None and pdata["streams"][0]["info_statuses"] == [100, 103] and pdata["streams"][0]["status_code"] == 200 and pdata["streams"][0]["body_sha256"] == sha256_bytes(b"final-after-1xx"),
                f"info={pdata['streams'][0]['info_statuses'] if pdata else []} status={pdata['streams'][0]['status_code'] if pdata else 0}",
                {},
            ),
        )

        # C-D4-02: Bidirectional trailers (body+trailers and trailers-only)
        def val_c_d4_02(prc: int, pdata: dict[str, Any] | None, _pe: str, hrep: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
            streams = pdata.get("streams", []) if pdata else []
            if prc != 0 or not hrep.get("ok") or len(streams) != 2:
                return False, f"rc={prc} streams={len(streams)}", {}
            t0 = {k: v for k, v in streams[0].get("trailers", [])}
            t1 = {k: v for k, v in streams[1].get("trailers", [])}
            ok = (
                t0.get("x-resp-trailer") == "done-0"
                and "x-client-tr=hello-tr" in t0.get("x-req-trailer-seen", "")
                and streams[0].get("body_bytes") == 64
                and t1.get("x-resp-trailer") == "done-1"
                and "x-client-tr=hello-tr" in t1.get("x-req-trailer-seen", "")
                and streams[1].get("body_bytes") == 0
            )
            return ok, f"tr0={t0} tr1={t1}", {}

        run_pair(
            "C-D4-02", "D4", "C-D4-02", "client",
            lambda _p: ["--method", "POST", "--path", "/tr", "--body-size", "64", "--trailer", "x-client-tr:hello-tr", "--concurrency", "1", "--repeat", "2"],
            val_c_d4_02,
        )

        # C-D4-03: Classic CONNECT tunnel echo
        tun_sz = 32768
        tun_sha = sha256_bytes(deterministic_bytes(tun_sz))
        run_pair(
            "C-D4-03", "D4", "C-D4-03", "client",
            lambda _p: ["--method", "CONNECT", "--authority", "tunnel.example.com:443", "--tunnel-bytes", str(tun_sz)],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and pdata is not None and pdata["streams"][0]["status_code"] == 200 and pdata["streams"][0]["body_bytes"] == tun_sz and pdata["streams"][0]["body_sha256"] == tun_sha,
                f"connect bytes={pdata['streams'][0]['body_bytes'] if pdata else 0}/{tun_sz} ({hrep.get('detail', '')})",
                {},
            ),
        )

        # C-D4-04-enabled: RFC 8441 Extended CONNECT enabled
        run_pair(
            "C-D4-04-enabled", "D4", "C-D4-04-enabled", "client",
            lambda _p: ["--method", "CONNECT", "--protocol", "websocket", "--path", "/ws", "--wait-settings-ms", "40", "--tunnel-bytes", str(tun_sz)],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and pdata is not None and pdata.get("extended_connect_support") == "Enabled" and pdata["streams"][0]["body_bytes"] == tun_sz and pdata["streams"][0]["body_sha256"] == tun_sha,
                f"ext_support={pdata.get('extended_connect_support') if pdata else '?'} bytes={pdata['streams'][0]['body_bytes'] if pdata else 0}/{tun_sz}",
                {},
            ),
        )

        # C-D4-04-disabled: RFC 8441 Extended CONNECT disabled
        run_pair(
            "C-D4-04-disabled", "D4", "C-D4-04-disabled", "client",
            lambda _p: ["--path", "/ping", "--wait-settings-ms", "40"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and pdata is not None and pdata.get("extended_connect_support") == "Disabled",
                f"ext_support={pdata.get('extended_connect_support') if pdata else '?'}",
                {},
            ),
        )

        # C-D5-01: Tiny server INITIAL_WINDOW_SIZE=128 receiving 64 KiB upload
        up64_sha = sha256_bytes(deterministic_bytes(65536))
        run_pair(
            "C-D5-01", "D5", "C-D5-01", "client",
            lambda _p: ["--method", "POST", "--path", "/up", "--body-size", "65536", "--wait-settings-ms", "40", "--timeout-ms", "15000"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and hrep.get("req_body_bytes") == 65536 and hrep.get("req_body_sha256") == up64_sha,
                hrep.get("detail", f"rc={prc}"),
                {},
            ),
        )

        # C-D5-02: Mid-upload SETTINGS shrinks window negative, then recovers via WINDOW_UPDATE
        run_pair(
            "C-D5-02", "D5", "C-D5-02", "client",
            lambda _p: ["--method", "POST", "--path", "/up", "--body-size", "65536", "--body-chunk", "2048", "--timeout-ms", "15000"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and hrep.get("req_body_bytes") == 65536 and hrep.get("req_body_sha256") == up64_sha,
                hrep.get("detail", f"rc={prc}"),
                {},
            ),
        )

        # C-D5-04-zero & C-D5-04-overflow
        run_pair(
            "C-D5-04-zero", "D5", "C-D5-04-zero", "client",
            lambda _p: ["--path", "/wu0", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D5-04-zero", "PROTOCOL_ERROR", prc, pdata, hrep),
            is_conformance=True,
        )
        run_pair(
            "C-D5-04-overflow", "D5", "C-D5-04-overflow", "client",
            lambda _p: ["--path", "/wuovf", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D5-04-overflow", "FLOW_CONTROL_ERROR", prc, pdata, hrep),
            is_conformance=True,
        )

        # C-D6-02: MAX_CONCURRENT_STREAMS=2 -> dynamically expands to 6 across 8 concurrent requests
        run_pair(
            "C-D6-02", "D6", "C-D6-02", "client",
            lambda _p: ["--path", "/mcs", "--wait-settings-ms", "40", "--concurrency", "8", "--repeat", "1", "--timeout-ms", "10000"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and pdata is not None and sum(1 for s in pdata["streams"] if s["ok"]) == 8,
                hrep.get("detail", f"rc={prc}"),
                {},
            ),
        )

        # C-D6-03: 4 concurrent streams: stream 0 server-RST, stream 1 client-canceled, streams 2 & 3 succeed
        def val_c_d6_03(_prc: int, pdata: dict[str, Any] | None, _pe: str, hrep: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
            streams = pdata.get("streams", []) if pdata else []
            ok = (
                bool(hrep.get("ok"))
                and len(streams) == 4
                and not streams[0]["ok"]
                and not streams[1]["ok"]
                and streams[2]["ok"] and streams[2]["status_code"] == 200
                and streams[3]["ok"] and streams[3]["status_code"] == 200
            )
            return ok, f"s0={streams[0].get('err') if len(streams)>0 else '?'} s1={streams[1].get('err') if len(streams)>1 else '?'} survivors={sum(1 for s in streams[2:] if s.get('ok'))}/2 ({hrep.get('detail','')})", {}

        run_pair(
            "C-D6-03", "D6", "C-D6-03", "client",
            lambda _p: ["--path", "/rst", "--concurrency", "4", "--repeat", "1", "--cancel-index", "1", "--cancel-after-bytes", "1", "--timeout-ms", "5000"],
            val_c_d6_03,
        )

        # C-D6-04: Server PING -> Client PING ACK
        run_pair(
            "C-D6-04", "D6", "C-D6-04", "client",
            lambda _p: ["--path", "/ping"],
            lambda prc, pdata, _pe, hrep: (prc == 0 and bool(hrep.get("ok")), hrep.get("detail", f"rc={prc}"), {}),
        )

        # C-D6-05: Pool graceful GOAWAY drain (2 in-flight complete on conn1 + 4 new requests failover to conn2)
        def val_c_d6_05(prc: int, pdata: dict[str, Any] | None, _pe: str, hrep: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
            streams = pdata.get("streams", []) if pdata else []
            ok_count = sum(1 for s in streams if s.get("ok") and s.get("status_code") == 200)
            inflight_ok = sum(1 for s in streams[:2] if s.get("ok") and s.get("body_sha256") == sha256_bytes(b"from-conn1"))
            self.goaway_inflight_losses += 2 - inflight_ok
            self.pool_failover_total += 1
            distinct_ports = int(pdata.get("distinct_local_ports", 0)) if pdata else 0
            ok = prc == 0 and bool(hrep.get("ok")) and ok_count == 6 and inflight_ok == 2 and distinct_ports == 2
            if ok:
                self.pool_failover_passed += 1
            return ok, f"inflight={inflight_ok}/2 total_ok={ok_count}/6 distinct_ports={distinct_ports} ({hrep.get('detail', '')})", {}

        run_pair(
            "C-D6-05", "D6", "C-D6-05", "pool",
            lambda _p: ["--path", "/goaway", "--concurrency", "2", "--repeat", "3", "--stagger-ms", "20", "--max-connections-per-group", "4"],
            val_c_d6_05,
        )

        # C-D7-01: Server sends SETTINGS(ENABLE_PUSH=1) -> GOAWAY(PROTOCOL_ERROR)
        run_pair(
            "C-D7-01", "D7", "C-D7-01", "client",
            lambda _p: ["--path", "/push-setting", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D7-01", "PROTOCOL_ERROR", prc, pdata, hrep),
            is_conformance=True,
        )

        # C-D7-02: Pre-ACK in-flight PUSH_PROMISE syncs HPACK dynamic table + RST_STREAM(CANCEL) + stream 1 succeeds!
        def val_c_d7_02(prc: int, pdata: dict[str, Any] | None, _pe: str, hrep: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
            s0 = pdata["streams"][0] if pdata and pdata.get("streams") else {}
            hmap = {k: v for k, v in s0.get("headers", [])}
            ok = (
                prc == 0
                and bool(hrep.get("ok"))
                and s0.get("status_code") == 200
                and hmap.get("x-pushed-dyn") == "from-pre-ack-push"
                and s0.get("body_sha256") == sha256_bytes(b"after-pre-ack-push")
            )
            return ok, f"promised_rst={hrep.get('promised_rst_code')} dyn_hdr={hmap.get('x-pushed-dyn')!r}", {}

        run_pair("C-D7-02", "D7", "C-D7-02", "client", lambda _p: ["--path", "/pre-ack-push"], val_c_d7_02, use_tls=False, is_conformance=True)

        # C-D7-03: Post-ACK PUSH_PROMISE -> GOAWAY(PROTOCOL_ERROR)
        run_pair(
            "C-D7-03", "D7", "C-D7-03", "client",
            lambda _p: ["--path", "/post-ack-push", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D7-03", "PROTOCOL_ERROR", prc, pdata, hrep),
            is_conformance=True,
        )

        # C-D7-04 bundle: interleaved CONTINUATION, oversized frame, DATA on idle stream
        run_pair(
            "C-D7-04-cont", "D7", "C-D7-04-cont", "client",
            lambda _p: ["--path", "/cont-err", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D7-04-cont", "PROTOCOL_ERROR", prc, pdata, hrep),
            is_conformance=True,
        )
        run_pair(
            "C-D7-04-framesize", "D7", "C-D7-04-framesize", "client",
            lambda _p: ["--path", "/fsize-err", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D7-04-framesize", "FRAME_SIZE_ERROR", prc, pdata, hrep),
            is_conformance=True,
        )
        run_pair(
            "C-D7-04-idle", "D7", "C-D7-04-idle", "client",
            lambda _p: ["--path", "/idle-err", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: check_neg("C-D7-04-idle", "PROTOCOL_ERROR", prc, pdata, hrep),
            is_conformance=True,
        )

        # C-D7-05: Unknown extension frames + PRIORITY_UPDATE ignored cleanly
        run_pair(
            "C-D7-05", "D7", "C-D7-05", "client",
            lambda _p: ["--path", "/ext"],
            lambda prc, pdata, _pe, hrep: (
                prc == 0 and bool(hrep.get("ok")) and pdata is not None and pdata["streams"][0]["body_sha256"] == sha256_bytes(b"after-unknown"),
                f"status={pdata['streams'][0]['status_code'] if pdata else 0}",
                {},
            ),
            is_conformance=True,
        )

        # C-D8-01: Abrupt TCP RST mid-response -> fast error return, 0 dangling streams
        run_pair(
            "C-D8-01", "D8", "C-D8-01", "client",
            lambda _p: ["--path", "/rst-mid", "--timeout-ms", "3000"],
            lambda prc, pdata, _pe, hrep: (
                prc != 0 and pdata is not None and pdata.get("dangling_streams") == 0 and not pdata["streams"][0]["ok"],
                f"err={pdata['streams'][0]['err'] if pdata else '?'} dangling={pdata.get('dangling_streams') if pdata else '?'}",
                {"is_negative": True},
            ),
        )

    # ---------------- Axis C: HPACK ----------------

    def run_hpack(self) -> None:
        if not (self.wants_case("H-DEC-ALL", "hpack", "hpack") or self.wants_case("H-ENC-ALL", "hpack", "hpack")):
            return
        t0 = time.monotonic()
        rep_path = self.work / "hpack.json"
        hp_res = subprocess.run(
            [
                str(self.harness_bin),
                "hpack-verify",
                "--corpus",
                str(self.hpack_corpus),
                "--probe",
                str(self.hpack_probe_bin),
                "--out",
                str(rep_path),
            ],
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.scan_sanitizer_text("hpack-probe", hp_res.stderr)
        elapsed = int((time.monotonic() - t0) * 1000)
        hp = read_json_optional(rep_path)
        dec_passed = int(hp.get("decode_passed", 0))
        dec_total = int(hp.get("decode_total", 0))
        dec_blocks = int(hp.get("decode_blocks", 0))
        enc_passed = int(hp.get("encode_passed", 0))
        enc_total = int(hp.get("encode_total", 0))
        enc_blocks = int(hp.get("encode_blocks", 0))

        self.m1["hpack_corpus_decode_rate"] = round(dec_passed / dec_total, 6) if dec_total > 0 else 0.0
        self.m1["hpack_encode_roundtrip_rate"] = round(enc_passed / enc_total, 6) if enc_total > 0 else 0.0
        self.m1["hpack_decode_stories"] = f"{dec_passed}/{dec_total}"
        self.m1["hpack_decode_blocks"] = dec_blocks
        self.m1["hpack_encode_stories"] = f"{enc_passed}/{enc_total}"
        self.m1["hpack_encode_blocks"] = enc_blocks

        if self.wants_case("H-DEC-ALL", "hpack", "hpack"):
            self.record_case(
                "H-DEC-ALL",
                "hpack",
                "hpack",
                "D3",
                dec_total > 0 and dec_passed == dec_total,
                elapsed,
                f"{dec_passed}/{dec_total} stories ({dec_blocks} blocks)",
            )
        if self.wants_case("H-ENC-ALL", "hpack", "hpack"):
            self.record_case(
                "H-ENC-ALL",
                "hpack",
                "hpack",
                "D3",
                enc_total > 0 and enc_passed == enc_total,
                elapsed,
                f"{enc_passed}/{enc_total} stories ({enc_blocks} blocks)",
            )

    def run(self) -> int:
        try:
            cert, key = generate_self_signed_cert(self.work)
            if self.args.axis in ("all", "server"):
                print("== Axis A: External Clients -> fiber Http2Endpoint ==")
                self.run_server_h2spec(cert, key)
                self.run_server_curl_and_h2load(cert, key)
                self.run_server_go_framer(cert, key)
            if self.args.axis in ("all", "client"):
                print("== Axis B: fiber Client / Pool -> External Servers ==")
                self.run_client_nginx(cert, key)
                self.run_client_go_framer(cert, key)
            if self.args.axis in ("all", "hpack"):
                print("== Axis C: HPACK Offline Bidirectional Corpus ==")
                self.run_hpack()
        finally:
            self.procs.cleanup()

        for err_log in sorted(self.work.glob("*.stderr")):
            self.scan_sanitizer_text(err_log.name, err_log.read_text(encoding="utf-8", errors="replace"))

        return self.emit_report()

    def emit_report(self) -> int:
        srv_cases = [c for c in self.cases if c["axis"] == "server"]
        cli_cases = [c for c in self.cases if c["axis"] == "client"]
        srv_pass = sum(1 for c in srv_cases if c["status"] == "pass")
        cli_pass = sum(1 for c in cli_cases if c["status"] == "pass")

        by_domain: dict[str, dict[str, int]] = {}
        for c in self.cases:
            d = by_domain.setdefault(c["domain"], {"server_passed": 0, "server_total": 0, "client_passed": 0, "client_total": 0, "hpack_passed": 0, "hpack_total": 0})
            ax = c["axis"]
            d[f"{ax}_total"] += 1
            if c["status"] == "pass":
                d[f"{ax}_passed"] += 1

        if self.client_conf_total > 0:
            self.m1["client_conformance_pass_rate"] = round(self.client_conf_passed / self.client_conf_total, 6)
            self.m1["client_conformance_cases"] = f"{self.client_conf_passed}/{self.client_conf_total}"

        gate_failures: list[str] = []
        for c in self.cases:
            if c["status"] != "pass":
                gate_failures.append(f"{c['id']} ({c['axis']}/{c['peer']}): {c['detail']}")
        if self.stream_integrity_mismatches > 0:
            gate_failures.append(f"M4 stream_integrity_mismatch_count={self.stream_integrity_mismatches}")
        if self.flow_control_stalls > 0:
            gate_failures.append(f"M4 flow_control_stall_count={self.flow_control_stalls}")
        if self.dangling_streams > 0:
            gate_failures.append(f"M5 post_close_dangling_streams={self.dangling_streams}")
        if self.post_close_open_conns > 0:
            gate_failures.append(f"M5 post_close_open_conns={self.post_close_open_conns}")
        if self.sanitizer_findings:
            gate_failures.append(f"M5 sanitizer_error_count={len(self.sanitizer_findings)}")

        gate_passed = len(gate_failures) == 0

        report = {
            "schema_version": 1,
            "timestamp": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "git_commit": cmd_first_line(["git", "-C", str(self.repo_root), "rev-parse", "--short", "HEAD"]),
            "peers": {
                "h2spec": cmd_first_line([str(self.h2spec_bin), "--version"]) if self.h2spec_bin.exists() else "missing",
                "curl": cmd_first_line(["curl", "--version"]),
                "nginx": cmd_first_line([str(self.nginx_bin), "-v"]) if self.nginx_bin.exists() else "missing",
                "go": cmd_first_line(["go", "version"]),
            },
            "summary": {
                "gate_passed": gate_passed,
                "gate_failures": gate_failures,
                "total_cases": len(self.cases),
                "passed": sum(1 for c in self.cases if c["status"] == "pass"),
                "failed": sum(1 for c in self.cases if c["status"] != "pass"),
            },
            "metrics": {
                "m1_conformance": self.m1,
                "m2_matrix": {
                    "server_pass_rate": round(srv_pass / len(srv_cases), 6) if srv_cases else None,
                    "client_pass_rate": round(cli_pass / len(cli_cases), 6) if cli_cases else None,
                    "by_domain": by_domain,
                },
                "m3_error_precision": {
                    "negative_l1_safe_reject_rate": round(self.neg_l1_passed / self.neg_l1_total, 6) if self.neg_l1_total else None,
                    "negative_l2_exact_error_code_rate": round(self.neg_l2_passed / self.neg_l2_total, 6) if self.neg_l2_total else None,
                    "l2_mismatches": self.l2_mismatches,
                },
                "m4_multiplex_pool": {
                    "stream_integrity_mismatch_count": self.stream_integrity_mismatches,
                    "flow_control_stall_count": self.flow_control_stalls,
                    "goaway_inflight_loss_count": self.goaway_inflight_losses,
                    "pool_failover_success_rate": round(self.pool_failover_passed / self.pool_failover_total, 6) if self.pool_failover_total else None,
                },
                "m5_hygiene": {
                    "post_close_dangling_streams": self.dangling_streams,
                    "post_close_open_conns": self.post_close_open_conns,
                    "graceful_drain_max_ms": self.graceful_drain_max_ms,
                    "sanitizer_error_count": len(self.sanitizer_findings),
                    "sanitizer_findings": self.sanitizer_findings,
                },
            },
            "cases": self.cases,
        }

        if self.args.json:
            out_path = Path(self.args.json)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"==> Metrics report written to {out_path}")

        print(
            f"==> Summary: {report['summary']['passed']}/{report['summary']['total_cases']} passed, "
            f"Gate={'PASS' if gate_passed else 'FAIL'}"
        )
        if not gate_passed:
            for gf in gate_failures:
                print(f"  - {gf}")
            return 1
        return 0


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="HTTP/2 bidirectional cross-validation matrix")
    parser.add_argument("--probe", default=str(repo_root / "build/example/http2_probe"))
    parser.add_argument("--hpack-probe", default=str(repo_root / "build/http2_hpack_probe"))
    parser.add_argument("--axis", choices=["server", "client", "hpack", "all"], default="all")
    parser.add_argument("--peer", choices=["h2spec", "curl", "h2load", "nginx", "go-framer", "hpack", "all"], default="all")
    parser.add_argument("--filter", default="")
    parser.add_argument("--json", default="")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    work_base = repo_root / "temp"
    work_base.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="http2-interop.", dir=str(work_base)))
    try:
        runner = MatrixRunner(args, repo_root, work)
        return runner.run()
    finally:
        if args.keep:
            print(f"work dir kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
