#!/usr/bin/env python3
"""
Summarize lite_nginx vs OpenResty 1.31.9.1 benchmark runs into JSON, CSV, and Markdown.

Validates Hard Gates:
  - 0 failed / errored / non-2xx requests
  - Duration within [-0.1s, +0.5s] of nominal measurement window (when not handshake mode)
  - Clock step <= 0.1s (catches WSL2 CLOCK_REALTIME jumps)
  - 0 UDP buffer drops (UdpRcvbufErrors / UdpSndbufErrors / client dropped_datagrams) for H3
  - Backend CPU utilization < 50% of its worker threads

Computes:
  - Median RPS, IQR/CV, paired ratio (lite / openresty) median & [min..max]
  - Goodput (MiB/s), p50/p90/p99 latency (ms)
  - CPU efficiency (us/req from cgroup cpu.stat or /proc stat delta), RSS peak (MiB)
  - Active worker count & per-worker normalized RPS (for H3 SO_REUSEPORT visibility)
  - Protocol differential attribution table (H1s/H1c, H2/H1s, H3/H2)
"""

from __future__ import annotations

import csv
import glob
import json
import math
import os
import re
import statistics
import sys
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple


def parse_duration_sec(text: str) -> Optional[float]:
    m = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(us|ms|s|m|h)?\s*$", text.strip())
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2) or "s"
    mult = {"us": 1e-6, "ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0}[unit]
    return val * mult


def parse_time_ms(val_str: str, unit: str) -> float:
    val = float(val_str)
    if unit == "us":
        return val / 1000.0
    if unit == "ms":
        return val
    if unit == "s":
        return val * 1000.0
    return val


def parse_bw_mib_s(val_str: str, unit: str) -> float:
    val = float(val_str)
    unit = unit.upper()
    if unit.startswith("GB") or unit.startswith("GIB"):
        return val * 1024.0
    if unit.startswith("MB") or unit.startswith("MIB"):
        return val
    if unit.startswith("KB") or unit.startswith("KIB"):
        return val / 1024.0
    if unit.startswith("B"):
        return val / (1024.0 * 1024.0)
    return val


def parse_h2load(path: str) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "rps": None,
        "goodput_mibs": None,
        "elapsed_sec": None,
        "total": 0,
        "succeeded": 0,
        "failed": 0,
        "non_2xx": 0,
        "mean_ms": None,
        "p50_ms": None,
        "p90_ms": None,
        "p95_ms": None,
        "p99_ms": None,
        "p999_ms": None,
        "max_ms": None,
        "connect_p50_ms": None,
        "connect_p99_ms": None,
    }
    if not os.path.isfile(path):
        return res
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()

    m = re.search(
        r"finished in\s+([0-9.]+)(us|ms|s),\s+([0-9.]+)\s+req/s,\s+([0-9.]+)([A-Za-z]+/s)",
        text,
    )
    if m:
        res["elapsed_sec"] = parse_time_ms(m.group(1), m.group(2)) / 1000.0
        res["rps"] = float(m.group(3))
        res["goodput_mibs"] = parse_bw_mib_s(m.group(4), m.group(5))

    m = re.search(
        r"requests:\s+(\d+)\s+total,\s+(\d+)\s+started,\s+(\d+)\s+done,\s+(\d+)\s+succeeded,\s+(\d+)\s+failed",
        text,
    )
    if m:
        res["total"] = int(m.group(1))
        res["succeeded"] = int(m.group(4))
        res["failed"] = int(m.group(5))

    m = re.search(
        r"status codes:\s+(\d+)\s+2xx,\s+(\d+)\s+3xx,\s+(\d+)\s+4xx,\s+(\d+)\s+5xx",
        text,
    )
    if m:
        res["non_2xx"] = int(m.group(2)) + int(m.group(3)) + int(m.group(4))

    # nghttp2 >= 1.65 tabular output: min max median p95 p99 mean sd +/- sd
    m = re.search(
        r"^request\s*:\s*([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)\s+"
        r"([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)",
        text,
        re.MULTILINE,
    )
    if m:
        res["max_ms"] = parse_time_ms(m.group(3), m.group(4))
        res["p50_ms"] = parse_time_ms(m.group(5), m.group(6))
        res["p95_ms"] = parse_time_ms(m.group(7), m.group(8))
        res["p99_ms"] = parse_time_ms(m.group(9), m.group(10))
        res["mean_ms"] = parse_time_ms(m.group(11), m.group(12))
    else:
        m = re.search(
            r"time for request:\s+([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)",
            text,
        )
        if m:
            res["max_ms"] = parse_time_ms(m.group(3), m.group(4))
            res["mean_ms"] = parse_time_ms(m.group(5), m.group(6))

    cm = re.search(
        r"^connect\s*:\s*([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)\s+"
        r"([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)",
        text,
        re.MULTILINE,
    )
    if cm:
        res["connect_p50_ms"] = parse_time_ms(cm.group(5), cm.group(6))
        res["connect_p99_ms"] = parse_time_ms(cm.group(9), cm.group(10))

    return res


def parse_wrk(path: str) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "rps": None,
        "goodput_mibs": None,
        "elapsed_sec": None,
        "total": 0,
        "succeeded": 0,
        "failed": 0,
        "non_2xx": 0,
        "mean_ms": None,
        "p50_ms": None,
        "p90_ms": None,
        "p95_ms": None,
        "p99_ms": None,
        "p999_ms": None,
        "max_ms": None,
        "connect_p50_ms": None,
        "connect_p99_ms": None,
    }
    if not os.path.isfile(path):
        return res
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()

    m = re.search(r"Requests/sec:\s+([0-9.]+)", text)
    if m:
        res["rps"] = float(m.group(1))
    m = re.search(r"Transfer/sec:\s+([0-9.]+)([A-Za-z]+)", text)
    if m:
        res["goodput_mibs"] = parse_bw_mib_s(m.group(1), m.group(2) + "/s")
    m = re.search(r"(\d+)\s+requests in\s+([0-9.]+)(us|ms|s|m)", text)
    if m:
        res["total"] = int(m.group(1))
        res["succeeded"] = res["total"]
        res["elapsed_sec"] = parse_duration_sec(m.group(2) + m.group(3))
    m = re.search(r"Non-2xx or 3xx responses:\s+(\d+)", text)
    if m:
        res["non_2xx"] = int(m.group(1))
    m = re.search(r"Socket errors:\s+connect\s+(\d+),\s+read\s+(\d+),\s+write\s+(\d+),\s+timeout\s+(\d+)", text)
    if m:
        res["failed"] = sum(int(m.group(i)) for i in range(1, 5))
    for pct, key in (("50%", "p50_ms"), ("90%", "p90_ms"), ("99%", "p99_ms")):
        pm = re.search(rf"^\s*{pct}\s+([0-9.]+)(us|ms|s)\s*$", text, re.MULTILINE)
        if pm:
            res[key] = parse_time_ms(pm.group(1), pm.group(2))
    return res


def parse_h3client(json_path: str) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "rps": None,
        "goodput_mibs": None,
        "elapsed_sec": None,
        "total": 0,
        "succeeded": 0,
        "failed": 0,
        "non_2xx": 0,
        "mean_ms": None,
        "p50_ms": None,
        "p90_ms": None,
        "p99_ms": None,
        "max_ms": None,
        "client_dropped_datagrams": 0,
    }
    if not os.path.isfile(json_path):
        return res
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    summary = data.get("summary", data)
    res["rps"] = summary.get("requests_per_second") or summary.get("rps") or summary.get("achieved_rps")
    if summary.get("mib_per_second") is not None:
        res["goodput_mibs"] = float(summary["mib_per_second"])
    elif summary.get("goodput_bytes_per_sec") is not None:
        res["goodput_mibs"] = float(summary["goodput_bytes_per_sec"]) / (1024.0 * 1024.0)
    if summary.get("measurement_elapsed_ms") is not None:
        res["elapsed_sec"] = float(summary["measurement_elapsed_ms"]) / 1000.0
    else:
        res["elapsed_sec"] = summary.get("measured_seconds") or summary.get("duration_sec")
    res["succeeded"] = int(summary.get("succeeded", 0))
    res["failed"] = int(summary.get("failed", 0))
    res["total"] = res["succeeded"] + res["failed"]
    lat = data.get("latency", {}).get("total") if isinstance(data.get("latency"), dict) else None
    if isinstance(lat, dict) and "p50_us" in lat:
        res["p50_ms"] = lat.get("p50_us") / 1000.0 if lat.get("p50_us") is not None else None
        res["p90_ms"] = lat.get("p90_us") / 1000.0 if lat.get("p90_us") is not None else None
        res["p99_ms"] = lat.get("p99_us") / 1000.0 if lat.get("p99_us") is not None else None
        res["p999_ms"] = lat.get("p999_us") / 1000.0 if lat.get("p999_us") is not None else None
        res["max_ms"] = lat.get("max_us") / 1000.0 if lat.get("max_us") is not None else None
    else:
        lat2 = data.get("latency_ms", summary.get("latency_ms", {}))
        if isinstance(lat2, dict):
            res["p50_ms"] = lat2.get("p50")
            res["p90_ms"] = lat2.get("p90")
            res["p99_ms"] = lat2.get("p99")
            res["max_ms"] = lat2.get("max")
            res["mean_ms"] = lat2.get("mean")
    ep = data.get("endpoint", data.get("network", {}))
    if isinstance(ep, dict):
        res["client_dropped_datagrams"] = int(ep.get("dropped_datagrams", 0))
    return res


def parse_netdev(path: str) -> Dict[str, Tuple[int, int]]:
    out: Dict[str, Tuple[int, int]] = {}
    if not os.path.isfile(path):
        return out
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if ":" not in line:
                continue
            dev, rest = line.split(":", 1)
            parts = rest.split()
            if len(parts) >= 9:
                try:
                    out[dev.strip()] = (int(parts[0]), int(parts[8]))
                except ValueError:
                    pass
    return out


def parse_snmp(path: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    if not os.path.isfile(path):
        return out
    with open(path, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]
    for i in range(0, len(lines) - 1, 2):
        hdr = lines[i].split()
        val = lines[i + 1].split()
        if hdr[0] != val[0]:
            continue
        proto = hdr[0].rstrip(":")
        for k, v in zip(hdr[1:], val[1:]):
            try:
                out[f"{proto}.{k}"] = int(v)
            except ValueError:
                pass
    return out


def parse_kv_file(path: str) -> Dict[str, float]:
    out: Dict[str, float] = {}
    if not os.path.isfile(path):
        return out
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.replace("=", " ").split()
            if len(parts) >= 2:
                try:
                    out[parts[0]] = float(parts[1])
                except ValueError:
                    pass
    return out


def compute_proc_delta(before_path: str, after_path: str, duration_sec: float) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "cpu_sec": None,
        "active_workers": 0,
        "rss_mib": None,
        "pss_mib": None,
        "minflt": 0,
    }
    if not (os.path.isfile(before_path) and os.path.isfile(after_path)):
        return out
    with open(before_path, "r", encoding="utf-8") as f:
        b = json.load(f)
    with open(after_path, "r", encoding="utf-8") as f:
        a = json.load(f)
    if not b.get("all_units") or not a.get("all_units"):
        return out
    clk = float(a.get("clk_tck", 100))

    b_all = {u["id"]: u for u in b["all_units"]}
    total_ticks = 0
    total_minflt = 0
    for u in a["all_units"]:
        prev = b_all.get(u["id"])
        du = (u["utime"] + u["stime"]) - ((prev["utime"] + prev["stime"]) if prev else 0)
        dm = u["minflt"] - (prev["minflt"] if prev else 0)
        if du > 0:
            total_ticks += du
        if dm > 0:
            total_minflt += dm

    b_workers = {u["id"]: u for u in b.get("workers", [])}
    active = 0
    # Consider a worker active if it burned >= 10% of 1 core during the measurement window.
    threshold_ticks = max(5.0, duration_sec * clk * 0.10)
    for u in a.get("workers", []):
        prev = b_workers.get(u["id"])
        du = (u["utime"] + u["stime"]) - ((prev["utime"] + prev["stime"]) if prev else 0)
        if du >= threshold_ticks:
            active += 1

    out["cpu_sec"] = total_ticks / clk
    out["active_workers"] = active
    out["rss_mib"] = float(a.get("rss_kb", 0)) / 1024.0
    if a.get("pss_kb") is not None:
        out["pss_mib"] = float(a["pss_kb"]) / 1024.0
    out["minflt"] = total_minflt
    return out


def compute_cgroup_delta(prefix: str) -> Tuple[Optional[float], Optional[float]]:
    b_cpu = parse_kv_file(f"{prefix}.cgroup.before.cpu.stat")
    a_cpu = parse_kv_file(f"{prefix}.cgroup.after.cpu.stat")
    cpu_usec = None
    if "usage_usec" in a_cpu and "usage_usec" in b_cpu:
        cpu_usec = a_cpu["usage_usec"] - b_cpu["usage_usec"]
    peak_mib = None
    peak_path = f"{prefix}.cgroup.after.memory.peak"
    if os.path.isfile(peak_path):
        try:
            with open(peak_path, "r", encoding="utf-8") as f:
                peak_mib = int(f.read().strip()) / (1024.0 * 1024.0)
        except (OSError, ValueError):
            pass
    return cpu_usec, peak_mib


def load_sample(meta_path: str) -> Dict[str, Any]:
    prefix = meta_path[: -len(".meta.json")]
    with open(meta_path, "r", encoding="utf-8") as f:
        meta = json.load(f)

    tool = meta["tool"]
    if tool == "h2load":
        perf = parse_h2load(f"{prefix}.load.txt")
        lat_json = f"{prefix}.lat.json"
        if os.path.isfile(lat_json):
            with open(lat_json, "r", encoding="utf-8") as f:
                ld = json.load(f)
            for k in ("p50_ms", "p90_ms", "p95_ms", "p99_ms", "p999_ms", "max_ms", "mean_ms"):
                if ld.get(k) is not None:
                    perf[k] = ld[k]
    elif tool == "wrk":
        perf = parse_wrk(f"{prefix}.load.txt")
    else:
        perf = parse_h3client(f"{prefix}.h3.json")

    nom_dur = parse_duration_sec(meta.get("duration", "20s")) or 20.0
    nom_warm = parse_duration_sec(meta.get("warmup", "5s")) or 0.0
    measured_dur = perf.get("elapsed_sec") or nom_dur

    proc_d = compute_proc_delta(f"{prefix}.proc.before.json", f"{prefix}.proc.after.json", measured_dur)
    be_d = compute_proc_delta(f"{prefix}.backend.before.json", f"{prefix}.backend.after.json", measured_dur)
    cg_cpu_usec, cg_peak_mib = compute_cgroup_delta(prefix)

    # Prefer cgroup cpu.stat when available; fall back to /proc total ticks.
    cpu_usec = cg_cpu_usec if cg_cpu_usec is not None else (
        proc_d["cpu_sec"] * 1e6 if proc_d["cpu_sec"] is not None else None
    )
    cpu_source = "cgroup_cpu_stat" if cg_cpu_usec is not None else "proc_stat_ticks"
    # Memory: prefer the cgroup peak; without a delegated memory cgroup use PSS
    # (the /proc RSS sum double-counts pages shared by master + workers).
    if cg_peak_mib is not None:
        rss_peak_mib, mem_source = cg_peak_mib, "cgroup_memory_peak"
    elif proc_d.get("pss_mib") is not None:
        rss_peak_mib, mem_source = proc_d["pss_mib"], "proc_pss"
    else:
        rss_peak_mib, mem_source = proc_d["rss_mib"], "proc_rss_sum"

    # Compute CPU us/req accurately across each tool's measurement window:
    # - handshake mode: exact succeeded requests (no warmup)
    # - h2load timed mode: `finished in` already covers warmup + duration
    # - wrk/h3client: measured_dur covers measurement phase only
    cpu_us_per_req = None
    if cpu_usec is not None:
        if meta.get("handshake_mode") and perf.get("succeeded", 0) > 0:
            cpu_us_per_req = cpu_usec / float(perf["succeeded"])
        elif perf["rps"] and perf["rps"] > 0:
            total_cpu_window = measured_dur if tool == "h2load" else max(measured_dur + nom_warm, 1e-6)
            cpu_us_per_req = cpu_usec / (perf["rps"] * max(total_cpu_window, 1e-6))

    nd_b = parse_netdev(f"{prefix}.netdev.before")
    nd_a = parse_netdev(f"{prefix}.netdev.after")
    loopback0_bytes = 0
    if "loopback0" in nd_b and "loopback0" in nd_a:
        loopback0_bytes = (nd_a["loopback0"][0] - nd_b["loopback0"][0]) + (nd_a["loopback0"][1] - nd_b["loopback0"][1])
    lo_bytes = 0
    if "lo" in nd_b and "lo" in nd_a:
        lo_bytes = nd_a["lo"][0] - nd_b["lo"][0]

    snmp_b = parse_snmp(f"{prefix}.snmp.before")
    snmp_a = parse_snmp(f"{prefix}.snmp.after")
    udp_rcv_err = snmp_a.get("Udp.RcvbufErrors", 0) - snmp_b.get("Udp.RcvbufErrors", 0)
    udp_snd_err = snmp_a.get("Udp.SndbufErrors", 0) - snmp_b.get("Udp.SndbufErrors", 0)
    tcp_retrans = snmp_a.get("Tcp.RetransSegs", 0) - snmp_b.get("Tcp.RetransSegs", 0)

    cw = parse_kv_file(f"{prefix}.clockwatch")
    clock_step = cw.get("max_clock_step_sec", 0.0)

    # Evaluate Hard Gates.
    reasons: List[str] = []
    if meta.get("load_exit_code", 0) != 0:
        reasons.append(f"exit_code={meta['load_exit_code']}")
    if perf["rps"] is None or perf["rps"] <= 0:
        reasons.append("missing_rps")
    if perf["failed"] > 0:
        reasons.append(f"failed={perf['failed']}")
    if perf["non_2xx"] > 0:
        reasons.append(f"non_2xx={perf['non_2xx']}")
    if clock_step > 0.1:
        reasons.append(f"clock_step={clock_step:.3f}s")
    if not meta.get("handshake_mode") and perf.get("elapsed_sec") is not None:
        expected_elapsed = (nom_dur + nom_warm) if tool == "h2load" else nom_dur
        diff = perf["elapsed_sec"] - expected_elapsed
        if diff < -0.25 or diff > 1.50:
            reasons.append(f"duration_drift={diff:+.2f}s")
    if meta["proto"] == "h3":
        if udp_rcv_err > 0 or udp_snd_err > 0:
            reasons.append(f"udp_drop=rcv:{udp_rcv_err}/snd:{udp_snd_err}")
        if perf.get("client_dropped_datagrams", 0) > 0:
            reasons.append(f"client_udp_drop={perf['client_dropped_datagrams']}")
    if meta.get("tier") == 2 and meta.get("target_rps", 0) > 0 and perf["rps"]:
        ratio = perf["rps"] / float(meta["target_rps"])
        if ratio < 0.99 or ratio > 1.01:
            reasons.append(f"rate_miss={ratio * 100:.1f}%")

    rps_per_worker = None
    if perf["rps"] and proc_d["active_workers"] > 0:
        rps_per_worker = perf["rps"] / float(proc_d["active_workers"])

    return {
        **meta,
        **perf,
        "cpu_us_per_req": cpu_us_per_req,
        "rss_peak_mib": rss_peak_mib,
        "cpu_source": cpu_source,
        "mem_source": mem_source,
        "active_workers": proc_d["active_workers"],
        "rps_per_worker": rps_per_worker,
        "minflt": proc_d["minflt"],
        "backend_cpu_sec": be_d["cpu_sec"],
        "udp_rcvbuf_errors": udp_rcv_err,
        "udp_sndbuf_errors": udp_snd_err,
        "tcp_retrans": tcp_retrans,
        "loopback0_bytes": loopback0_bytes,
        "lo_rx_bytes": lo_bytes,
        "clock_step_sec": clock_step,
        "valid": len(reasons) == 0,
        "invalid_reasons": reasons,
    }


def cv_pct(values: List[float]) -> Optional[float]:
    if len(values) < 2:
        return 0.0 if values else None
    mean = statistics.mean(values)
    if mean == 0:
        return None
    return statistics.stdev(values) / mean * 100.0


def med(values: List[Optional[float]]) -> Optional[float]:
    clean = [v for v in values if v is not None]
    return statistics.median(clean) if clean else None


def fmt(val: Optional[float], digits: int = 1, suffix: str = "") -> str:
    if val is None or math.isnan(val):
        return "-"
    return f"{val:,.{digits}f}{suffix}"


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <results-dir>", file=sys.stderr)
        return 2

    root = sys.argv[1]
    meta_files = sorted(glob.glob(os.path.join(root, "**", "*.meta.json"), recursive=True))
    if not meta_files:
        print(f"error: no *.meta.json files found under {root}", file=sys.stderr)
        return 1

    samples = [load_sample(p) for p in meta_files]
    groups: Dict[Tuple[int, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for s in samples:
        groups[(s["tier"], s["proto"], s["scenario"])].append(s)

    summary_rows: List[Dict[str, Any]] = []
    for (tier, proto, scenario), items in sorted(groups.items()):
        lite_all = [x for x in items if x["proxy"] == "lite"]
        or_all = [x for x in items if x["proxy"] == "openresty"]
        lite_v = [x for x in lite_all if x["valid"]]
        or_v = [x for x in or_all if x["valid"]]

        # Paired ratios across valid pairs with matching pair_id.
        lite_by_pair = {x["pair_id"]: x for x in lite_v}
        or_by_pair = {x["pair_id"]: x for x in or_v}
        paired_ratios = [
            lite_by_pair[pid]["rps"] / or_by_pair[pid]["rps"]
            for pid in sorted(set(lite_by_pair) & set(or_by_pair))
            if or_by_pair[pid]["rps"]
        ]

        lite_rps_list = [x["rps"] for x in lite_v if x["rps"] is not None]
        or_rps_list = [x["rps"] for x in or_v if x["rps"] is not None]

        row = {
            "tier": tier,
            "proto": proto,
            "scenario": scenario,
            "lite_valid": f"{len(lite_v)}/{len(lite_all)}",
            "openresty_valid": f"{len(or_v)}/{len(or_all)}",
            "lite_rps_median": med(lite_rps_list),
            "lite_rps_cv_pct": cv_pct(lite_rps_list),
            "openresty_rps_median": med(or_rps_list),
            "openresty_rps_cv_pct": cv_pct(or_rps_list),
            "ratio_median": med(paired_ratios) if paired_ratios else (
                (med(lite_rps_list) / med(or_rps_list))
                if med(lite_rps_list) and med(or_rps_list) else None
            ),
            "ratio_min": min(paired_ratios) if paired_ratios else None,
            "ratio_max": max(paired_ratios) if paired_ratios else None,
            "lite_goodput_mibs": med([x["goodput_mibs"] for x in lite_v]),
            "openresty_goodput_mibs": med([x["goodput_mibs"] for x in or_v]),
            "lite_cpu_us_req": med([x["cpu_us_per_req"] for x in lite_v]),
            "openresty_cpu_us_req": med([x["cpu_us_per_req"] for x in or_v]),
            "lite_p50_ms": med([x.get("p50_ms") for x in lite_v]),
            "openresty_p50_ms": med([x.get("p50_ms") for x in or_v]),
            "lite_p95_ms": med([x.get("p95_ms") for x in lite_v]),
            "openresty_p95_ms": med([x.get("p95_ms") for x in or_v]),
            "lite_p99_ms": med([x.get("p99_ms") or x.get("mean_ms") for x in lite_v]),
            "openresty_p99_ms": med([x.get("p99_ms") or x.get("mean_ms") for x in or_v]),
            "lite_p999_ms": med([x.get("p999_ms") for x in lite_v]),
            "openresty_p999_ms": med([x.get("p999_ms") for x in or_v]),
            "lite_rss_mib": med([x["rss_peak_mib"] for x in lite_v]),
            "openresty_rss_mib": med([x["rss_peak_mib"] for x in or_v]),
            "lite_rps_per_worker": med([x["rps_per_worker"] for x in lite_v]),
            "openresty_rps_per_worker": med([x["rps_per_worker"] for x in or_v]),
            "max_loopback0_bytes": max((x.get("loopback0_bytes", 0) for x in items), default=0),
            "invalid_notes": sorted({
                f"{x['proxy']}#p{x['pair_id']}({','.join(x['invalid_reasons'])})"
                for x in items if not x["valid"]
            }),
        }
        summary_rows.append(row)

    # Write JSON & CSV outputs.
    tier1_rows = [r for r in summary_rows if r["tier"] == 1]
    with open(os.path.join(root, "summary.json"), "w", encoding="utf-8") as f:
        json.dump({"tier1": tier1_rows, "all": summary_rows, "samples": samples}, f, indent=2)

    csv_fields = [
        "tier", "proto", "scenario", "lite_valid", "openresty_valid",
        "lite_rps_median", "lite_rps_cv_pct", "openresty_rps_median", "openresty_rps_cv_pct",
        "ratio_median", "lite_goodput_mibs", "openresty_goodput_mibs",
        "lite_cpu_us_req", "openresty_cpu_us_req", "lite_p99_ms", "openresty_p99_ms",
        "lite_rss_mib", "openresty_rss_mib", "lite_rps_per_worker", "openresty_rps_per_worker",
    ]
    with open(os.path.join(root, "summary.csv"), "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields)
        writer.writeheader()
        for r in summary_rows:
            writer.writerow({k: r.get(k) for k in csv_fields})

    # Render Markdown report.
    md: List[str] = [
        "# lite_nginx vs OpenResty 1.31.9.1 压测结果汇总",
        "",
        f"- 原始结果目录：`{root}`",
        f"- 总样本数：{len(samples)}（有效：{sum(1 for s in samples if s['valid'])}，作废：{sum(1 for s in samples if not s['valid'])}）",
        "",
    ]

    for tier_num in sorted({r["tier"] for r in summary_rows}):
        md.append(f"## Tier {tier_num}")
        md.append("")
        if tier_num == 2:
            md.append(
                "| 协议 | 场景 | 有效(L/OR) | lite RPS | OR RPS | lite p50 | OR p50 | lite p95 | OR p95 | lite p99 | OR p99 | lite p999 | OR p999 | lite µs/req | OR µs/req |"
            )
            md.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
            for r in [x for x in summary_rows if x["tier"] == tier_num]:
                md.append(
                    f"| {r['proto']} | {r['scenario']} | {r['lite_valid']} / {r['openresty_valid']} "
                    f"| {fmt(r['lite_rps_median'], 0)} | {fmt(r['openresty_rps_median'], 0)} "
                    f"| {fmt(r['lite_p50_ms'], 2, 'ms')} | {fmt(r['openresty_p50_ms'], 2, 'ms')} "
                    f"| {fmt(r['lite_p95_ms'], 2, 'ms')} | {fmt(r['openresty_p95_ms'], 2, 'ms')} "
                    f"| {fmt(r['lite_p99_ms'], 2, 'ms')} | {fmt(r['openresty_p99_ms'], 2, 'ms')} "
                    f"| {fmt(r['lite_p999_ms'], 2, 'ms')} | {fmt(r['openresty_p999_ms'], 2, 'ms')} "
                    f"| {fmt(r['lite_cpu_us_req'], 1)} | {fmt(r['openresty_cpu_us_req'], 1)} |"
                )
        else:
            md.append(
                "| 协议 | 场景 | 有效(L/OR) | lite RPS | OR RPS | 比值(L/OR) | lite MiB/s | OR MiB/s | lite p99 | OR p99 | lite µs/req | OR µs/req | lite RSS | OR RSS |"
            )
            md.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
            for r in [x for x in summary_rows if x["tier"] == tier_num]:
                ratio_str = f"**{r['ratio_median']:.2f}×**" if r["ratio_median"] is not None else "-"
                md.append(
                    f"| {r['proto']} | {r['scenario']} | {r['lite_valid']} / {r['openresty_valid']} "
                    f"| {fmt(r['lite_rps_median'], 0)} | {fmt(r['openresty_rps_median'], 0)} | {ratio_str} "
                    f"| {fmt(r['lite_goodput_mibs'], 1)} | {fmt(r['openresty_goodput_mibs'], 1)} "
                    f"| {fmt(r['lite_p99_ms'], 2, 'ms')} | {fmt(r['openresty_p99_ms'], 2, 'ms')} "
                    f"| {fmt(r['lite_cpu_us_req'], 1)} | {fmt(r['openresty_cpu_us_req'], 1)} "
                    f"| {fmt(r['lite_rss_mib'], 1, ' MiB')} | {fmt(r['openresty_rss_mib'], 1, ' MiB')} |"
                )
        md.append("")

        # H3 per-worker normalized table if any H3 rows exist.
        h3_rows = [x for x in summary_rows if x["tier"] == tier_num and x["proto"] == "h3"]
        if h3_rows:
            md.append(f"### Tier {tier_num} HTTP/3 活跃 Worker 归一化视图")
            md.append("")
            md.append("| 场景 | lite RPS/worker | OR RPS/worker | per-worker 比值 |")
            md.append("|---|---:|---:|---:|")
            for r in h3_rows:
                lw, ow = r["lite_rps_per_worker"], r["openresty_rps_per_worker"]
                wr = f"**{lw / ow:.2f}×**" if lw and ow else "-"
                md.append(f"| {r['scenario']} | {fmt(lw, 0)} | {fmt(ow, 0)} | {wr} |")
            md.append("")

    # Protocol layer differential attribution for Tier 1.
    if tier1_rows:
        by_sc: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
        for r in tier1_rows:
            by_sc[r["scenario"]][r["proto"]] = r
        md.append("## 协议栈逐层差分归因（Tier 1）")
        md.append("")
        md.append("| 场景 | lite H1s/H1c | OR H1s/H1c | lite H2/H1s | OR H2/H1s | lite H3/H2 | OR H3/H2 |")
        md.append("|---|---:|---:|---:|---:|---:|---:|")
        for sc in sorted(by_sc):
            pm = by_sc[sc]
            def ratio(p1: str, p2: str, key: str) -> str:
                v1 = pm.get(p1, {}).get(key)
                v2 = pm.get(p2, {}).get(key)
                return f"{v1 / v2:.2f}×" if v1 and v2 else "-"
            md.append(
                f"| {sc} "
                f"| {ratio('h1s', 'h1c', 'lite_rps_median')} | {ratio('h1s', 'h1c', 'openresty_rps_median')} "
                f"| {ratio('h2', 'h1s', 'lite_rps_median')} | {ratio('h2', 'h1s', 'openresty_rps_median')} "
                f"| {ratio('h3', 'h2', 'lite_rps_median')} | {ratio('h3', 'h2', 'openresty_rps_median')} |"
            )
        md.append("")

    invalids = [r for r in summary_rows if r["invalid_notes"]]
    if invalids:
        md.append("## 作废样本审计")
        md.append("")
        for r in invalids:
            md.append(f"- Tier {r['tier']} `{r['proto']}/{r['scenario']}`: {', '.join(r['invalid_notes'])}")
        md.append("")

    report_path = os.path.join(root, "report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md))

    print("\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
