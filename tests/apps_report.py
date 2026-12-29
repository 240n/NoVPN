#!/usr/bin/env python3
"""Check all offline VM verdicts and export data without VM IDs or systemd logs."""
import argparse
import hashlib
import itertools
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

SUITES = ("timing", "full", "handover", "unsupported", "compat", "bench", "bulk", "pinned", "churn")
MODES = {1: "direct", 2: "viavpn", 3: "strict"}
PROFILES = {0: "off", 3: "light", 16: "full"}
CASES = set(itertools.product(MODES, (2, 10), (1, 2)))


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_logs(folder, binary):
    result = {}
    kernel = set()
    hashes = set()
    for suite in SUITES:
        text = (folder / f"{suite}.log").read_text()
        lines = text.splitlines()
        build, = [line.split() for line in lines if line.startswith("APP_BUILD ")]
        need(len(build) == 4 and build[2:] == [suite, "kvm"], f"{suite}: wrong build type")
        need(re.fullmatch(r"[a-f0-9]{64}", build[1]), "Missing executable hash")
        hashes.add(build[1])
        version, = [line.split()[-1] for line in lines if line.startswith("NoVPN offline boot ")]
        kernel.add(version)
        need(lines.count("Guest exit code 0") == 1 and "PASS offline kernel" in lines, suite)
        need("VM test failed" not in text and "Kernel panic" not in text, suite)
        records = defaultdict(list)
        for line in lines:
            if line.startswith("APP_") and not line.startswith("APP_BUILD "):
                key, raw = line.split(" ", 1)
                records[key[4:].lower()].append(json.loads(raw))
        result[suite] = dict(records=records, checks=[s[5:] for s in lines if s.startswith("PASS ")])
    need(len(hashes) == 1 and len(kernel) == 1, "Do not mix builds or kernels")
    digest = hashes.pop()
    if binary:
        need(digest == hashlib.sha256(binary.read_bytes()).hexdigest(), "Binary changed since test")
    return result, digest, kernel.pop()


def distribution(series):
    values = sorted(series)
    n = len(values)
    need(n > 0, "Empty series")
    return dict(n=n, min=values[0], median=median(values), p95=values[(95 * n - 1) // 100], max=values[-1])


def times(data):
    normal = list(itertools.chain(*data["times"]))
    early = list(itertools.chain(*data["early"]))
    for rows, size, count in ((normal, 6, 25), (early, 4, 5)):
        need(Counter(tuple(r[:3]) for r in rows) == {case: count for case in CASES}, "Incomplete matrix")
        need(all(len(r) == size and min(r[3:]) >= 0 for r in rows), "Bad time sample")
    need(all(row[4] <= row[5] for row in normal), "Selection after socket returned")
    result = {}
    for mode, name in MODES.items():
        stats = {}
        for idx, label in enumerate(("lead_ns", "from_pre_call_to_hook_ns", "socket_call_ns"), 3):
            stats[label] = distribution(r[idx] for r in normal if r[0] == mode)
        stats["early_commit_to_hook_ns"] = distribution(r[3] for r in early if r[0] == mode)
        result[name] = stats
    return result


def routes(logs):
    samples = logs["full"]["records"]["counts"] + logs["handover"]["records"]["counts"]
    data = dict(samples)
    need(len(samples) == len(data), "Duplicate counter sets")
    for group in ("vpn-control", "vpn-still-up"):
        r = data[group]
        need(min(r["vpn_udp"], r["vpn_tcp"], r["vpn_data"]) > 0 and not r["wan_data"], group)
    need(data["direct"]["wan_data"] > 0 and not data["direct"]["vpn_data"], "direct")
    for group in ("strict-sockets", "libtorrent", "qbittorrent", "dns-interception", "lost-uplink", "handover"):
        r = data[group]
        need(set(r) == set(data["vpn-control"]), "Invalid counter keys")
        for key in ("vpn_udp", "vpn_tcp", "vpn_user", "vpn_data", "tun_udp", "tun_tcp", "tun_user",
                    "tun_data", "stub"):
            need(r[key] == 0, f"{group} sent packets to {key}")
        if group not in ("dns-interception", "lost-uplink"):
            need(r["wan_udp"] > 0 and r["wan_data"] > 0, group)
    need(data["strict-sockets"]["wan_tcp"] > 0, "No TCP DNS coverage")
    return data


def hooks_ns(row):
    return sum(pair[0] for pair in row["hooks"].values())


def cpu(bench):
    idle = {}
    for row in bench["idle"]:
        profile = PROFILES[len(row["hooks"])]
        need(row["elapsed_ns"] >= 15_000_000_000 and not row["changed_threads"], "Idle duration/churn")
        idle[profile] = dict(services_pct=100 * sum(row["services_ns"].values()) / row["elapsed_ns"],
                             hooks_pct=100 * hooks_ns(row) / row["elapsed_ns"])
    need(set(idle) == set(PROFILES.values()), "Missing idle samples")
    paced = {}
    for row in bench["hooks"]:
        if row["work"] == "paced":
            need(row["n"] == 1200 and row["elapsed_ns"] > 9_000_000_000, "Paced duration")
            paced[row["profile"] + "/" + row["mode"]] = 100 * hooks_ns(row) / row["elapsed_ns"]
    need(set(paced) == {"light/auto", "full/auto", "full/strict"}, "Paced coverage")
    grouped = defaultdict(dict)
    for row in bench["cpu"]:
        name = "on" if row["enabled"] else "off"
        kind = row["work"]
        need(row["n"] == {"batch": 80000, "exchange": 1500}[kind], "Wrong batch size")
        key = f"{name}/{row['mode']}/{kind}"
        grouped[key][row["round"]] = row["cpu_ns"] / row["n"]
    need(len(bench["cpu"]) == 108 and len(grouped) == 12, "Invalid A/B test")
    need(all(set(g) == set(range(9)) for g in grouped.values()), "Missing round")
    return dict(idle_core_pct=idle, udp_hooks_pct=paced,
                client_ns={k: distribution(v.values()) for k, v in grouped.items()})


def churn(rows):
    groups = defaultdict(list)
    for row in rows:
        mode = row["mode"]
        need(row["wall_ns"] > 0 and row["n"] == 512, mode)
        need(len(row["hooks"]) == (0 if mode == "off" else 16), mode)
        groups[mode].append(row)
    need(len(rows) == 150 and set(groups) == {"off", "miss", "mixed"}, "Churn coverage")
    result = {}
    for mode, series in groups.items():
        need({r["round"] for r in series} == set(range(50)), mode)
        result[mode] = dict(hooks_ns_per_child=median(hooks_ns(r) / r["n"] for r in series),
                            group_wall_ns=median(r["wall_ns"] for r in series))
    return result


def pinned(rows):
    groups = defaultdict(list)
    for row in rows:
        key = row["profile"] + "/" + row["mode"]
        need(not row["hooks"] and row["wall_ns"] > 0 and row["n"] == 24 * 1024 * 1024, key)
        groups[key].append(row)
    need(len(rows) == 48 and len(groups) == 6, "Pinned transfers")
    result = {}
    for key, series in groups.items():
        need({r["round"] for r in series} == set(range(8)), key)
        result[key] = dict(client_pct=distribution(100 * r["cpu_ns"] / r["wall_ns"] for r in series),
                           mbit_s=distribution(r["n"] * 8000 / r["wall_ns"] for r in series))
    return result


def bulk(rows):
    groups = defaultdict(list)
    for row in rows:
        key = row["profile"] + "/" + row["mode"]
        need(row["n"] == 24 * 1024 * 1024 and row["wall_ns"] > 0, key)
        need(len(row["hooks"]) == (16 if row["profile"] == "full" else 0), key)
        groups[key].append(row)
    need(len(groups) == 6 and len(rows) == 18, "Incomplete bulk coverage")
    stats = {}
    for key, group in groups.items():
        need({r["round"] for r in group} == {0, 1, 2}, key)
        stats[key] = dict(mbit_s=median(r["n"] * 8000 / r["wall_ns"] for r in group),
                          client_pct=median(100 * r["cpu_ns"] / r["wall_ns"] for r in group),
                          hooks_pct=median(100 * hooks_ns(r) / r["wall_ns"] for r in group))
    return stats


def evaluate(folder, binary=None):
    return summarize(*read_logs(folder, binary))


def summarize(logs, digest, kernel):
    need(set(logs) == set(SUITES), "Incomplete set of regression tests")
    for suite, phrases in {
        "compat": ("40 overlapping launches", "Rust ViaVPN launcher", "full systemd",
                   "no bridge --scope direct", "no bridge --scope via",
                   "no bridge --no-scope direct", "no bridge --no-scope via"),
        "full": ("network tests without timing witness", "parent forks before first socket",
                 "exact executable", "Qt backend", "strict conflict rejected", "strict cannot send",
                 "UDP and TCP DNS redirection attempted", "'altered': 0", "VPN still available"),
        "handover": ("on labWifi", "on labWan"),
        "unsupported": ("inactive BPF LSM refused",),
        "timing": ("first sockets 300", "first sockets 60", "four static Rust ELFs"),
        "bulk": ("inbound TCP inherits", "18 TCP transfers"),
        "bench": ("interleaved CPU control",),
        "churn": ("76800 child launches", "512 rules at 255 bytes"),
        "pinned": ("48 TCP transfers", "sender CPU0, client CPU1, BPF attribution disabled"),
    }.items():
        for phrase in phrases:
            need(any(phrase in ok for ok in logs[suite]["checks"]), f"{suite}: {phrase}")
    summary = dict(timing=times(logs["timing"]["records"]), packets=routes(logs),
                   churn=churn(logs["churn"]["records"]["churn"]),
                   pinned=pinned(logs["pinned"]["records"]["pinned"]),
                   cpu=cpu(logs["bench"]["records"]), tcp=bulk(logs["bulk"]["records"]["bulk"]))
    return dict(core_sha256=digest, kernel=kernel, hypervisor="KVM", vcpu=2, summary=summary, tests=logs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate(args.folder, args.binary)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    print("PASS 9 suites of checks, one kernel and core, 360 first-socket tests, 76800 launches, route controls, CPU and TCP")


if __name__ == "__main__":
    main()
