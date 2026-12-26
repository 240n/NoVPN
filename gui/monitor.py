"""Per-scope live rates. No packet payloads or remote IP addresses are stored."""

import json
import os
import re
import socket
import subprocess as sp
import sys
import time
from collections import Counter, defaultdict, deque
from pathlib import Path

if not getattr(sys.modules[__name__].__loader__, "archive", None):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import game_state
import traffic
from rules import read

HISTORY = 60


def session_rows(uid, snapshot=None):
    """Report assigned modes separately from actual output counters."""
    state = dict(re.findall(r"(?m)^(\S+) (direct|vpn)$", read(traffic.RUNTIME / f"steam-{uid}")))
    rows, owners = {}, {}
    by_key = {
        r["key"]: r for r in (snapshot or {}).get("rows", []) if r["key"] and r["status"] != "inherited"
    }
    scopes = traffic.scopes(uid, state=snapshot)
    for scope, (rel, inode) in sorted(scopes.items(), key=lambda x: -x[1][0].count("/")):
        names = Counter()
        for file in (traffic.CGROUP / rel).rglob("cgroup.procs"):
            for pid in read(file).splitlines():
                if pid in owners or not pid.isdecimal():
                    continue
                name = read(game_state.PROC / pid / "comm").strip()
                if name:
                    names[name] += 1
                    owners[pid] = scope
        if not names:
            continue
        game = re.fullmatch(r"app-steam-app(\d+)-\d+\.scope", scope)
        appid = game[1] if game else ""
        mode = state.get(scope, "?") if game else ("direct" if scope.startswith("novpn-") else "vpn")
        live = by_key.get(scope)
        if live and live["ino"] == inode:
            mode = live["mode"]
            appid = live["appid"]
        elif scope.startswith("steam/"):
            mode = "?"
        processes = ", ".join(n + (" ×" + str(c) if c > 1 else "") for n, c in names.most_common(6))
        rows[scope] = dict(
            scope=scope,
            inode=str(inode),
            title=("Торренты · " if scope.startswith("novpn-torrent-") else "")
            + next((n for n in names if n not in ("bwrap", "systemd-run", "python3")), next(iter(names))),
            detail=processes,
            mode=mode,
            appid=appid,
            systemDns="/novpn-systemdns.slice/" in rel or bool(live and live["systemDns"]),
        )
    return rows, owners


def tcp_counters(lines, owners):
    # Socket inode + owner group avoids counting a shared socket twice.
    values = {}
    for line in lines.splitlines():
        pids = re.findall(r"\bpid=(\d+)", line)
        scope = next((owners[p] for p in pids if p in owners), None)
        ino = re.search(r"\bino:(\d+)", line)
        if not scope or not ino:
            continue
        fields = dict(re.findall(r"\b(bytes_received|bytes_sent):(\d+)", line))
        values[(scope, ino[1])] = (int(fields.get("bytes_received", 0)), int(fields.get("bytes_sent", 0)))
    return values


def speed(value):
    for unit in ("Б/с", "КиБ/с", "МиБ/с", "ГиБ/с"):
        if value < 1024 or unit == "ГиБ/с":
            return (f"{value:.0f}" if unit == "Б/с" else f"{value:.1f}").replace(".", ",") + " " + unit
        value /= 1024


def observed_device(sample, current, previous, tx, wan):
    """Report only devices with observed bytes. Untracked packets are unknown."""
    if tx <= 0 or not sample.get("iface"):
        return ""
    if "devices" not in sample:
        # 2.0 counts in OUTPUT, before the final route is known.
        return sample["iface"] if wan >= tx else "Другой интерфейс" if not wan else "Несколько путей"
    found = [sample["iface"]] if wan > 0 else []
    for i, device in enumerate(sample["devices"][:8]):
        key = f"dev{i}_"
        if current.get(key, 0) > previous.get(key, 0):
            found.append(device)
    if current.get("other", 0) > previous.get("other", 0):
        found.append("Другой интерфейс")
    return " + ".join(found)


class LiveMeter:
    """One reader per window. Called serially on a worker, never blocks the event loop."""

    def __init__(self):
        self.uid = os.getuid()
        self.launches = []
        self.observer = "missing"
        self.limited = False
        self.last_path = {}
        self.stamp = None
        self.sock = None
        self.buffer = b""
        self.rows = {}
        self.owners = {}
        self.last_scan = 0
        self.previous = None
        self.history = defaultdict(lambda: deque(maxlen=HISTORY))
        self.tcp = {}

    def close(self):
        if self.sock:
            self.sock.close()
        self.sock = None
        self.buffer = b""
        self.previous = None
        self.last_scan = 0
        self.tcp = {}
        self.history.clear()
        self.last_path.clear()
        self.stamp = None

    def full(self):
        path = traffic.RUNTIME / f"traffic-{self.uid}.sock"
        if not path.is_socket():
            if self.sock:
                self.close()
            return None
        try:
            if not self.sock:
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.settimeout(0.75)
                self.sock.connect(str(path))
            self.sock.settimeout(1.7)
            while b"\n" not in self.buffer:
                chunk = self.sock.recv(16384)
                if not chunk or len(self.buffer) > 1024 * 1024:
                    raise ValueError("incomplete sample")
                self.buffer += chunk
            *lines, self.buffer = self.buffer.split(b"\n")
            sample = json.loads(lines[-1])
            if "error" in sample:
                return None
            return sample
        except (OSError, ValueError):
            self.close()
            return None

    def fallback(self):
        if not self.rows:
            return dict(generation="tcp", time=time.monotonic(), values={})
        try:
            lines = sp.check_output(
                ["ss", "-HtinpeO"], text=True, errors="replace", timeout=2, stderr=sp.DEVNULL
            )
        except (OSError, sp.SubprocessError):
            return dict(generation="none", time=time.monotonic(), values={})
        fresh = tcp_counters(lines, self.owners)
        data = {name: dict(rx=0, tx=0, wan=0) for name in self.rows}
        if self.previous and self.previous["generation"] == "tcp":
            for key, current in fresh.items():
                prior = self.tcp.get(key, current)
                for i, field in enumerate(("rx", "tx")):
                    data[key[0]][field] += max(0, current[i] - prior[i])
            for name in data:
                for field in ("rx", "tx"):
                    data[name][field] += self.previous["values"].get(name, {}).get(field, 0)
        self.tcp = fresh
        return dict(generation="tcp", time=time.monotonic(), values=data)

    def update(self, sample):
        source = sample["generation"]
        full = source not in ("tcp", "none")
        old = self.previous
        elapsed = sample["time"] - old["time"] if old else 0
        same = old and old["generation"] == source and 0 < elapsed < 10
        self.previous = sample
        if not same:
            self.last_path.clear()
        items = []
        total = [0, 0]
        for name, row in self.rows.items():
            previous = old["values"].get(name, {}) if same else {}
            current = sample["values"].get(name, {})
            rx, tx, wan = [
                max(0, (current[k] - previous[k]) / elapsed) if k in previous and k in current else 0
                for k in ("rx", "tx", "wan")
            ]
            valid = bool(previous and current)
            self.history[name].append([rx, tx])
            total[0] += rx
            total[1] += tx
            path = observed_device(sample, current, previous, tx, wan) if full and valid else ""
            if path:
                self.last_path[name] = (sample["time"], path)
            stamp, last = self.last_path.get(name, (0, ""))
            age = max(0, round(sample["time"] - stamp))
            items.append(
                dict(
                    **row,
                    rx=speed(rx) if valid else "—",
                    tx=speed(tx) if valid else "—",
                    path=path,
                    observed=last if age <= 30 else "",
                    age=age if last and age <= 30 else -1,
                    measured=valid,
                    history=list(self.history[name]),
                )
            )
        self.history[""].append(total)
        for key in list(self.history):
            if key and key not in self.rows:
                del self.history[key]
                self.last_path.pop(key, None)
        lookup = {row["scope"]: row for row in items}
        launches = []
        for game in self.launches:
            reading = lookup.get(game["key"], {})
            final = full and "devices" in sample
            launches.append(
                dict(
                    **game,
                    device=reading.get("observed", "") if final else "",
                    graph=bool(reading),
                    age=reading.get("age", -1) if final else -1,
                )
            )
        return dict(
            items=items,
            launches=launches,
            observer=self.observer,
            limited=self.limited,
            finalDevices=full and "devices" in sample,
            history=list(self.history[""]),
            rx=speed(total[0]),
            tx=speed(total[1]),
            source="nft" if full else source,
            measured=any(row["measured"] for row in items),
        )

    def poll(self):
        try:
            stamp = (traffic.RUNTIME / f"steam-{self.uid}.tsv").stat().st_mtime_ns
        except OSError:
            stamp = None
        if self.stamp != stamp or time.monotonic() - self.last_scan >= 2.5:
            snapshot = game_state.snapshot(self.uid, traffic.CGROUP, traffic.RUNTIME)
            self.rows, self.owners = session_rows(self.uid, snapshot)
            self.observer = (snapshot or {}).get("source", "missing")
            self.limited = (snapshot or {}).get("limited", False)
            self.launches = [game_state.describe(row, self.uid) for row in (snapshot or {}).get("rows", [])]
            self.last_scan = time.monotonic()
            self.stamp = stamp
        return self.update(self.full() or self.fallback())
