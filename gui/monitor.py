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
import route_meter
from rules import read

HISTORY = 60
NET_DEVICES = Path("/sys/class/net")


def tunnel_device(sample, current, previous):
    """Only final TX counters and kernel tunnel evidence, never a guessed name or IP."""
    for index, name in enumerate(sample.get("devices", [])[:8]):
        key = f"dev{index}_"
        if (
            name == sample.get("iface")
            or not traffic.IFACE.fullmatch(name)
            or key not in previous
            or current.get(key, 0) <= previous[key]
        ):
            continue
        device = NET_DEVICES / name
        if (device / "tun_flags").is_file() or "DEVTYPE=wireguard" in read(device / "uevent").splitlines():
            return name
    return ""


def browser_sample(core, known):
    """Called on a worker. Pass file identities only, never application arguments."""
    try:
        raw = sp.check_output([core, "browsers", *known], stdin=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
        return {"rows": json.loads(raw)}
    except (OSError, sp.SubprocessError, ValueError):
        return {"unavailable": True}


class BrowserAlerts:
    """Keep process membership separate from measured egress and engine metadata."""

    def __init__(self):
        self.versions = {}
        self.rows = {}
        self.pending = {}
        self.notified = set()

    def update(self, records, now):
        rows, pending, versions = {}, {}, {}
        for record in records:
            row = record.copy()
            key = row.pop("file")
            if key:
                cached = self.versions.get(key, (row["chrome"], row["electron"]))
                versions[key] = (row["chrome"], row["electron"]) = cached
            engine = []
            if row["electron"]:
                engine.append("Electron " + row["electron"])
            if row["chrome"]:
                engine.append("Chromium " + row["chrome"])
            row["engine"] = "  ·  ".join(engine) or "Версия движка неизвестна"
            ident = (row["pid"], row["start"], row["scope"])
            previous = self.rows.get(ident, {})
            row["tunnel"] = previous.get("tunnel", "")
            row["warning"] = ""
            if row["escaped"]:
                since = self.pending.get((ident, row["escaped"]), now)
                pending[ident, row["escaped"]] = since
                if now - since >= 0.6:
                    role = "Основной процесс" if row["escaped"] == row["pid"] else "Сетевой процесс"
                    row["warning"] = (
                        f"{role} (PID {row['escaped']}) вне группы NoVPN. "
                        + (
                            "Отдельный DNS и привязка к адаптеру не гарантированы."
                            if row["strict"]
                            else "Новые соединения могут идти через VPN."
                        )
                        + " Полностью закройте приложение, включая трей, и запустите через NoVPN."
                    )
            rows[ident] = row
        self.rows, self.pending = rows, pending
        self.notified.intersection_update(rows)
        self.versions.update(versions)
        if len(self.versions) > 64:
            self.versions = versions

    def traffic(self, sample):
        if not sample.get("finalDevices"):
            return False
        outputs = {
            item["scope"]: item
            for item in sample["items"]
            if item.get("tunnel") and item["mode"] == "direct" and item.get("measured")
        }
        changed = False
        for row in self.rows.values():
            output = outputs.get(row["scope"])
            if output:
                text = (
                    f"Часть трафика группы прошла через туннель {output['tunnel']}. "
                    f"Для прямого доступа выбран {output['uplink']}."
                )
                if text != row["tunnel"]:
                    row["tunnel"] = text
                    changed = True
        return changed

    def messages(self):
        for ident, row in self.rows.items():
            warning = row["warning"] or row["tunnel"]
            if warning and ident not in self.notified:
                self.notified.add(ident)
                yield f"{row['name']} · {row['engine']}. {warning}"


def launch_rows(rows):
    """Keep the game card when a shared Steam launcher is already in its chain.

    Only the presentation and its notifications use this view. The complete
    observer snapshot remains the source for routing, diagnostics and meters.
    """
    helpers = {}
    for index, row in enumerate(rows):
        chain = row.get("chain")
        if (row["status"] == "shared" and row["mode"] == "?" and row["appid"]
                and row.get("evidence") in ("steam-log", "appid")
                and chain and chain[0][2] == "steam" and chain[-1][2] != "steam"
                and not route_meter.SESSION.fullmatch(row["path"])):
            pid, start, _ = chain[-1]
            helpers[row["appid"], row["wanted"], pid, start] = index
    if not helpers:
        return rows

    hidden = set()
    for row in rows:
        if (row["status"] not in ("system", "marked", "nft-only")
                or row["mode"] != row["wanted"] or not row.get("chain")
                or route_meter.SESSION.fullmatch(row["path"])):
            continue
        # A Steam PID or AppID alone can match several concurrent launches.
        # Require the entire launcher chain, including kernel start times,
        # to be a strict prefix of the game in a different live group.
        chain = row["chain"]
        for depth, (pid, start, _) in enumerate(chain[:-1], 1):
            i = helpers.get((row["appid"], row["mode"], pid, start))
            if i is not None and rows[i]["ino"] != row["ino"] and rows[i]["chain"] == chain[:depth]:
                hidden.add(i)
    return [row for i, row in enumerate(rows) if i not in hidden]


def session_rows(uid, snapshot=None):
    """Report assigned modes separately from actual output counters."""
    state = dict(re.findall(r"(?m)^(\S+) (direct|vpn)$", read(traffic.RUNTIME / f"steam-{uid}")))
    rows, owners = {}, {}
    by_key = {
        r["key"]: r for r in (snapshot or {}).get("rows", []) if r["key"] and r["status"] != "inherited"
    }
    scopes = traffic.scopes(uid, state=snapshot)
    for scope, (rel, inode) in sorted(scopes.items(), key=lambda x: -x[1][0].count("/")):
        if route_meter.SESSION.fullmatch(scope.removeprefix("steam/")):
            # The host observes bridge processes, not the originating game.
            continue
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
        mode = state.get(scope, "?") if game else ("direct" if "/novpn.slice/" in rel else "vpn")
        live = by_key.get(scope)
        if live and live["ino"] == inode:
            mode = live["mode"]
            appid = live["appid"]
        elif scope.startswith("steam/"):
            mode = "?"
        processes = ", ".join(n + (" ×" + str(c) if c > 1 else "") for n, c in names.most_common(6))
        torrent = scope.startswith("novpn-torrent-") or f"/{traffic.STRICT}/" in rel
        rows[scope] = dict(
            scope=scope,
            torrent=torrent,
            inode=str(inode),
            title=("Торренты · " if torrent else "")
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
        self.split = {}
        self.split_previous = {}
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

    def close_host(self):
        if self.sock:
            self.sock.close()
        self.sock = None
        self.buffer = b""
        self.previous = None

    def close(self):
        self.close_host()
        self.last_scan = 0
        self.tcp = {}
        self.history.clear()
        self.split.clear()
        self.split_previous.clear()
        self.last_path.clear()
        self.stamp = None

    def full(self):
        path = traffic.RUNTIME / f"traffic-{self.uid}.sock"
        if not path.is_socket():
            if self.sock:
                self.close_host()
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
            self.close_host()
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
            for key in list(self.last_path):
                if key not in self.split:
                    self.last_path.pop(key, None)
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
                    tunnel=tunnel_device(sample, current, previous) if path and full else "",
                    uplink=sample.get("iface", ""),
                    observed=last if age <= 30 else "",
                    age=age if last and age <= 30 else -1,
                    measured=valid,
                    history=list(self.history[name]),
                )
            )
        current_split = route_meter.sample(self.uid, self.split)
        now = time.monotonic() if self.split else 0
        for key, row in self.split.items():
            new = current_split.get(key)
            rates = route_meter.rates(self.split_previous.get(key), new)
            valid = rates is not None
            if not valid:
                self.history[key].clear()
                self.last_path.pop(key, None)
            rx1, tx1, rx2, tx2 = rates or (0, 0, 0, 0)
            rx, tx = rx1 + rx2, tx1 + tx2
            total[0] += rx
            total[1] += tx
            self.history[key].append([rx, tx])
            path = ""
            if new:
                _, wan_name, vpn_name = new[0]
                path = " + ".join(label for label, amount in
                                  [(wan_name, rx1 + tx1), (vpn_name, rx2 + tx2)] if amount > 0)
            if path:
                self.last_path[key] = (now, path)
            stamp, last = self.last_path.get(key, (0, ""))
            age = round(now - stamp)
            role = row["role"]
            items.append(dict(row, mode=role if new else "?", routeReady=bool(new),
                protection=new[3] if new else None,
                routeLabel=route_meter.ROUTE[role] if new else "Нет данных",
                splitLabel=(f"Напрямую ↓{speed(rx1)} ↑{speed(tx1)}   ·   VPN ↓{speed(rx2)} ↑{speed(tx2)}"
                            if valid else ("Собираю показания…" if new else "Нет счётчиков сеанса")),
                rx=speed(rx) if valid else "—", tx=speed(tx) if valid else "—",
                path=path, tunnel="", uplink=new[0][1] if new else "",
                observed=last if age <= 30 else "", age=age if last and age <= 30 else -1,
                measured=valid, history=list(self.history[key])))
        self.split_previous = current_split
        self.history[""].append(total)
        for key in list(self.history):
            if key and key not in self.rows and key not in self.split:
                del self.history[key]
                self.last_path.pop(key, None)
        lookup = {row["scope"]: row for row in items}
        launches = []
        active_games = {(m[1], g["appid"]) for g in self.launches
                        if (m := route_meter.SESSION.fullmatch(g.get("group", "")))
                        and m[2] != "client" and g["key"] in lookup}
        for game in self.launches:
            reading = lookup.get(game["key"], {})
            session = route_meter.SESSION.fullmatch(game.get("group", ""))
            if session:
                if session[2] == "client" and (session[1], game["appid"]) in active_games:
                    continue
                launches.append(route_meter.decorate(game, reading))
                continue
            final = full and "devices" in sample
            launches.append(
                dict(
                    **game,
                    device=reading.get("observed", "") if final else "",
                    graph=bool(reading),
                    age=reading.get("age", -1) if final else -1,
                )
            )
        measured = any(row["measured"] for row in items)
        return dict(
            items=items,
            isolated=bool(self.split),
            launches=launches,
            observer=self.observer,
            limited=self.limited,
            finalDevices=full and "devices" in sample,
            history=list(self.history[""]),
            rx=speed(total[0]) if measured else "—",
            tx=speed(total[1]) if measured else "—",
            source="nft" if full else source,
            measured=measured,
        )

    def poll_session(self, unit):
        """One unit only. No host socket, application scan, browser or TCP fallback."""
        self.rows = {}
        self.owners = {}
        self.launches = []
        self.split = route_meter.groups(self.uid, [], only=unit)
        return self.update(dict(time=time.monotonic(), generation="none", values={}))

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
            launches = launch_rows((snapshot or {}).get("rows", []))
            self.launches = [game_state.describe(row, self.uid) for row in launches]
            self.launches = [route_meter.aggregate_game(game) for game in self.launches]
            self.split = route_meter.groups(self.uid, self.launches)
            self.last_scan = time.monotonic()
            self.stamp = stamp
        return self.update(self.full() or self.fallback())
