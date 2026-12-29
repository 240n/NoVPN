"""Private Steam session counters. No process arguments, remote addresses or polling daemon."""
import os
import re
import socket
import stat
import struct
import time
from pathlib import Path

import game_state
from joy import protection
import traffic
from rules import read

RUNTIME = Path("/run/user")
UNIT = re.compile(r"joyboy-[0-9]{6,12}\.service")
SESSION = re.compile(r"app\.slice/(joyboy-[0-9]{6,12}\.service)/(client|auto|vpn|direct)(?:/app-([1-9][0-9]{0,9}))?")
LABEL = {"client": "Steam и загрузки", "auto": "Игры Steam", "direct": "Игры и лаунчеры", "vpn": "Игры через VPN"}
ROUTE = {"client": "Раздельно", "auto": "Автоматически", "direct": "Напрямую", "vpn": "Через VPN"}
REASON = {"client": "Клиент через VPN, распознанные загрузки напрямую",
          "auto": "Игровой UDP напрямую, остальные соединения через VPN",
          "direct": "Прямой маршрут игры и её дочерних процессов",
          "vpn": "Игра и дочерние процессы через VPN"}


def parse(payload):
    if len(payload) > 1024:
        raise ValueError
    header, *lines = payload.decode("ascii").splitlines()
    version, wan, vpn, *counts = header.split()
    if (version not in ("v1", "v2") or wan == vpn or not all(traffic.IFACE.fullmatch(x) for x in (wan, vpn))
            or len(lines) != 4):
        raise ValueError
    if len(counts) != (6 if version == "v2" else 0) or not all(
            re.fullmatch(r"[0-9]{1,20}", x) for x in counts):
        raise ValueError
    stats = protection([list(map(int, counts[i:i+2])) for i in range(0, len(counts), 2)])
    values = {}
    for line in lines:
        role, *fields = line.split()
        if (role not in LABEL or role in values or len(fields) != 5
                or not all(re.fullmatch(r"[0-9]{1,20}", x) and int(x) < 2**64 for x in fields)):
            raise ValueError
        ino, rx, tx, vrx, vtx = map(int, fields)
        if not ino or (role == "direct" and (vrx or vtx)) or (role == "vpn" and (rx or tx)):
            raise ValueError
        values[role] = (ino, rx, tx, vrx, vtx)
    return wan, vpn, values, stats


def query(uid, unit):
    if not UNIT.fullmatch(unit):
        raise ValueError
    folder = RUNTIME / str(uid) / unit.removesuffix(".service")
    path = folder / "routes.sock"
    for entry, kind in [(folder, stat.S_ISDIR), (path, stat.S_ISSOCK)]:
        st = entry.lstat()
        if st.st_uid != uid or st.st_mode & 0o077 or not kind(st.st_mode):
            raise ValueError
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(.35)
        s.connect(str(path))
        pid, owner, _ = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        expected = f"0::/{game_state.session(uid)}/app.slice/{unit}/client"
        if owner != uid or read(game_state.PROC / str(pid) / "cgroup").strip() != expected:
            raise ValueError
        return parse(s.makefile("rb").read(1025))


def aggregate_game(game):
    """The Rust launcher pins a game in a child of the metered route."""
    m = SESSION.fullmatch(game.get("group", ""))
    if not m or not m[3] or m[2] == "client" or int(m[3]) > 0xFFFFFFFF:
        return game
    if str(game.get("appid", "")) != m[3]:
        return game
    group = f"app.slice/{m[1]}/{m[2]}"
    return dict(game, group=group, key=game_state.scope_key(group))


def game_ids(directory):
    """Only live per-game leaves. Bytes remain attributed to the whole role."""
    result = []
    for path in directory.glob("app-*"):
        match = re.fullmatch(r"app-([1-9][0-9]{0,9})", path.name)
        if (match and int(match[1]) <= 0xffffffff and not path.is_symlink()
                and "populated 1" in read(path / "cgroup.events").splitlines()):
            result.append(match[1])
    return sorted(result, key=int)


def verdict(uid, unit, directory, role, key):
    """Match the short-lived decision to the exact live leaf. Never use as a rule."""
    if (not UNIT.fullmatch(unit) or role not in ("auto", "direct", "vpn")
            or not re.fullmatch(r"[1-9][0-9]{0,9}", key) or int(key) > 0xffffffff):
        return ""
    folder = RUNTIME / str(uid) / unit.removesuffix(".service")
    try:
        meta = folder.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != uid or meta.st_mode & 0o077:
            return ""
        fd = os.open(folder / ("game-" + key), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != uid or meta.st_mode & 0o077
                    or not 0 < meta.st_size <= 96):
                return ""
            version, ino, mode, reason = os.read(fd, 97).decode("ascii").split()
        finally:
            os.close(fd)
        leaf = directory / ("app-" + key)
        if (version == "v1" and ino == str(leaf.stat().st_ino) and mode == role
                and reason in ("verified", "fixed", "unconfirmed", "vpn-preflight", "via")
                and (reason not in ("vpn-preflight", "via") or mode == "vpn")
                and (mode != "vpn" or reason not in ("verified", "unconfirmed"))):
            return reason
    except (ValueError, OSError):
        pass
    return ""


def groups(uid, launches, only=None):
    """Deduplicate host-side client rows, which can inherit the same game AppID."""
    root = traffic.CGROUP / game_state.session(uid) / "app.slice"
    if only is not None:
        if not UNIT.fullmatch(only):
            return {}
        units = {only}
    else:
        units = {m[1] for game in launches if (m := SESSION.fullmatch(game.get("group", "")))}
        for path in root.glob("joyboy-*.service"):
            if (UNIT.fullmatch(path.name) and not path.is_symlink()
                    and (RUNTIME / str(uid) / path.stem / "routes.sock").is_socket()):
                units.add(path.name)
    rows = {}
    for unit in sorted(units)[:4]:
        for role, title in LABEL.items():
            rel = f"app.slice/{unit}/{role}"
            directory = root / unit / role
            try:
                inode = directory.stat().st_ino
            except OSError:
                continue
            if (not game_state.live_path(root.parent, rel, inode)
                    or "populated 1" not in read(directory / "cgroup.events").splitlines()):
                continue
            key = game_state.scope_key(rel)
            live = [] if role == "client" else game_ids(directory)
            decisions = {n: verdict(uid, unit, directory, role, n) for n in live}
            rows[key] = dict(scope=key, title=title, role=role, unit=unit, inode=str(inode),
                             liveGames=live, decisions=decisions,
                             appid="", torrent=False, systemDns=False, detail="Статистика группы Steam")
    return rows


def sample(uid, rows):
    results = {}
    for unit in {row["unit"] for row in rows.values()}:
        try:
            wan, vpn, values, stats = query(uid, unit)
        except (OSError, ValueError):
            continue
        stamp = time.monotonic()
        for key, row in rows.items():
            if row["unit"] != unit:
                continue
            ino, *counts = values[row["role"]]
            if str(ino) == row["inode"]:
                results[key] = ((ino, wan, vpn), stamp, counts, stats if row["role"] == "client" else None)
    return results


def rates(old, new):
    if not old or not new or old[0] != new[0] or not 0 < new[1] - old[1] < 10:
        return None
    diff = [(x - y) / (new[1] - old[1]) for x, y in zip(new[2], old[2])]
    return diff if min(diff) >= 0 else None


def decorate(game, reading):
    role = SESSION.fullmatch(game["group"])[2]
    available = reading.get("routeReady", False)
    mode = role if available else "?"
    label = ROUTE[role] if available else "Нет данных"
    return dict(game, mode=mode, route=label, wanted=label, shared=True,
                reason=REASON[role] if available else "Нет счётчиков изолированного сеанса",
                issue=False, degraded=False, systemDns=False, isolated=True,
                status="Статистика общей группы", graph=bool(reading),
                age=reading.get("age", -1), device=reading.get("observed", ""))
