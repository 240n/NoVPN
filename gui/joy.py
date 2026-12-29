"""Steam split protocol. Only explicit, confirmed jobs can make connections."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import zipfile

VERSION = "0.4.1"
UNIT = "joyboy-000000000001"
RUNTIME = Path("/run/user") / str(os.getuid()) / UNIT
PACKED = zipfile.is_zipfile(sys.argv[0])
INSTALLED = PACKED and Path(sys.argv[0]).resolve() == Path("/usr/local/bin/novpn-manager")
ROOT = Path("/usr/local/lib/novpn") if INSTALLED else (
    Path(sys.argv[0]).resolve().parent if PACKED else Path(__file__).resolve().parents[1] / "native/split")
BINARIES = ("joy-boy", "joy-shell", "joy-dns")
JOBS = ("joyPlan", "joyCheck", "joyStart", "joySet", "joyDownloads", "joyForget")
MODES = ("auto", "direct", "vpn")
SOURCES = ("novpn", "novpn-vpn", "default", "session", "invalid")
REASONS = (*SOURCES, "Blizzard/Overwatch", "Rockstar", "EA", "Battle.net", "Ubisoft",
           "Epic", "GOG", "Paradox", "2K")
BROKEN = "Файлы разделения Steam не совпадают со сборкой. Проверьте целостность NoVPN."
STALE = "Состояние Steam, сети или правил изменилось. Обновите список и подтвердите ещё раз."
BAD_DATA = "Не удалось прочитать состояние разделения Steam. Проверьте версию комплекта."
ARTIFACTS = BINARIES if INSTALLED else tuple("target/release/" + item for item in BINARIES)


def need(condition, reason=BAD_DATA):
    if not condition:
        raise ValueError(reason)


def manifest():
    if PACKED:
        with zipfile.ZipFile(sys.argv[0]) as z:
            hashes = json.loads(z.read("joy-manifest.json"))
    else:
        hashes = {}
        for line in (ROOT / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            if name in ARTIFACTS:
                hashes[name] = digest
    need(sorted(hashes) == sorted(ARTIFACTS), BROKEN)
    return hashes


def verified():
    """Detect partial unpacking, replacement and mixed builds before invoking any helper."""
    try:
        if INSTALLED:
            for path in (ROOT, *ROOT.parents):
                meta = path.lstat()
                need(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022, BROKEN)
        elif any((ROOT / part).is_symlink() for part in ("target", "target/release")):
            raise ValueError(BROKEN)
        for name, digest in manifest().items():
            file = ROOT / name
            info = file.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid in ((0,) if INSTALLED else (0, os.getuid()))
                 and not (info.st_mode & 0o6022) and 0 < info.st_size < 48 * 1024**2, BROKEN)
            need(os.access(file, os.X_OK), "Нет права запуска. Распакуйте ZIP с сохранением прав Linux.")
            with file.open("rb") as f:
                need(hashlib.file_digest(f, "sha256").hexdigest() == digest, BROKEN)
    except (OSError, KeyError, TypeError, zipfile.BadZipFile, json.JSONDecodeError) as exc:
        raise ValueError(BROKEN) from exc
    return ROOT / ARTIFACTS[0]


def valid_id(key):
    return isinstance(key, str) and bool(re.fullmatch(r"[1-9][0-9]{0,9}", key)) and int(key) <= 0xffffffff


def games_for(entries):
    return tuple(sorted((k for k, v in entries.items() if valid_id(k) and v.get("available") is True),
                        key=int))


def tokens(ids, choices):
    need(len(ids) <= 2048, "В библиотеке больше 2048 игр. Уменьшите список игр для этого сеанса.")
    need(all(valid_id(x) for x in ids) and len(ids) == len(set(ids)), "Проверьте AppID в библиотеке.")
    need(isinstance(choices, dict) and choices.keys() <= set(ids)
         and all(value in MODES for value in choices.values()), "Обновите список игр и проверьте режимы.")
    return [key + "=" + choices[key] if key in choices else key for key in ids]


def call(action, args=()):
    timeout = {"steam-sync": 12, "plan": 12, "preflight": 52, "start": 36, "start-saved": 36, "preference": 7}[action]
    exe = verified()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("JOY_", "STEAM_COMPAT_"))}
    env["PATH"] = "/usr/local/bin:/usr/bin"
    try:
        run = sp.run([str(exe), action, *args], env=env, stdin=sp.DEVNULL,
                     stdout=sp.PIPE, stderr=sp.PIPE, timeout=timeout)
    except sp.TimeoutExpired as exc:
        raise ValueError("Нет ответа вовремя. Обновите состояние перед повторной попыткой.") from exc
    except OSError as exc:
        raise ValueError(BROKEN) from exc
    if run.returncode and action=="preference":
        reason=(getattr(run,"stderr",b"") or b"").decode("utf-8","replace")
        for text in ("У Steam включено «Только напрямую». Снимите строгое правило перед разделением.",
                     "Для Steam задан обязательный ViaVPN.",
                     "Для автоматического запуска требуется BPF LSM.",
                     "Обработчик приложений не включён в этой сессии.",
                     "Не удалось применить разделение. Проверьте службу NoVPN, VPN и прямой интерфейс."):
            if text in reason:
                raise ValueError(text)
    need(run.returncode == 0, {
        "steam-sync": "Не удалось обновить правила разделения.",
        "preference": "Настройки разделения Steam не прочитаны или изменились. Обновите список и проверьте доступ к файлу novpn-joy/steam.conf.",
        "start-saved": "Steam не запущен. Проверьте разделение, VPN и другие копии Steam.",
        "plan": "Не удалось прочитать правила. Проверьте /etc/novpn.conf и доступ к cgroup v2.",
        "preflight": "Не удалось создать тестовую сеть. Проверьте VPN и доступ к systemd пользователя.",
        "start": "Запуск не подтверждён. Проверьте доступ к Steam, маршруты и другие копии клиента.",
    }[action])
    need(len(run.stdout) <= 1024**2)
    try:
        data = json.loads(run.stdout)
    except (ValueError, UnicodeError) as exc:
        raise ValueError(BAD_DATA) from exc
    need(isinstance(data, dict) and data.get("schema") == 1 and data.get("version") == VERSION)
    return data


DENIAL_LABELS = {
    "ipv6_dns": "Внешний DNS по IPv6",
    "ipv6_mdns": "Поиск устройств по mDNS через IPv6",
    "ipv6_lan_steam": "Локальный поиск Steam по IPv6, UDP 27036",
    "ipv6_vpn_syn": "Попытки TCP по IPv6 через VPN",
    "ipv6_vpn": "Другие пакеты IPv6 по маршруту VPN",
    "ipv6_syn": "Попытки TCP по IPv6 вне VPN",
    "ipv6": "Другой трафик IPv6 вне локального узла",
    "alias_use": "Адрес загрузки запрошен не по правилам Steam",
    "alias_map": "Прямой адрес загрузки не подтверждён",
    "dns_stub": "Обращение к DNS Steam без метки клиента",
    "dns_path": "DNS Steam не попал в его обработчик",
    "direct": "Прямой маршрут приложения не подтверждён",
    "game": "Прямой маршрут игры не подтверждён",
    "mdns": "Локальный поиск mDNS вне VPN",
    "llmnr": "Локальный поиск LLMNR вне VPN",
    "lan_steam": "Локальный UDP на порты 27031–27036 вне VPN",
    "broadcast": "Широковещательные пакеты вне VPN",
    "multicast": "Многоадресные пакеты вне VPN",
    "lan_udp": "UDP на локальные адреса вне VPN",
    "lan_tcp": "TCP на локальные адреса вне VPN",
    "lan_other": "Другой локальный трафик вне VPN",
    "web": "TCP на порт 80 или 443 вне VPN",
    "tcp": "Другие подключения TCP вне VPN",
    "udp": "Другие пакеты UDP вне VPN",
    "route": "Другой выход вне VPN",
}


def protection(rows, reasons=None):
    """SSDP drops, SSDP via VPN, other drops. Keep exact u64s out of Qt's JS numbers."""
    if not isinstance(rows, list) or len(rows) != 3:
        return None
    for pair in rows:
        if (not isinstance(pair, list) or len(pair) != 2 or
                any(type(x) is not int or not 0 <= x < 2**64 for x in pair)):
            return None
        n, size = pair
        if (n == 0) != (size == 0) or size < n:
            return None

    def number(x):
        return f"{x:,}".replace(",", "\u202f")

    def label(n, size):
        word = "пакетов"
        if n % 100 not in (11, 12, 13, 14):
            if n % 10 == 1:
                word = "пакет"
            elif 2 <= n % 10 <= 4:
                word = "пакета"
        return f"{number(n)} {word}  ·  {number(size)} Б"

    summary = {key: label(*pair) for key, pair in zip(("blocked", "vpn", "other"), rows)}
    if rows[2][0]:
        summary["hasOther"] = True
    # Older services only return totals. Never display arbitrary external
    # strings, partial breakdowns or a second count of the same packets.
    if not isinstance(reasons, dict) or not reasons or not reasons.keys() <= DENIAL_LABELS.keys():
        return summary
    for pair in reasons.values():
        if (not isinstance(pair, list) or len(pair) != 2 or
                any(type(x) is not int for x in pair) or not 0 < pair[0] <= pair[1] < 2**64):
            return summary
    if [sum(column) for column in zip(*reasons.values())] == rows[2]:
        if any(key == "ipv6" or key.startswith("ipv6_") for key in reasons):
            summary["hasIpv6"] = True
        summary["reasons"] = [
            {"text": name, "value": label(*reasons[key])}
            for key, name in DENIAL_LABELS.items() if key in reasons
        ]
    return summary


def plan(ids, choices):
    data = call("plan", tokens(ids, choices))
    need(all(type(data.get(k)) is bool for k in ("active", "recorded", "running", "canTest", "canStart")))
    need(all(isinstance(data.get(k), str) and re.fullmatch(r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14})?", data[k])
             for k in ("wan", "vpn")))
    need(data.get("automatic","absent") in ("on","off","absent","error","waiting","degraded","dns-down","unsupported"))
    generation = data.get("generation")
    need(isinstance(generation, list) and len(generation) == 2 and
         all(isinstance(index, str) and re.fullmatch(r"[0-9]{0,10}", index) for index in generation))
    need(isinstance(data.get("message"), str) and len(data["message"]) <= 300)
    need(not data["canTest"] or (not data["active"] and data["wan"] and data["vpn"]
                                  and data["wan"] != data["vpn"]))
    need(not data["canStart"] or (data["canTest"] and not data["running"]))
    rows = data.get("games")
    need(isinstance(rows, dict) and len(rows) <= 4096 and set(ids) <= rows.keys())
    if not data["active"]:
        need(len(rows) == len(ids))
    for key, row in rows.items():
        need(valid_id(key) and isinstance(row, dict) and row.get("mode") in (*MODES, "error")
             and type(row.get("locked")) is bool and type(row.get("automatic")) is bool
             and row.get("source") in SOURCES and row.get("why") in REASONS
             and row.get("requested") in ("", *MODES))
        need(not row["locked"] or row["mode"] in ("vpn", "error"))
        need(not data["canStart"] or row["mode"] != "error")
        if not data["active"] and row["mode"] != "error":
            need(row["requested"] == choices.get(key, ""))
    data["unit"] = UNIT + ".service"
    # Packet counts are transient. Only routing and user choices bind consent.
    ttl = data.pop("downloadTtl", 0)
    need(type(ttl) is int and 0 <= ttl <= 600)
    counts = data.pop("protection", None)
    reasons = data.pop("protectionReasons", None)
    data["stamp"] = hashlib.sha256(json.dumps([data, choices], sort_keys=True).encode()).hexdigest()
    data["downloadTtl"] = ttl
    if not data["active"] and data.get("automatic") in ("on", "degraded", "dns-down"):
        data["protection"] = protection(counts, reasons)
    return data


def report(result):
    need(type(result.get("online")) is bool)
    attempts, paths = result.get("attempts"), result.get("paths")
    need(isinstance(attempts, list) and len(attempts) <= 6 and isinstance(paths, dict)
         and paths.keys() <= {"direct", "vpn", "dns"})
    for stats in paths.values():
        need(isinstance(stats, dict) and set(stats) == {"rx", "tx"} and
             all(type(n) is int and 0 <= n < 2**53 for n in stats.values()))
    seen = set()
    for entry in attempts:
        need(isinstance(entry, dict) and set(entry) == {"key", "ms", "code", "path"})
        key = entry["key"]
        need(key in ("cm1", "cm2", "store", "cdn1", "cdn2", "cdn1-retry") and key not in seen)
        seen.add(key)
        need(entry["path"] == ("direct" if key.startswith("cdn") else "vpn"))
        need(type(entry["ms"]) is int and 0 <= entry["ms"] <= 60000)
        need(isinstance(entry["code"], str) and re.fullmatch(
            r"(?:http-)?[1-5][0-9]{2}|timeout|transport|dns|tls-verification|protocol", entry["code"]))
    if result["online"]:
        need(any(a["key"].startswith("cm") and a["code"] == "101" for a in attempts)
             and "vpn" in paths and min(paths["vpn"].values()) > 0)
    limited = result.get("limited", False)
    need(type(limited) is bool and not (result["online"] and limited))
    order = ("cm1", "cm2", "store", "cdn1", "cdn2", "cdn1-retry")
    return dict(online=result["online"], limited=limited, paths=paths,
                attempts=sorted(attempts, key=lambda a: order.index(a["key"])))


def preference(args=()):
    info = call("preference", args).get("preferences")
    need(isinstance(info, dict) and set(info) == {"revision", "enabled", "games"})
    need(type(info["enabled"]) is bool and isinstance(info["revision"], str)
         and re.fullmatch(r"0|[1-9][0-9]{0,19}", info["revision"]) and int(info["revision"]) < 2**64)
    need(isinstance(info["games"], dict) and len(info["games"]) <= 2048)
    need(all(valid_id(k) and v in MODES for k, v in info["games"].items()))
    return info


def forget_downloads():
    """Only retire the current user's hint. Existing aliases are immutable."""
    need(INSTALLED, "Откройте установленный менеджер NoVPN.")
    try:
        run = sp.run(["/usr/local/bin/novpn", "--apps", "steam-forget"],
                     stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=5)
        need(run.returncode == 0 and run.stdout == b"cleared\n", "Не удалось сбросить выбор адресов.")
    except (OSError, sp.TimeoutExpired) as exc:
        raise ValueError("Нет ответа службы разделения Steam.") from exc
    return {"cleared": True}


def change(ids, request):
    revision = request.get("revision")
    need(isinstance(revision, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", revision), STALE)
    target = request.get("target")
    if target == "enabled":
        need(type(request.get("value")) is bool)
        args = ["on" if request["value"] else "off"]
    else:
        need(target in ("game", "reset"))
        if target == "reset":
            need(request.get("confirmed") is True)
            args = ["clear"]
        else:
            key, value = request.get("key"), request.get("value")
            need(valid_id(key) and key in ids and value in ("default", *MODES))
            args = [key, value]
        state = preference()
        need(state["enabled"] and revision == state["revision"], STALE)
        snapshot = plan(ids, {k: state["games"][k] for k in ids if k in state["games"]})
        need(not snapshot["active"], STALE)
        if target == "game":
            need(not snapshot["games"][key]["locked"], "Для этой игры действует обязательное правило NoVPN.")
    return {"preferences": preference([revision, *args])}


def perform(kind, ids, choices, approval=None):
    """The desktop always reads the native policy. Explicit maps are for the isolated session tests."""
    need(kind in ("joyPlan", "joyCheck", "joyStart"))
    need(not INSTALLED or kind == "joyPlan", "В установленной версии откройте Steam обычным способом.")
    saved = choices is None
    if saved:
        prefs = preference()
        choices = {k: prefs["games"][k] for k in ids if k in prefs["games"]}
    try:
        current = plan(ids, choices)
    except ValueError as exc:
        # Even when NoVPN or the VPN is unavailable the user must be able to turn it off.
        if kind == "joyPlan" and saved:
            return {"error": str(exc), "preferences": prefs}
        raise
    if saved:
        current["preferences"] = prefs
        current["stamp"] = hashlib.sha256(json.dumps([current["stamp"], prefs], sort_keys=True).encode()).hexdigest()
    if kind == "joyPlan":
        return current
    need(approval and current["stamp"] == approval and not current["active"], STALE)
    if kind == "joyCheck":
        need(current["canTest"], STALE)
        return report(call("preflight"))
    need(current["canStart"] and not current["running"], STALE)
    if saved:
        need(prefs["enabled"], "Сначала включите разделение трафика Steam.")
        result = call("start-saved", [prefs["revision"]])
    else:
        need(not any(current["games"][key]["locked"] for key in choices),
             "Для этой игры действует обязательное правило NoVPN. Сбросьте выбор сеанса.")
        result = call("start", [v for v in tokens(ids, choices) if "=" in v])
    need(result.get("accepted") is True)
    return {"accepted": True}
