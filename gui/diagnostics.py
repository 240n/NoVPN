"""Local diagnostics plus explicit, bounded external checks requested by a user."""

import ipaddress
import json
import os
import re
import subprocess as sp
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import updates
from rules import NOVPN, config, read


def output(*args, timeout=4):
    try:
        return sp.check_output(
            args, timeout=timeout, stderr=sp.DEVNULL, text=True, errors="replace"
        ).strip()
    except (OSError, sp.SubprocessError):
        return None


def service(unit, user=False):
    state = output("systemctl", *(["--user"] if user else []), "show", "-p", "ActiveState", "--value", unit)
    return {
        "active": "Работает",
        "inactive": "Остановлена",
        "failed": "Ошибка",
        "activating": "Запускается",
        "deactivating": "Останавливается",
    }.get(state, "Нет данных")


def route(mark=None, target="1.1.1.1"):
    addr = ipaddress.ip_address(target)
    cmd = ["ip", "-j", f"-{addr.version}", "route", "get", str(addr)]
    if mark is not None:
        if not re.fullmatch("0x[0-9a-fA-F]+|[0-9]+", mark):
            return ""
        cmd.extend(["mark", mark])
    try:
        return json.loads(output(*cmd) or "[]")[0]["dev"]
    except (ValueError, KeyError, TypeError, IndexError):
        return ""


def diagnostics():
    uid = os.getuid()
    cfg = config()
    iface = cfg.get("IFACE", "")
    marked = route(cfg.get("MARK", "0x2024"))
    regular = route()
    dns_file = Path("/run/novpn/dns.conf")
    if not dns_file.is_file():
        dns_file = Path("/etc/novpn-dns.conf")
    dns = re.findall(r"(?m)^server=([^/\s]+@[^\s]+)", read(dns_file))
    units = [
        ("Маршрутизация", "novpn-route"),
        ("Маркировка", f"novpn-mark@{uid}"),
        ("Группа процессов", "novpn-anchor"),
        ("DNS", "novpn-dns"),
        ("Steam", f"novpn-steam@{uid}"),
    ]
    if Path("/usr/local/lib/novpn/novpn-net-watch").is_file():
        units.append(("События сети", "novpn-network"))
    elif Path("/usr/local/lib/novpn/network.py").is_file():
        units.append(("Автовосстановление", "novpn-maintain.timer"))
    if any(Path("/usr/local/lib/novpn", name).is_file() for name in ("novpn-core", "torrent.py")):
        units.append(("Запуск торрентов", f"novpn-torrent@{uid}.socket"))
    states = [
        (
            name,
            unit,
            service(
                unit if unit.endswith((".timer", ".socket")) else unit + ".service", unit == "novpn-anchor"
            ),
        )
        for name, unit in units
    ]
    rows = [
        dict(
            title=name,
            detail=unit if unit.endswith((".timer", ".socket")) else unit + ".service",
            value=state,
            ok=state == "Работает",
        )
        for name, unit, state in states
    ]
    good = bool(iface and marked == iface and all(row["ok"] for row in rows[:3]))
    rows[:0] = [
        dict(
            title="Прямой маршрут",
            detail="IPv4 с меткой NoVPN",
            value=marked or "Нет данных",
            ok=bool(iface and marked == iface),
        ),
        dict(title="Системный маршрут", detail="IPv4 без метки", value=regular or "Нет данных", ok=False),
        dict(
            title="DNS в настройках",
            detail=str(dns_file),
            value="  ·  ".join(dns) or "Нет данных",
            ok=bool(iface and dns and all(value.endswith("@" + iface) for value in dns)),
        ),
    ]
    state = "Маршрут совпал" if good else "Проверьте сеть"
    if not marked:
        state = "Маршрут неизвестен"
    if not os.access(NOVPN, os.X_OK):
        state = "Нет NoVPN"
    if cfg.get("STEAM_GAMES") == "0":
        for row in rows:
            if row["title"] == "Steam":
                row["value"] = "Отключено в настройках"
    return dict(
        rows=rows,
        good=good,
        state=state,
        iface=iface or "Не задан",
        regular=regular,
        direct=marked,
        dnsOk=rows[2]["ok"],
        mode=cfg.get("AUTO_IFACE", "0") == "1",
    )


def processes():
    report = output(NOVPN, "--list")
    if report is None:
        return None
    result = []
    for line in report.splitlines():
        match = re.match(r"^(direct|torrent|via VPN|\?)\s+(\S+): (.*)", line)
        if match:
            route, scope, names = match.groups()
            result.append(
                dict(
                    title=names,
                    detail=scope,
                    value={
                        "via VPN": "Система",
                        "direct": "Напрямую",
                        "torrent": "Только напрямую",
                        "?": "Неизвестно",
                    }[route],
                    ok=route in {"direct", "torrent"},
                )
            )
    return result


VIA = "/usr/local/bin/viavpn"
CONTROL = ("1.1.1.1", "9.9.9.9", "8.8.8.8")
IP_SERVICE = "https://ifconfig.me/ip"


def inspect_route(target):
    ip = str(ipaddress.ip_address(target.strip()))
    marked = route(config().get("MARK", "0x2024"), ip) or "нет пути"
    normal = route(target=ip) or "нет пути"
    return f"{ip}   ·   NoVPN — {marked}   ·   Система — {normal}"


def extra_checks():
    cfg = config()
    iface = cfg.get("IFACE", "")
    checks = []

    def add(title, info, value, ok=False):
        checks.append(dict(title=title, detail=info, value=value, ok=ok))

    # Read SO_MARK in an actual NoVPN child, without sending any data.
    test = (
        "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
        "print(hex(s.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)))"
    )
    mark = output(NOVPN, "/usr/bin/python3", "-I", "-c", test, timeout=8)
    expected = cfg.get("MARK", "0x2024")
    try:
        valid = int(mark or "-1", 0) == int(expected, 0)
    except ValueError:
        valid = False
    add("Метка нового сокета", "SO_MARK · ожидается " + expected, mark or "Недоступна", valid)
    if iface and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", iface):
        servers = (output("resolvectl", "dns", iface) or "").partition(": ")[2]
        add("DNS сетевого адаптера", "systemd-resolved · " + iface, servers or "Не задан", bool(servers))
    sockets = output("ss", "-Hlnut", "src 127.0.0.55 and sport = :53") or ""
    ready = all(re.search("(?m)^" + proto + r"\s", sockets) for proto in ("tcp", "udp"))
    add("Локальный DNS", "127.0.0.55 · порт 53", "TCP и UDP" if ready else "Проверьте службу", ready)
    devs = output("ip", "-j", "link", "show")
    try:
        names = [
            entry["ifname"]
            for entry in json.loads(devs or "[]")
            if "UP" in entry.get("flags", [])
            and re.match(
                r"^(?:amn|awg|wg|tun|tap|happ|xray|sing-box|tailscale|vpn)", entry.get("ifname", ""), re.I
            )
        ]
    except (ValueError, KeyError, TypeError):
        names = []
    add("Туннели", "По именам активных интерфейсов", ", ".join(names) or "Не обнаружены")
    zap = output("pgrep", "-x", "nfqws|nfqws2")
    add(
        "zapret",
        "Присутствие обработчика само по себе не означает конфликт",
        "Обработчик активен" if zap else "Обработчик не найден",
    )
    try:
        value = int(expected, 0)
        prio = int(cfg.get("PRIO", "1000"))
        table = int(cfg.get("TABLE", "100"))
    except ValueError:
        add("Параметры маршрутизации", "Проверьте novpn.conf", "Ошибка")
        return checks
    core = updates.installed()
    protected = bool(core and updates.version(core) >= updates.version("v2.1.0-rc.8"))
    last = prio + (2 if protected else 1)
    for v in (4, 6):
        result = output("ip", "-j", "-N", f"-{v}", "rule", "show")
        if not result:
            continue
        try:
            rows = json.loads(result)

            def same(r):
                return int(str(r.get("fwmark", "-1")), 0) == value

            primaries = [
                r
                for r in rows
                if r.get("priority") == prio
                and same(r)
                and str(r.get("table")) == "254"
                and r.get("suppress_prefixlen") == 1
            ]
            directs = [
                r
                for r in rows
                if r.get("priority") == prio + 1 and same(r) and str(r.get("table")) == str(table)
            ]
            foreign = [r for r in rows if r.get("priority") in range(prio - 1, last + 1) and not same(r)]
            guards = [r for r in rows if r.get("priority") == prio + 2]
            guarded = (
                len(guards) == 1
                and same(guards[0])
                and str(guards[0].get("action")) in ("7", "unreachable")
                and str(guards[0].get("protocol")) == "242"
                and guards[0].get("src", "all") == "all"
                and set(guards[0]) <= {"priority", "action", "fwmark", "protocol", "src"}
            )
            earlier = [r for r in rows if 0 < r.get("priority", 0) < prio - 1 and same(r)]
            ok = len(primaries) == len(directs) == 1 and not earlier and (guarded or not protected)
            label = (
                "Есть пересечения"
                if earlier or foreign
                else "Нет защиты от перехода на VPN"
                if protected and not guarded
                else "Правила найдены"
                if ok
                else "Проверьте правила"
            )
            add(
                f"Политика IPv{v}",
                f"Таблица {table}, приоритеты {prio - 1}–{last}",
                label,
                ok and not foreign,
            )
        except (ValueError, TypeError, KeyError):
            add(f"Политика IPv{v}", "ip rule", "Нет данных")
    add("Kill Switch", "Проверьте запрет прямых соединений в настройках VPN", "Ручная проверка")
    return checks


def ping_summary(output_text):
    summary = re.search(r"([\d.]+)% packet loss", output_text)
    avg = re.search(r"=\s*[\d.]+/([\d.]+)/", output_text)
    if not summary:
        return "Нет результата"
    loss = float(summary[1])
    return ((f"{float(avg[1]):.1f} мс" if avg else "Нет ответов") + f"  ·  потери {loss:g}%").replace(
        ".", ","
    )


def sample_path(launcher, action, target):
    env = {**os.environ, "LC_ALL": "C"}
    try:
        if action == "ip":
            # No curlrc, proxies, redirects, or output of other fields.
            args = [
                launcher,
                "/usr/bin/curl",
                "-q",
                "-4",
                "--noproxy",
                "*",
                "--proto",
                "=https",
                "--max-time",
                "10",
                "--max-filesize",
                "256",
                "-fsS",
                IP_SERVICE,
            ]
            raw = sp.check_output(args, timeout=14, text=True, env=env, stderr=sp.DEVNULL).strip()
            return str(ipaddress.IPv4Address(raw))
        if action != "ping" or target not in CONTROL:
            raise ValueError("Неизвестный тест.")
        args = [launcher, "/usr/bin/ping", "-n", "-4", "-c", "6", "-i", "0.4", "-W", "1", "-w", "7", target]
        result = sp.run(args, timeout=10, text=True, env=env, capture_output=True)
        return ping_summary(result.stdout)
    except (ValueError, OSError, sp.SubprocessError):
        return "Проверка не удалась"


def compare(action, target):
    if action not in ("ip", "ping") or (action == "ping" and target not in CONTROL):
        raise ValueError("Проверьте контрольный адрес.")
    with ThreadPoolExecutor(max_workers=2) as pool:
        direct, system = pool.map(lambda path: sample_path(path, action, target), (NOVPN, VIA))
    return dict(
        kind=action, direct=direct, regular=system, target="ifconfig.me" if action == "ip" else target
    )


def journal():
    uid = os.getuid()
    cmd = ["journalctl", "--no-pager", "-o", "short-iso", "-n", "60", "-q"]
    for unit in (
        "novpn-route",
        "novpn-dns",
        "novpn-maintain",
        "novpn-network",
        "novpn-domains",
        f"novpn-steam@{uid}",
        f"novpn-mark@{uid}",
        f"novpn-traffic@{uid}",
        f"novpn-torrent@{uid}",
    ):
        cmd.extend(["-u", unit + ".service"])
    text = output(*cmd, timeout=7) or ""
    return [
        dict(title=line[26:][:500], detail=line[:25])
        for line in reversed(text.splitlines())
        if len(line) > 26
    ]


# Only UI integration. The native process validates the rules, selects probes,
# collects measurements and determines every diagnostic verdict.
PATHS = ("system", "direct", "system-dns", "strict", "vpn")
SERVICES = ("steam", "battle", "rockstar", "models", "host")
DIAGNOSE = Path("/usr/local/lib/novpn/novpn-diagnose")


def connection_args(entries, args):
    key, index, profile = (args.get(k) for k in ("key", "mode", "profile"))
    if not isinstance(key, str) or type(index) is not int or index not in range(len(PATHS)):
        raise ValueError("Выберите правило подключения.")
    if key:
        entry = entries.get(key)
        if not key.endswith(".desktop") or not entry or entry["mode"] != index:
            raise ValueError("Правило изменилось. Повторно выберите приложение.")
        if entry.get("category") == "vpn":
            raise ValueError("Для самого VPN используйте диагностику служб.")
    if profile not in SERVICES:
        raise ValueError("Выберите проверяемую службу.")
    request = [PATHS[index], profile]
    if profile == "host":
        name = args.get("host")
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9.-]{3,253}", name):
            raise ValueError("Укажите только домен без адреса страницы, порта и параметров.")
        request.append(name)
    return request


def connection(request, cancelled, embedded=None):
    import signal
    import tempfile
    import time

    with tempfile.TemporaryDirectory(prefix="novpn-check-") as directory:
        path = DIAGNOSE
        if embedded:
            path = Path(directory) / "novpn-diagnose"
            path.write_bytes(embedded)
            path.chmod(0o500)
        if not os.access(path, os.X_OK):
            raise ValueError("Не найден модуль диагностики. Откройте переносной менеджер версии 2.3.")
        if cancelled.is_set():
            return {"cancelled": True}
        proc = sp.Popen(
            [path, *request], stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
            start_new_session=True,
        )
        with proc:
            end = time.monotonic() + 22
            while True:
                try:
                    data = proc.communicate(timeout=0.15)[0]
                    break
                except sp.TimeoutExpired:
                    if not cancelled.is_set() and time.monotonic() < end:
                        continue
                    # Only this invocation's private process group. This also
                    # handles the strict launcher with its DNS mount namespace.
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                    if cancelled.is_set():
                        return {"cancelled": True}
                    raise ValueError("Время проверки истекло. Проверьте службы NoVPN.") from None
        if cancelled.is_set():
            return {"cancelled": True}
        if proc.returncode == 2:
            raise ValueError("Укажите полное публичное имя сайта, например example.org.")
        if proc.returncode or len(data) > 65536:
            raise ValueError("Не удалось запустить проверку в выбранном режиме. Проверьте службы NoVPN.")
        result = json.loads(data)
        if not (
            isinstance(result, dict) and result.get("schema") == 1
            and result.get("profile") == request[1]
            and result.get("severity") in ("ok", "warning", "error")
            and all(isinstance(result.get(k), str) for k in ("mode", "title", "reason", "action"))
            and all(isinstance(result.get(k), list) for k in ("rows", "attempts", "outputs"))
        ):
            raise ValueError("Получен неизвестный формат результата. Проверьте версию NoVPN.")
        result["time"] = time.strftime("%H:%M:%S")
        return result
