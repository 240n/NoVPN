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


def dns_listeners(text):
    """Report only exact local UDP/TCP pairs. No DNS queries or process details."""
    endpoints = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 5 and (fields[0], fields[1]) in (("udp", "UNCONN"), ("tcp", "LISTEN")):
            endpoints.add((fields[0], fields[4]))
    return {
        addr for addr in ("127.0.0.55:53", "127.0.0.56:53", "127.0.0.58:535", "[::1]:535",
                          "127.0.0.59:536", "[::1]:536")
        if all((proto, addr) in endpoints for proto in ("tcp", "udp"))
    }


TUNNEL_NAMES = {
    "happ": "Happ", "sing-box": "sing-box", "awg-go": "AmneziaWG-Go", "amneziawg": "AmneziaWG",
    "offline": "VPN отключён", "online": "Туннель поднят",
}


def happ_link():
    """Use the resolver's read-only selection. This is not a TLS exit test."""
    status = output(str(DIAGNOSE), "--dns-tunnel-status", timeout=2)
    return status if status in TUNNEL_NAMES and status != "online" else "unknown"


def diagnostics():
    uid = os.getuid()
    cfg = config()
    iface = cfg.get("IFACE", "")
    marked = route(cfg.get("MARK", "0x2024"))
    regular = route()
    dns_file = Path("/run/novpn/dns.conf")
    if not dns_file.is_file():
        dns_file = Path("/etc/novpn-dns.conf")
    runtime = read(dns_file)
    dns = re.findall(r"(?m)^server=([^/\s]+@[^\s]+)", runtime)
    adapter = cfg.get("ADAPTER_DNS_TLS") == "1"
    happ = cfg.get("HAPP_DNS") == "1"
    status = happ_link() if happ else "disabled"
    secure = adapter or happ or cfg.get("DNS_TLS") == "1"
    tls_ready = (
        secure and dns_file == Path("/run/novpn/dns.conf")
        and runtime.startswith("# novpn-dot-v1 " + iface + " " + cfg.get("MARK", "0x2024") + "\n")
        and ("# novpn-adapter-dot-v1" in runtime.splitlines()) == adapter
        and ("# novpn-happ-dot-v1" in runtime.splitlines()) == happ
        and (not happ or (adapter and status != "unknown"))
        and read(Path("/run/novpn/resolv-direct")).splitlines()[:2]
        == ["# novpn-direct-dns-v1", "nameserver 127.0.0.57"]
    )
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
    service_running = next(row["ok"] for row in rows if row["title"] == "DNS")
    tls_ready = tls_ready and service_running
    if tls_ready and adapter:
        ports = "( sport = :53 or sport = :535 or sport = :536 )" if happ else "( sport = :53 or sport = :535 )"
        ready = dns_listeners(output("ss", "-Hlnut", ports) or "")
        tls_ready = {"127.0.0.56:53", "127.0.0.58:535", "[::1]:535"} <= ready
        if happ:
            tls_ready = tls_ready and {"127.0.0.59:536", "[::1]:536"} <= ready
    if secure and not tls_ready:
        good = False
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
            value=(("DNS over TLS  ·  " + iface) if tls_ready else "Требуется проверка")
            if secure else ("  ·  ".join(dns) or "Нет данных"),
            ok=tls_ready if secure else bool(
                service_running and iface and dns and all(value.endswith("@" + iface) for value in dns)
            ),
        ),
    ]
    if happ:
        rows.append(dict(title="Разделение DNS",
                         detail="Состояние интерфейса и локальной службы DNS",
                         value=TUNNEL_NAMES.get(status, "Проверьте туннели")
                         if tls_ready else "Требуется проверка", ok=tls_ready))
    elif adapter:
        rows.append(dict(title="Защищённый DNS",
                         detail="NoVPN шифрует прямой DNS. Запросы внутри VPN обрабатывает сам VPN.",
                         value="Авто" if tls_ready else "Требуется проверка", ok=tls_ready))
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
        dnsTls=secure,
        adapterDnsTls=adapter,
        happDns=happ,
        happState=status,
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
    secure = cfg.get("DNS_TLS") == "1" or cfg.get("ADAPTER_DNS_TLS") == "1"
    listener = "127.0.0.56" if secure else "127.0.0.55"
    sockets = output("ss", "-Hlnut", f"src {listener} and sport = :53") or ""
    ready = all(re.search("(?m)^" + proto + r"\s", sockets) for proto in ("tcp", "udp"))
    add("Локальный DNS", listener + " · порт 53", "TCP и UDP" if ready else "Проверьте службу", ready)
    if cfg.get("ADAPTER_DNS_TLS") == "1":
        listeners = dns_listeners(output("ss", "-Hlnut", "sport = :535") or "")
        ready = {"127.0.0.58:535", "[::1]:535"} <= listeners
        add("Защищённый DNS", "Локальные порты для прямых запросов",
            "IPv4 и IPv6" if ready else "Проверьте службу", ready)
    if cfg.get("HAPP_DNS") == "1":
        listeners = dns_listeners(output("ss", "-Hlnut", "sport = :536") or "")
        ready = {"127.0.0.59:536", "[::1]:536"} <= listeners
        add("Разделение DNS", "Обычные DNS-запросы на обоих маршрутах",
            "IPv4 и IPv6" if ready else "Проверьте службу", ready)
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
    if args.get("profile") == "dns-split":
        if args != {"profile": "dns-split"}:
            raise ValueError("Для сравнения DNS используются только встроенные адреса.")
        return ["auto", "dns-split"]
    key, index, profile = (args.get(k) for k in ("key", "mode", "profile"))
    if not isinstance(key, str) or type(index) is not int or index not in range(len(PATHS)):
        raise ValueError("Выберите правило подключения.")
    if key:
        entry = entries.get(key)
        if (not key.endswith(".desktop") or not entry or entry.get("backend") in ("conflict", "offline")
                or (4 if entry.get("routeReason") == "via" else entry["mode"]) != index):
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
    if "compareGet" in args:
        if profile != "host" or args["compareGet"] is not True or "expectedDnsTls" in args:
            raise ValueError("Сравнение с GET доступно только для проверки отдельного сайта.")
        request.append("--compare-get")
    if "expectedDnsTls" in args:
        expected = args["expectedDnsTls"]
        if key or request != ["direct", "host", "example.com"] or type(expected) is not bool:
            raise ValueError("Неверные параметры проверки прямого DNS.")
        request.append("--expect-dot" if expected else "--expect-plain")
    return request


# Keep these exact names in sync with native/split/src/wire.rs::content.
_STEAM_EDGE = re.compile(
    r"cache[0-9]{1,4}-[a-z]{3}[0-9]{1,3}\.steamcontent\.com"
    r"|steampipe\.akamaized\.net"
    r"|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cdn\.steampipe\.steamcontent\.com"
)


def download_report(data):
    """The UI renders only validated values from the dedicated Steam check."""
    def need(condition):
        if not condition:
            raise ValueError("Результат проверки серверов Steam повреждён. Повторите проверку.")

    need(isinstance(data, dict) and type(data.get("schema")) is int and data["schema"] == 1)
    state = data.get("state")
    if state == "error":
        if data.get("reason") == "directory":
            raise ValueError("В журнале нет подходящих серверов. Получить список из каталога Valve через VPN не удалось. Повторите проверку позже.")
        if data.get("reason") == "tunnel":
            raise ValueError("Не удалось подтвердить DNS через VPN. Проверьте подключение и повторите.")
        raise ValueError("Не удалось подтвердить прямой маршрут. Проверьте сеть и службы NoVPN.")
    need(state in ("saved", "empty", "changed", "offline", "unsaved"))
    via = data.get("via")
    need(via in ("vpn", "dot") and (state == "changed" or (via == "dot") == (state == "offline")))
    examples = data.get("examples")
    need(type(examples) is bool)
    # Older modules only distinguished history from examples.
    source = data.get("source", "examples" if examples else "history")
    need(source in ("history", "directory", "examples"))
    need((source == "examples") == examples)
    need(source != "directory" or via == "vpn")
    if "source" in data and examples:
        need(via == "dot")
    raw = data.get("rows")
    need(isinstance(raw, list) and 1 <= len(raw) <= 12)
    hosts, ready, rows = {}, set(), []
    errors = {
        "dns": "Нет адреса DNS", "tcp": "Нет соединения", "timeout": "Нет ответа",
        "tls": "Ошибка TLS", "route": "Маршрут не подтверждён", "invalid": "Неверный ответ",
        "ok": "Доступен",
    }
    for item in raw:
        need(isinstance(item, dict))
        host, code = item.get("host"), item.get("status")
        need(isinstance(host, str) and _STEAM_EDGE.fullmatch(host))
        need(isinstance(code, str) and (code in errors or re.fullmatch("http-[345][0-9]{2}", code)))
        seen = hosts.setdefault(host, set())
        need(len(hosts) <= 4 and len(seen) < 3)
        if code == "dns":
            need(not seen and set(item) == {"host", "status"})
            ip, elapsed, first = "", "", False
        else:
            ip, ms, first = item.get("ip"), item.get("ms"), item.get("first")
            need(isinstance(ip, str) and ip not in seen and "" not in seen)
            try:
                addr = ipaddress.IPv4Address(ip)
            except ValueError:
                raise ValueError("Не удалось прочитать адрес сервера Steam.") from None
            need(addr.is_global and not addr.is_multicast and str(addr) == ip)
            need(type(ms) is int and 0 <= ms <= 60000 and type(first) is bool)
            need(first == (code == "ok" and host not in ready))
            if first:
                ready.add(host)
            elapsed = f"{ms} мс"
        seen.add(ip)
        preferred = first and state == "saved"
        label = errors.get(code, code.upper().replace("-", " "))
        if code == "ok" and state == "saved":
            label = "Приоритет" if preferred else "Резерв"
        rows.append(dict(host=host, address=ip, elapsed=elapsed,
                         ok=code == "ok", preferred=preferred, label=label))
    need(state != "saved" or ready)
    need(state != "empty" or not ready)
    # Group alternatives under their own hostname, in resolver order.
    return dict(state=state, via=via, source=source, examples=examples, tested=sum(bool(r["address"]) for r in rows),
                passed=sum(r["ok"] for r in rows), servers=len(hosts), available=len(ready),
                rows=sorted(rows, key=lambda row: row["host"]))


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
            if request == ["direct", "steam-downloads"]:
                raise ValueError("Проверка загрузок недоступна в этой версии модуля диагностики.")
            if request == ["auto", "dns-split"]:
                raise ValueError("Модуль диагностики не поддерживает сравнение DNS. Откройте свежий переносной менеджер.")
            raise ValueError("Укажите полное публичное имя сайта, например example.org.")
        if proc.returncode or len(data) > 65536:
            raise ValueError("Не удалось запустить проверку в выбранном режиме. Проверьте службы NoVPN.")
        result = json.loads(data)
        if request == ["direct", "steam-downloads"]:
            return download_report(result)
        if not (
            isinstance(result, dict) and result.get("schema") == 1
            and result.get("profile") == request[1]
            and result.get("severity") in ("ok", "warning", "error")
            and all(isinstance(result.get(k), str) for k in ("mode", "title", "reason", "action"))
            and all(isinstance(result.get(k), list) for k in ("rows", "attempts", "outputs"))
        ):
            raise ValueError("Получен неизвестный формат результата. Проверьте версию NoVPN.")
        if request == ["auto", "dns-split"] and not valid_split(result):
            raise ValueError("Не удалось подтвердить результат сравнения DNS.")
        result["time"] = time.strftime("%H:%M:%S")
        return result


def valid_split(result):
    """Keep regular site diagnostics and the two fixed DNS probes distinct."""
    state = result.get("comparison")
    severity = {"different": "ok", "incomplete": "error", "unknown": "warning",
                "changed": "warning", "no-tunnel": "warning", "same": "warning"}
    if (result.get("kind") != "controlled" or not isinstance(state, str)
            or state not in severity or result.get("severity") != severity[state]):
        return False
    rows = result.get("rows")
    if result.get("attempts") != [] or result.get("profile") != "dns-split":
        return False
    if state in ("changed", "no-tunnel"):
        return rows == [] and result.get("outputs") == []
    if not isinstance(rows, list) or len(rows) != 2:
        return False
    for (name, path), row in zip((("vk.ru", "Напрямую"), ("example.com", "ViaVPN")), rows):
        if not (isinstance(row, dict) and row.get("title") == name and row.get("path") == path
                and row.get("status") in ("ok", "error") and isinstance(row.get("result"), str)
                and isinstance(row.get("device"), str)):
            return False
        if row["status"] == "error":
            if row["device"]:
                return False
            continue
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", row["device"]) or row["device"] == "lo":
            return False
        ms = row.get("ms")
        if type(ms) is not int or not 0 <= ms <= 22000:
            return False
        # The Rust worker adds only one of these fixed policy labels.
        # Keep the protocol and measured time bound to the displayed row.
        if not any(row["result"] == f"TLS {version} · {ms} мс{suffix}"
                   for version in ("1.3", "1.2")
                   for suffix in ("", " · резерв", " · резерв с фильтром")):
            return False
    if result.get("outputs") != [row["device"] for row in rows if row["status"] == "ok"]:
        return False
    if state == "incomplete":
        return any(row["status"] == "error" for row in rows)
    return all(row["status"] == "ok" for row in rows) and rows[0]["device"] != rows[1]["device"]
