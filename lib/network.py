"""Read-only network checks for the Qt window and installer preflight.

The system services and configuration writer live in native/src/sys.
"""

import fcntl
import ipaddress
import json
import re
import shlex
import subprocess as sp
from contextlib import contextmanager
from pathlib import Path

NET = Path("/sys/class/net")

CONF = Path("/etc/novpn.conf")

DNS = Path("/etc/novpn-dns.conf")

RUN = Path("/run/novpn")

PROTO = "242"

NAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}")

VIRTUAL = re.compile(r"^(?:lo$|happ-xray$|amn|tun|tap|wg|awg|tailscale|docker|veth|virbr|br-|zt|vpn|ppp|ipsec)", re.I)


def output(*args):
    return sp.check_output(args, text=True).strip()


def select_interface(routes, links, physical, requested=None, current=None):
    """Use the lowest-metric live physical default route, never a VPN default."""
    devices = {link["ifname"]: link for link in links}
    choices = {}
    for route in routes:
        name = route.get("dev", "")
        link = devices.get(name, {})
        if not NAME.fullmatch(name) or VIRTUAL.match(name) or name not in physical:
            continue
        if link.get("link_type") != "ether" or link.get("linkinfo", {}).get("info_kind") not in (
            None,
            "wireless",
        ):
            continue
        if "UP" not in link.get("flags", []) or link.get("operstate") != "UP":
            continue
        if route.get("dst") not in ("default", "0.0.0.0/0") or route.get("type", "unicast") != "unicast":
            continue
        if {"linkdown", "dead"}.intersection(route.get("flags", [])):
            continue
        try:
            gw = ipaddress.IPv4Address(route.get("gateway", ""))
        except ValueError:
            continue
        if gw.is_loopback or gw.is_unspecified or gw.is_multicast:
            continue
        metric = int(route.get("metric", 0))
        choices[name] = min(choices.get(name, metric), metric)
    if requested is not None:
        if requested not in choices:
            raise ValueError("Указанный интерфейс не имеет активного физического маршрута IPv4 со шлюзом.")
        return requested
    if not choices:
        raise ValueError("Не найден Ethernet или Wi-Fi со шлюзом IPv4. Проверьте сеть и таблицу main.")
    best = sorted(name for name, metric in choices.items() if metric == min(choices.values()))
    if current in best:
        return current
    if len(best) != 1:
        raise ValueError("Одинаковая метрика. Выберите --iface из списка: " + ", ".join(best))
    return best[0]


def detect(requested=None, current=None):
    routes = json.loads(output("ip", "-j", "-4", "route", "show", "table", "main", "default"))
    links = json.loads(output("ip", "-j", "-d", "link", "show"))
    physical = {p.name for p in NET.iterdir() if (p / "device").exists()}
    return select_interface(routes, links, physical, requested, current)


def read(path):
    try:
        return path.read_text().strip()
    except FileNotFoundError:
        return ""


def domains(text):
    hosts = []
    for name in text.lower().replace(",", " ").split():
        name = name.rstrip(".").encode("idna").decode()
        if (
            len(name) > 253
            or "." not in name
            or name.split(".")[-1].isdigit()
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in name.split(".")
            )
        ):
            raise ValueError("Укажите полные домены без URL, порта и звёздочек.")
        if name not in hosts:
            hosts.append(name)
    if len(hosts) > 32:
        raise ValueError("Можно указать до 32 доменов.")
    return hosts


def happ_domains(text):
    """Match the Rust reader. The GUI supports IDNA, the service only receives ASCII."""
    error = "Укажите до 4096 доменов через пробел. Допустимы vk.ru и full:vk.ru. Лимит 64 КиБ."
    if not isinstance(text, str) or len(text.encode("utf-8")) > 65536:
        raise ValueError(error)
    names = set()
    for item in text.replace(",", " ").lower().split():
        exact = item.startswith("full:")
        name = item[5:] if exact else item.removeprefix("domain:").removeprefix(".")
        name = name.removesuffix(".")
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError as err:
            raise ValueError(error) from err
        if (
            not name or len(name) > 253
            or "." not in name and (len(name) < 2 or exact)
            or name.rsplit(".", 1)[-1].isdigit()
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                       for part in name.split("."))
        ):
            raise ValueError(error)
        names.add(("full:" if exact else "") + name)
        if len(names) > 4096:
            raise ValueError(error)
    result = " ".join(sorted(names))
    if len(result) > 65536:
        raise ValueError(error)
    return result


def settings(text):
    """Parse literal assignments only. Do not execute shell expansions."""
    data = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(r"\s*(?:export[ \t]+)?NOVPN_([A-Z_0-9]+)=(.*)", line)
        if not match or match[1] in data:
            raise ValueError("Проверьте строки и повторы в novpn.conf.")
        fields = shlex.split(match[2], comments=True)
        if len(fields) > 1 or any(c in match[2].split("#")[0] for c in "$\x60;&|<>\\()"):
            raise ValueError("В novpn.conf допускаются только простые значения.")
        data[match[1]] = fields[0] if fields else ""
    if not NAME.fullmatch(data.get("IFACE", "")) or VIRTUAL.match(data["IFACE"]):
        raise ValueError("Проверьте NOVPN_IFACE.")
    if data.get("SLICE", "novpn.slice") != "novpn.slice":
        raise ValueError("Для вложенных групп DNS нужна стандартная NOVPN_SLICE=novpn.slice.")
    if any(
        data.get(k, "1") not in ("0", "1")
        for k in ("AUTO_IFACE", "BPF", "STEAM_GAMES", "STEAM_FIRST_SOCKET")
    ):
        raise ValueError(
            "Параметры AUTO_IFACE, BPF, STEAM_GAMES и STEAM_FIRST_SOCKET принимают только 0 или 1."
        )
    for field in ("DNS_TLS", "ADAPTER_DNS_TLS", "HAPP_DNS"):
        if data.get(field, "0") not in ("0", "1") or (
            data.get(field) == "1" and data.get("BPF", "1") != "1"
        ):
            raise ValueError(f"Проверьте NOVPN_{field}. Для шифрования DNS нужна маркировка BPF.")
    if data.get("HAPP_DNS") == "1" and data.get("ADAPTER_DNS_TLS") != "1":
        raise ValueError("Для разделения DNS включите защищённый DNS на адаптере.")
    if "HAPP_DIRECT_DNS" in data:
        if not data["HAPP_DIRECT_DNS"].isascii():
            raise ValueError("Для разделения DNS укажите в novpn.conf домены в формате ASCII.")
        happ_domains(data["HAPP_DIRECT_DNS"])
    for key, default in [("MARK", "0x2024"), ("PRIO", "1000"), ("TABLE", "100")]:
        data.setdefault(key, default)
    if (
        not re.fullmatch(r"(?:0x[0-9a-fA-F]+|[1-9][0-9]*)", data["MARK"])
        or not 1 <= int(data["MARK"], 0) <= 0xFFFFFFFF
    ):
        raise ValueError("Проверьте NOVPN_MARK.")
    if (
        not all(re.fullmatch(r"[1-9][0-9]*", data[k]) for k in ("TABLE", "PRIO"))
        or not 2 <= int(data["PRIO"]) < 32764
        or not 1 <= int(data["TABLE"]) <= 251
    ):
        raise ValueError("Проверьте NOVPN_PRIO и NOVPN_TABLE.")
    if (
        not re.fullmatch("[1-9][0-9]{0,2}", data.get("WAIT", "60"))
        or not 1 <= int(data.get("WAIT", "60")) <= 300
    ):
        raise ValueError("Проверьте NOVPN_WAIT.")
    if any(
        not re.fullmatch(r"[1-9][0-9]{0,9}", item) or int(item) > 0xFFFFFFFF
        for item in data.get("STEAM_VIA_VPN", "").split()
    ):
        raise ValueError("Укажите числовые AppID Steam через пробел.")
    for net in data.get("VIA_VPN", "").split():
        if ipaddress.ip_network(net).prefixlen == 0:
            raise ValueError("Не используйте маршрут по умолчанию в NOVPN_VIA_VPN.")
    domains(data.get("VIA_VPN_DOMAINS", ""))
    return data


def json_cmd(*args):
    return json.loads(output(*args))


def families():
    return (4, 6) if Path("/proc/sys/net/ipv6").exists() else (4,)


def network_of(rule, version):
    dst = rule.get("dst")
    if not dst or dst == "all":
        return ""
    if "/" not in dst:
        dst += "/" + str(rule.get("dstlen", 32 if version == 4 else 128))
    return str(ipaddress.ip_network(dst, strict=False))


def owned(rule, cfg):
    """Only alter the exact NoVPN protocol, mark, priority and table combination."""
    if str(rule.get("protocol")) != PROTO or int(str(rule.get("fwmark", -1)), 0) != int(cfg["MARK"], 0):
        return False
    prio = int(cfg["PRIO"])
    if rule.get("priority") == prio + 2:
        # ip -N prints FR_ACT_UNREACHABLE as 7. A normal lookup, masked
        # mark, UID selector or different action at this priority isn't ours.
        return (
            str(rule.get("action")) in ("7", "unreachable")
            and rule.get("src", "all") == "all"
            and set(rule) <= {"src", "priority", "fwmark", "action", "protocol"}
        )
    if not str(rule.get("table", "")).isdecimal():
        return False
    table = int(rule["table"])
    pos = rule.get("priority")
    if rule.get("src", "all") != "all" or set(rule) - {
        "src",
        "dst",
        "dstlen",
        "priority",
        "fwmark",
        "table",
        "protocol",
        "suppress_prefixlen",
    }:
        return False
    return (
        (pos == prio - 1 and table == 254 and "dst" in rule and "suppress_prefixlen" not in rule)
        or (pos == prio and table == 254 and "dst" not in rule and rule.get("suppress_prefixlen") == 1)
        or (
            pos == prio + 1
            and table == int(cfg["TABLE"])
            and "dst" not in rule
            and "suppress_prefixlen" not in rule
        )
    )


def check_policy(cfg, rules, routes, version, active=False, legacy=False):
    """Stop a migration if a reserved priority or the old flushable table is shared."""
    priority, table = int(cfg["PRIO"]), cfg["TABLE"]
    exceptions = {str(ipaddress.ip_network(item)) for item in cfg.get("VIA_VPN", "").split()}
    for rule in rules:
        if (
            str(rule.get("table")) != table
            and not priority - 1 <= rule.get("priority", -10) <= priority + 2
        ):
            continue
        if active and not legacy and owned(rule, cfg):
            continue
        if (
            active
            and legacy
            and rule.get("priority") != priority + 2
            and "protocol" not in rule
            and owned({**rule, "protocol": PROTO}, cfg)
        ):
            if rule.get("priority") != priority - 1 or network_of(rule, version) in exceptions:
                continue
        raise ValueError(
            f"Чужое правило IPv{version} занимает приоритет или таблицу NoVPN. Проверьте ip -{version} rule."
        )
    direct = [row for row in routes if str(row.get("table")) == table]
    for row in direct:
        if active and row.get("dst") == "default":
            if not legacy and str(row.get("protocol")) == PROTO:
                continue
            if legacy and "protocol" not in row and len(direct) == 1:
                if (row.get("dev") == cfg["IFACE"] and row.get("gateway")) or (
                    version == 6 and str(row.get("type")) in ("unreachable", "7")
                ):
                    continue
        raise ValueError(f"В таблице {table} обнаружен посторонний маршрут IPv{version}. Он не изменён.")


def bind_dns(template, iface):
    """Only retarget the two managed resolvers. Keep custom servers, zones and comments."""
    if not NAME.fullmatch(iface) or VIRTUAL.match(iface):
        raise ValueError("Некорректный интерфейс DNS.")
    return re.sub(
        r"(?m)^([ \t]*server=(?:1\.1\.1\.1|1\.0\.0\.1)@)[\w.-]+([ \t]*(?:#.*)?)$",
        lambda m: m[1] + iface + m[2],
        template,
    )


def dns_config(iface):
    return bind_dns(DNS.read_text(), iface)


@contextmanager
def install_lock(path=Path("/run/novpn-install.lock")):
    """Serialize configuration, installation and removal without blocking service shutdown."""
    with path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError(
                "Уже выполняется установка, удаление или настройка NoVPN. Повторите позже."
            ) from exc
        yield
