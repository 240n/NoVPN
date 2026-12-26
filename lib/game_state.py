"""Read the Steam observer's bounded, atomic state. No environment or argv access."""

import re
from pathlib import Path

CGROUP = Path("/sys/fs/cgroup")
RUNTIME = Path("/run/novpn")
PROC = Path("/proc")
MAX_BYTES = 2 * 1024 * 1024
LEGACY = re.compile(r"app-steam-app([1-9][0-9]{0,9})-[1-9][0-9]{0,9}\.scope")
BROWSER = re.compile(r"app-([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)-([1-9][0-9]{0,9})\.scope")
STRICT = "novpn.slice/novpn-torrent.slice"
NAME = re.compile(r"[A-Za-z0-9_.:@-]{1,255}")
STEP = re.compile(r"([1-9][0-9]{0,9}):([0-9]{1,20}):(steam|launcher|runtime|proton|wine|process)")
ROUTES = {"direct": "Напрямую", "vpn": "Как в системе", "?": "Не определён"}
REASONS = {
    "explicit": "Параметры запуска в Steam",
    "rule": "Правило для игры",
    "global": "Общее правило NoVPN",
    "client": "Режим клиента Steam",
    "hook": "Обработчик запуска NoVPN",
    "parent": "Режим родительского процесса",
    "environment": "Режим запуска NoVPN",
    "default": "Действуют настройки системы",
    "unknown": "Не удалось определить правило",
}
EVIDENCE = {
    "scope": "Стандартная группа Steam",
    "appid": "AppID в окружении игры",
    "hook": "Обработчик Steam",
    "steam-log": "Steam подтвердил AppID и PID в журнале запуска",
    "parent": "Цепочка родительских процессов",
    "continuity": "Тот же процесс после смены группы или закрытия лаунчера",
    "unknown": "Неизвестный формат запуска",
}
STATUS = {
    "marked": "Правила для игры применены",
    "nft-only": "Работают правила nftables. Метка при создании сокета недоступна.",
    "system": "Системный маршрут зависит от состояния VPN.",
    "inherited": "Игра наследует прямой маршрут Steam.",
    "shared": "У группы есть другие процессы. Отдельное правило не применено.",
    "conflict": "Признаки запуска расходятся. NoVPN не менял маршрут группы.",
    "unconfirmed": "Данных о запуске пока недостаточно. Если игра уже открылась, проверьте её AppID.",
    "unsupported": "Формат имени группы не поддерживается. Маршрут не изменён.",
    "limited": "Достигнут предел проверки процессов. Маршрут не подтверждён.",
    "changed": "Группа меняется. NoVPN повторит проверку.",
    "error": "Не удалось обновить правила. NoVPN повторит попытку.",
}
WARNINGS = {"shared", "conflict", "unconfirmed", "unsupported", "limited", "error"}
ROLES = {
    "steam": "Steam",
    "launcher": "Лаунчер",
    "runtime": "Steam Runtime",
    "proton": "Proton",
    "wine": "Wine",
    "process": "Процесс",
}


def valid_path(path, depth=12):
    parts = path.split("/")
    return (
        len(path) <= 1024
        and len(parts) <= depth
        and all(part not in (".", "..") and NAME.fullmatch(part) for part in parts)
    )


def session(uid):
    if not re.fullmatch("[1-9][0-9]{0,9}", str(uid)):
        raise ValueError("invalid UID")
    return f"user.slice/user-{uid}.slice/user@{uid}.service"


def live_path(base, relative, inode):
    if not valid_path(relative) or len(relative) > 768:
        return False
    try:
        for part in relative.split("/"):
            base = base / part
            if base.is_symlink() or not base.is_dir():
                return False
        return base.stat().st_ino == inode
    except OSError:
        return False


def browser_scope(folder, name):
    if folder not in ("novpn.slice", "novpn.slice/novpn-systemdns.slice", STRICT):
        return False
    match = BROWSER.fullmatch(name)
    return bool(match and len(match[1]) <= 160 and int(match[2]) <= 0xFFFFFFFF)


def scope_key(path):
    folder, _, name = path.rpartition("/")
    if browser_scope(folder, name):
        return name
    if (
        path == f"app.slice/{name}"
        and (LEGACY.fullmatch(name) or re.fullmatch(r"viavpn-[0-9]+\.scope", name))
    ) or (
        path in (f"novpn.slice/{name}", f"novpn.slice/novpn-systemdns.slice/{name}")
        and re.fullmatch(r"novpn-[0-9]+\.scope", name)
    ):
        return name
    # Keep a distinct key even if a future top-level scope reuses a legacy basename.
    return "steam/" + path


def parse(data, base):
    header, _, body = data.partition("\n")
    if not re.fullmatch("v21\t(events|poll)\t(ok|limited)", header):
        raise ValueError("unsupported snapshot")
    _, source, health = header.split("\t")
    rows = []
    for line in body.splitlines():
        if len(rows) >= 768:
            health = "limited"
            break
        fields = line.split("\t")
        system_dns = len(fields) == 11 and fields[-1] == "system-dns"
        if system_dns:
            fields.pop()
        if len(fields) != 10:
            raise ValueError("invalid columns")
        path, inode, app, wanted, mode, reason, evidence, status, count, raw = fields
        if not (
            re.fullmatch("[0-9]{1,20}", inode)
            and re.fullmatch("[0-9]{1,10}", app)
            and int(app) <= 0xFFFFFFFF
            and re.fullmatch("[0-9]{1,4}", count)
            and mode in ROUTES
            and wanted in ROUTES
            and reason in REASONS
            and status in STATUS
            and evidence in EVIDENCE
        ):
            raise ValueError("invalid state")
        chain = []
        for step in raw.split(",") if raw else []:
            found = STEP.fullmatch(step)
            if not found or len(chain) >= 24:
                raise ValueError("invalid process")
            chain.append(found.groups())
        unsupported = status == "unsupported" and path == "unsupported-" + inode
        if not unsupported and not live_path(base, path, int(inode)):
            continue
        rows.append(
            dict(
                path=path,
                ino=int(inode),
                appid=app if app != "0" else "",
                mode=mode,
                wanted=wanted,
                reason=reason,
                evidence=evidence,
                status=status,
                count=int(count),
                chain=chain,
                systemDns=system_dns,
                key="" if unsupported else scope_key(path),
            )
        )
    return dict(source=source, limited=health == "limited", rows=rows)


def snapshot(uid, cgroup=None, runtime=None):
    base = (cgroup or CGROUP) / session(uid)
    try:
        with ((runtime or RUNTIME) / f"steam-{uid}.tsv").open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("oversized snapshot")
        return parse(raw.decode("ascii"), base)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return dict(source="invalid", limited=True, rows=[])


def process_name(step, uid, proc=None):
    """Only show a process name if PID, owner and kernel start time still match."""
    pid, started, role = step
    try:
        directory = (proc or PROC) / pid
        if directory.stat().st_uid == int(uid):
            heading, tail = (directory / "stat").read_text(errors="replace").rsplit(") ", 1)
            if tail.split()[19] == started and heading.startswith(pid + " ("):
                name = heading.split("(", 1)[1]
                clean = "".join(c for c in name if c.isprintable()).strip()[:60]
                if clean:
                    return clean
    except (IndexError, ValueError, OSError):
        pass
    return ROLES[role]


def describe(row, uid, proc=None):
    parts = [f"{process_name(step, uid, proc)} ({step[0]})" for step in row["chain"]]
    return dict(
        appid=row["appid"],
        key=row["key"],
        group=row["path"],
        mode=row["mode"],
        route=ROUTES[row["mode"]],
        wanted=ROUTES[row["wanted"]],
        reason=REASONS[row["reason"]],
        evidence=EVIDENCE[row["evidence"]],
        status=STATUS[row["status"]],
        systemDns=row["systemDns"],
        count=row["count"],
        chain=" → ".join(parts),
        issue=row["status"] in WARNINGS,
        shared=row["status"] in ("shared", "inherited", "conflict"),
        degraded=row["status"] in ("changed", "nft-only"),
    )


def listing(state, uid):
    """Keep novpn --list compatible with existing scope readers."""
    for row in state["rows"]:
        if row["status"] == "inherited":
            continue
        label = {"direct": "direct", "vpn": "via VPN", "?": "?"}[row["mode"]]
        path = row["path"]
        if path.startswith("app.slice/") and LEGACY.fullmatch(path.split("/", 1)[1]):
            path = path.split("/", 1)[1]
        app = "Steam " + (row["appid"] or "?")
        if row["chain"]:
            app += " · " + process_name(row["chain"][-1], uid)
        yield f"{label:<8} {path}: {app}"
