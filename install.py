"""Install the systemd/NetworkManager edition of NoVPN."""

import argparse
import json
import os
import pwd
import re
import shutil
import subprocess as sp
import sys
import tempfile
from pathlib import Path

SRC = Path(__file__).resolve().parent
NET = Path("/sys/class/net")
CONF = Path("/etc/novpn.conf")
BACKUPS = Path("/var/backups/novpn")
OLD_TIMER = Path("/etc/systemd/system/novpn-maintain.timer")
# Retire the system modules only after the old services have stopped. They are
# included in the same backup and rollback as the native executables.
RETIRED = tuple(
    Path("/usr/local/lib/novpn") / name
    for name in ("novpn-bpf", "network.py", "traffic.py", "game_state.py", "torrent.py")
)
# Source checkout and extracted installer both carry the same selector.
sys.path.insert(0, str(SRC / "lib"))
sys.path.insert(0, str(SRC / "packaging"))
sys.path.insert(0, str(SRC / "gui"))
import build_gui
import build_native
import updates
import integrity
from network import (
    DNS,
    NAME,
    bind_dns,
    check_policy,
    detect,
    families,
    install_lock,
    output,
    settings,
)
from network import select_interface as select_interface


def config(text, name, manual=False):
    if not NAME.fullmatch(name):
        raise ValueError("Некорректное имя интерфейса")
    key = re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?NOVPN_IFACE=.*$")
    if len(key.findall(text)) > 1:
        raise ValueError("В novpn.conf несколько значений NOVPN_IFACE. Оставьте одно.")
    if key.search(text):
        text = key.sub("NOVPN_IFACE=" + name, text)
    else:
        text = text.rstrip() + "\nNOVPN_IFACE=" + name + "\n"
    defaults = (SRC / "novpn.conf").read_text()
    for line in defaults.splitlines():
        if line.startswith("NOVPN_"):
            field = line.split("=", 1)[0]
            if not re.search(r"(?m)^[ \t]*(?:export[ \t]+)?" + field + "=", text):
                text = text.rstrip() + "\n" + line + "\n"
    if manual:
        text = re.sub(r"(?m)^[ \t]*(?:export[ \t]+)?NOVPN_AUTO_IFACE=.*$", "NOVPN_AUTO_IFACE=0", text)
    settings(text)
    return text


def payload(name, existing=None, manual=False, existing_dns=None):
    cfg = config((SRC / "novpn.conf").read_text() if existing is None else existing, name, manual)
    dns = (SRC / "novpn-dns.conf.in").read_text().replace("{{IFACE}}", name)
    if existing_dns is not None:
        dns = bind_dns(existing_dns, name)
    files = {CONF: (cfg.encode(), 0o644), DNS: (dns.encode(), 0o644)}
    version = (SRC / "VERSION").read_text().strip()
    building = (SRC / "native/src/main.rs").is_file()
    for source, (dest, mode) in integrity.layout().items():
        if source in build_native.PROGRAMS:
            data = build_native.payload(version, source)
        elif building and source == integrity.MANAGER:
            data = build_gui.package(version)
        else:
            data = (SRC / source).read_bytes()
        files[dest] = (data, mode)
    index = integrity.make_index(version, files)
    if not building and index != (SRC / "integrity.json").read_bytes():
        raise ValueError("Состав программы не соответствует списку файлов.")
    files[integrity.INDEX] = (index, 0o644)
    if not building and os.environ.get("NOVPN_SIGNED_KIT"):
        block, signature, reference = integrity.verified_kit(Path(os.environ["NOVPN_SIGNED_KIT"]), version)
        if reference != index:
            raise ValueError("Подпись относится к другому составу сборки.")
        files[integrity.CACHE] = (block, 0o644)
        files[integrity.SIGNATURE] = (signature, 0o644)
    support = os.environ.get("NOVPN_GITHUB_SUPPORT")
    if support:
        for component in updates.SUPPORT:
            dest = integrity.LIB / component
            files[dest] = (updates.support_file(Path(support), component), 0o755 if component == "gh" else 0o644)
    if support or (not building and any((integrity.LIB / name).is_file() for name in updates.SUPPORT)):
        files[integrity.LIB / "support.installed"] = (b"1\n", 0o644)
    return files


def put(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def system(*args, check=True):
    return sp.run(["systemctl", *args], check=check).returncode == 0


def preflight(files):
    import ctypes

    for library in ("libjansson.so.4", "libidn2.so.0"):
        try:
            ctypes.CDLL(library)
        except OSError as exc:
            raise ValueError("Не удалось загрузить " + library) from exc
    for p in files:
        if p.is_symlink() or (p.exists() and not p.is_file()):
            raise ValueError("Неожиданный тип файла: " + str(p))
    if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        raise ValueError("Требуется cgroup v2.")
    if not system("is-active", "--quiet", "systemd-resolved.service", check=False):
        raise ValueError("Для прямого DNS нужен работающий systemd-resolved.")
    if not system("is-active", "--quiet", "NetworkManager.service", check=False):
        raise ValueError("Требуется NetworkManager.")
    if not system("is-active", "--quiet", "novpn-dns.service", check=False):
        if output("ss", "-Hlnut", "src 127.0.0.55 and sport = :53"):
            raise ValueError("Адрес прямого DNS уже занят.")
    dns = files[Path("/etc/novpn-dns.conf")][0]
    sp.run(["dnsmasq", "--test", "--conf-file=-"], input=dns, check=True)
    # The kit already includes a validated ELF. When building from source,
    # check the same compiled payload in a private directory.
    if (SRC / "native/src/main.rs").is_file():
        with tempfile.TemporaryDirectory(prefix="novpn-preflight-") as tmp:
            core = Path(tmp) / "novpn-core"
            core.write_bytes(files[build_native.CORE_DEST][0])
            core.chmod(0o700)
            sp.run([core, "--check-config"], input=files[CONF][0], check=True, timeout=6)
    else:
        sp.run(
            [SRC / build_native.CORE_BINARY, "--check-config"], input=files[CONF][0], check=True, timeout=6
        )
    active = Path("/etc/systemd/system/novpn-route.service").exists() and system(
        "is-active", "--quiet", "novpn-route.service", check=False
    )
    legacy = not (build_native.CORE_DEST.is_file() or Path("/usr/local/lib/novpn/network.py").is_file())
    cfg = settings(files[CONF][0].decode())
    if active and legacy and CONF.is_file():
        cfg["IFACE"] = settings(CONF.read_text())["IFACE"]
    for version in families():
        rules = json.loads(output("ip", "-j", "-N", f"-{version}", "rule", "show"))
        routes = json.loads(output("ip", "-j", "-N", f"-{version}", "route", "show", "table", "all"))
        check_policy(cfg, rules, routes, version, active, legacy)


def other_sessions(uid):
    """The shared routing service also stops active instances of other logged-in users."""
    sessions = []
    for directory in Path("/run/user").glob("[0-9]*"):
        if not directory.name.isdecimal() or int(directory.name) in (0, uid):
            continue
        other = int(directory.name)
        if not system("is-active", "--quiet", f"user@{other}.service", check=False):
            continue
        units = [
            f"novpn-mark@{other}.service",
            f"novpn-steam@{other}.service",
            f"novpn-traffic@{other}.socket",
            f"novpn-torrent@{other}.socket",
        ]
        active = [u for u in units if system("is-active", "--quiet", u, check=False)]
        if active:
            session = ("--user", "-M", pwd.getpwuid(other).pw_name + "@")
            running = system(*session, "is-active", "--quiet", "novpn-anchor.service", check=False)
            sessions.append((other, session, running, active))
    return sessions


def resume_sessions(sessions, check=True):
    for uid, session, running, active in sessions:
        if not system("is-active", "--quiet", f"user@{uid}.service", check=False):
            continue
        system(*session, "daemon-reload", check=check)
        if running:
            system(*session, "restart", "novpn-anchor.service", check=check)
        system("start", *active, check=check)


def apply(files, user):
    uid = user.pw_uid
    # Older installs enabled a timer in novpn-route.service.wants. Preserve
    # both the unit and its enable/running state for transactional rollback.
    retire = build_native.NET_DEST in files and (OLD_TIMER.exists() or OLD_TIMER.is_symlink())
    if retire and (OLD_TIMER.is_symlink() or not OLD_TIMER.is_file()):
        raise ValueError("Неожиданный тип файла: " + str(OLD_TIMER))
    old_active = retire and system("is-active", "--quiet", OLD_TIMER.name, check=False)
    old_enabled = retire and system("is-enabled", "--quiet", OLD_TIMER.name, check=False)
    removed = []
    if build_native.CORE_DEST in files:
        stale = () if integrity.CACHE in files else (integrity.CACHE, integrity.SIGNATURE)
        for path in (*RETIRED, *stale):
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise ValueError("Неожиданный тип файла: " + str(path))
            if path.exists():
                removed.append(path)
    managed = [*files, *removed]
    if retire:
        managed.append(OLD_TIMER)
    units = [
        "novpn-route.service",
        "novpn-dns.service",
        f"novpn-mark@{uid}.service",
        f"novpn-steam@{uid}.service",
        "novpn-network.service",
        "novpn-resume.service",
        f"novpn-traffic@{uid}.socket",
        f"novpn-torrent@{uid}.socket",
    ]
    anchor = "novpn-anchor.service"
    session = ("--user", "-M", user.pw_name + "@")
    logged = system("is-active", "--quiet", f"user@{uid}.service", check=False)
    active = [u for u in units if system("is-active", "--quiet", u, check=False)]
    others = other_sessions(uid)
    enabled = [u for u in units if system("is-enabled", "--quiet", u, check=False)]
    anchored = system("--global", "is-enabled", "--quiet", anchor, check=False)
    running = logged and system(*session, "is-active", "--quiet", anchor, check=False)
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    if BACKUPS.is_symlink() or BACKUPS.stat().st_uid != os.geteuid() or BACKUPS.stat().st_mode & 0o077:
        raise ValueError("Проверьте владельца и права каталога " + str(BACKUPS))
    backup = Path(tempfile.mkdtemp(prefix="before-", dir=BACKUPS))
    for path in managed:
        if path.exists():
            dest = backup / path.relative_to("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
    print("Резервная копия системных файлов:", backup, flush=True)
    try:
        if old_active:
            system("stop", OLD_TIMER.name)
        if old_enabled:
            system("disable", OLD_TIMER.name)
        if retire:
            # The old oneshot had no PartOf= relation to the route unit.
            system("stop", "novpn-maintain.service")
        for _, _, _, instances in others:
            system("stop", *reversed(instances))
        for u in reversed(active):
            system("stop", u)
        if retire:
            OLD_TIMER.unlink()
        for path in removed:
            path.unlink()
        for path, (data, mode) in files.items():
            put(path, data, mode)
        if build_native.DEST in files:
            build_native.verify_installed(files[Path("/usr/local/lib/novpn/VERSION")][0].decode().strip())
        system("daemon-reload")
        system("enable", *units)
        system("--global", "enable", anchor)
        system("start", *units[:2], "novpn-network.service")
        if logged:
            system(*session, "daemon-reload")
            system(*session, "restart", anchor)
            system("start", *units[2:4], *units[-2:])
            system("is-active", "--quiet", units[2])
        system("is-active", "--quiet", units[0])
        system("is-active", "--quiet", units[1])
        system("is-active", "--quiet", "novpn-network.service")
        if logged:
            for unit in units[-2:]:
                system("is-active", "--quiet", unit)
            if settings(files[CONF][0].decode()).get("STEAM_GAMES", "1") == "1":
                system("is-active", "--quiet", units[3])
        resume_sessions(others)
        # Install the bridge with the user's own permissions, never as root in HOME.
        sp.run(
            [
                "runuser",
                "-u",
                user.pw_name,
                "--",
                "/usr/bin/python3",
                "-I",
                "/usr/local/lib/novpn/rules.py",
                "--install-bridge",
            ],
            check=True,
        )
    except (Exception, KeyboardInterrupt):
        print("Ошибка установки. Возвращаю предыдущие системные файлы.", file=sys.stderr)
        for _, _, _, instances in others:
            system("stop", *reversed(instances), check=False)
        for u in reversed(units):
            system("stop", u, check=False)
            if u not in enabled:
                system("disable", u, check=False)
        if logged and not running:
            system(*session, "stop", anchor, check=False)
        if not anchored:
            system("--global", "disable", anchor, check=False)
        for path in managed:
            old = backup / path.relative_to("/")
            if old.exists():
                put(path, old.read_bytes(), old.stat().st_mode & 0o777)
            else:
                path.unlink(missing_ok=True)
        system("daemon-reload", check=False)
        if old_enabled:
            system("enable", OLD_TIMER.name, check=False)
        if logged:
            system(*session, "daemon-reload", check=False)
            if running:
                system(*session, "restart", anchor, check=False)
        for u in active:
            system("start", u, check=False)
        if old_active:
            system("start", OLD_TIMER.name, check=False)
        resume_sessions(others, check=False)
        raise


def confirm_state(expected, check, repair=False):
    state = output("bash", str(SRC / "install.sh"), "--state")
    labels = {
        "installed": "Обнаружена установленная версия NoVPN.",
        "config": "Сохранился файл настроек NoVPN. Он будет использован при установке.",
        "fresh": "Новая установка NoVPN.",
    }
    if state not in labels or (expected is not None and state != expected):
        raise ValueError("Состояние NoVPN изменилось. Запустите установщик заново.")
    print(labels[state], flush=True)
    same = state == "installed" and updates.installed() == (SRC / "VERSION").read_text().strip()
    if same and not (check or repair):
        print("Эта версия NoVPN уже установлена. Обновление не требуется.")
        return False
    if check or expected is not None or state == "fresh":
        return True
    question = "Обновить NoVPN?" if state == "installed" else "Установить NoVPN с этими настройками?"
    if same:
        question = "Переустановить текущую версию NoVPN?"
    try:
        reply = input(question + " [y/N] ")
    except EOFError:
        reply = ""
    if reply.strip().lower() not in ("y", "yes", "д", "да"):
        raise SystemExit("Отменено. Система не изменена.")
    return True


def main():
    parser = argparse.ArgumentParser(description="Установка или обновление NoVPN")
    parser.add_argument("--check", action="store_true", help="проверить без записи файлов")
    parser.add_argument("--reinstall", action="store_true", help="восстановить файлы той же версии")
    parser.add_argument("--repair-same", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--iface", metavar="NAME", help="явно выбрать физический интерфейс")
    parser.add_argument(
        "--confirmed-state", choices=("fresh", "config", "installed"), help=argparse.SUPPRESS
    )
    args = parser.parse_args()
    if args.check and args.reinstall:
        parser.error("Нельзя одновременно проверять и переустанавливать NoVPN.")
    if not args.check and os.geteuid() != 0:
        parser.error("Используйте sudo bash install.sh или bash install.sh --check")
    if args.check:
        run_install(args)
    else:
        with install_lock():
            run_install(args)


def run_install(args):
    if args.repair_same:
        # This second check is inside the existing installation lock, after
        # elevation. Do not repair over an update, rollback or removal.
        if (not args.reinstall or args.iface or args.confirmed_state != "installed"
                or integrity.installed_tag() != (SRC / "VERSION").read_text().strip()):
            raise ValueError("Установленная версия изменилась. Восстановление отменено.")
        if not os.environ.get("NOVPN_SIGNED_KIT") or integrity.settings_issues():
            raise ValueError("Проверьте подпись комплекта и настройки NoVPN.")
    if not confirm_state(args.confirmed_state, args.check, args.reinstall or bool(args.iface)):
        return
    for tool in ("ip", "nft", "systemctl", "systemd-run", "ss", "dnsmasq", "runuser", "install", "getent"):
        if not shutil.which(tool):
            raise ValueError("Не найдена команда " + tool)
    for path in (CONF, DNS):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("Неожиданный тип файла: " + str(path))
        if path.exists() and (path.stat().st_uid != 0 or path.stat().st_mode & 0o022):
            raise ValueError("Проверьте владельца и права " + str(path))
    existing = CONF.read_text() if CONF.exists() else None
    old = settings(existing) if existing else {}
    pin = old.get("IFACE") if old.get("AUTO_IFACE") == "0" else None
    name = detect(args.iface or pin, current=old.get("IFACE"))
    print("Интерфейс NoVPN:", name, flush=True)
    if not os.access("/usr/bin/bwrap", os.X_OK) or old.get("BPF") == "0":
        print("Для отдельного режима торрентов нужны bubblewrap и NOVPN_BPF=1.", flush=True)
    files = payload(name, existing, args.iface is not None, DNS.read_text() if DNS.exists() else None)
    if args.repair_same:
        if integrity.CACHE not in files:
            raise ValueError("Нет проверенного комплекта восстановления.")
        # Preserve both configuration files byte-for-byte, including comments.
        for path in (CONF, DNS):
            files[path] = (path.read_bytes(), path.stat().st_mode & 0o777)
    preflight(files)
    if args.check:
        print("Проверка пройдена. Система не изменена.")
        return
    user = pwd.getpwuid(int(os.environ.get("NOVPN_UID") or os.environ.get("SUDO_UID") or 0))
    if not user.pw_uid:
        raise ValueError("Запустите через sudo от обычного пользователя или задайте NOVPN_UID.")
    apply(files, user)
    print("Готово. Полностью закройте Steam и запустите novpn steam.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, sp.CalledProcessError) as err:
        sys.exit("NoVPN: " + str(err))
