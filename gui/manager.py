"""Qt desktop client, usable from the source tree or the single-file distribution."""

import hashlib
import json
import os
import re
import shutil
import subprocess as sp
import sys
import threading
import time
import zipfile
from pathlib import Path

from PySide6.QtCore import (
    QFileSystemWatcher,
    QLockFile,
    QLocale,
    QObject,
    Property,
    QStandardPaths,
    QThread,
    QThreadPool,
    QTimer,
    QUrl,
    Signal,
    Slot,
)
from PySide6.QtGui import QIcon, QPixmap, QWindow
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtQml import QQmlApplicationEngine
from PySide6.QtQuick import QQuickImageProvider
from PySide6.QtQuickControls2 import QQuickStyle
from PySide6.QtWidgets import QApplication, QFileDialog, QMenu, QStyle, QSystemTrayIcon

if not zipfile.is_zipfile(sys.argv[0]):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import diagnostics as diag
import game_state
import route_meter
import joy
import integrity
from i18n import DesktopTranslator
import maintenance
import network as routing
import updates
import update_exit
from library import BUILTINS, Library, difference, load_backup, network_values, pack
from monitor import BrowserAlerts, LiveMeter, browser_sample, launch_rows
from rules import (
    CATEGORIES,
    NOVPN,
    Rules,
    category_choices,
    check_torrent,
    executable_rules,
    executable_rules_available,
    config,
    read,
    refresh_menus,
    strict_support,
)


def resource(name):
    if zipfile.is_zipfile(sys.argv[0]):
        with zipfile.ZipFile(sys.argv[0]) as archive:
            return archive.read(name)
    folder = Path(__file__).resolve().parent
    if name in ("VERSION", "uninstall.sh"):
        return (folder.parent / name).read_bytes()
    return (folder.parent / "bin" / name if name == "steam-bridge" else folder / name).read_bytes()


class Icons(QQuickImageProvider):
    def __init__(self):
        super().__init__(QQuickImageProvider.ImageType.Pixmap)
        self.icons = {}

    def requestPixmap(self, ident, size, requested):
        if ident == "logo":
            return QApplication.windowIcon().pixmap(64, 64)
        name = self.icons.get(ident, "")
        icon = QIcon(name) if name.startswith("/") else QIcon.fromTheme(name)
        if icon.isNull() and name and "/" not in name:
            path = Path("/usr/share/icons/hicolor/0x0/apps") / (name + ".png")
            if path.is_file():
                icon = QIcon(str(path))
        if icon.isNull():
            icon = QIcon.fromTheme("application-x-executable")
        if icon.isNull():
            icon = QApplication.style().standardIcon(QStyle.StandardPixmap.SP_FileIcon)
        return icon.pixmap(72, 72)


LEGACY_NETWORK = Path("/usr/local/lib/novpn/network.py")
CORE = LEGACY_NETWORK.with_name("novpn-core")


def available_network():
    return CORE.is_file() or LEGACY_NETWORK.is_file()


STEAM = Path("/usr/local/lib/novpn/novpn-steam-shell")
VERSION = resource("VERSION").decode().strip()
INSTALLER = Path(sys.argv[0]).resolve().with_name(updates.ASSET)
PIN = resource("installer.sha256").decode().strip() if zipfile.is_zipfile(sys.argv[0]) else ""


def restored_view(args, tray):
    """These one-shot arguments contain no paths, commands or update actions."""
    if (len(args) != 4 or args[:2] != ["--after-update", VERSION]
            or args[2] not in {str(n) for n in range(11)} or args[3] not in ("window", "tray", "minimized")):
        return None
    return int(args[2]), "window" if args[3] == "tray" and not tray else args[3]


def installed_manager_proof(tag):
    # Reuse the signed inventory from the transaction. Never launch a
    # portable copy, a command from a release description, or a PATH match.
    _, _, raw = integrity.verified_kit(integrity.CACHE, tag)
    data = integrity.parse_index(raw)
    if data["version"] != tag:
        raise ValueError("Версия комплекта не совпала.")
    return data["files"][integrity.USER_MANAGER]


def restart_arguments(tag, proof, page, view):
    updates.version(tag)
    path = Path(integrity.USER_MANAGER)
    if (type(page) is not int or page not in range(11) or view not in ("window", "tray", "minimized")
            or updates.installed() != tag or not proof or integrity.fixed_issue(path, proof)
            or not os.access(path, os.X_OK)):
        raise ValueError("Не удалось подтвердить установленный менеджер.")
    return [str(path), "--after-update", tag, str(page), view]


def local_available():
    if PIN:
        try:
            updates.linked_installer(INSTALLER, PIN, VERSION)
            return True
        except (ValueError, OSError):
            pass
    return False


def connection_binary():
    if zipfile.is_zipfile(sys.argv[0]):
        with zipfile.ZipFile(sys.argv[0]) as package:
            if "novpn-diagnose" in package.namelist():
                return package.read("novpn-diagnose")
    else:
        source = Path(__file__).resolve().parents[1] / "native/diagnose/target/release/novpn-diagnose"
        if source.is_file():
            return source.read_bytes()
    return None


def encrypted_dns_available():
    return CORE.is_file() and diag.DIAGNOSE.is_file() and (
        "ExecStart=/usr/local/lib/novpn/novpn-core dns serve"
        in read(Path("/etc/systemd/system/novpn-dns.service")).splitlines()
    )


def adapter_dns_available():
    return encrypted_dns_available() and (
        diag.output(str(CORE), "--supports-adapter-dns", timeout=2) == "adapter-dot-v1"
    )


def happ_dns_available():
    return diag.output(str(CORE), "--supports-happ-dns", timeout=2) == "happ-dot-v1"


def import_happ():
    # Runs in the manager user's session. Never pass the profile to pkexec.
    if not adapter_dns_available() or not happ_dns_available():
        raise ValueError("Для импорта обновите системную часть NoVPN.")
    error = "Не удалось импортировать правила Happ. Проверьте выбранный профиль или укажите домены вручную."
    try:
        proc = sp.run([str(diag.DIAGNOSE), "--happ-dns-rules"], stdin=sp.DEVNULL,
                      stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=12)
        if proc.returncode or len(proc.stdout) > 66000:
            raise ValueError(error)
        data = json.loads(proc.stdout)
        rules = routing.happ_domains(data["rules"])
        if (
            not rules or rules != data["rules"] or type(data["count"]) is not int
            or data["count"] != len(rules.split())
            or type(data["hasIp"]) is not bool or type(data["geo"]) is not bool
        ):
            raise ValueError(error)
        return dict(rules=rules, count=data["count"], hasIp=data["hasIp"], geo=data["geo"])
    except (OSError, sp.SubprocessError, ValueError, RecursionError, KeyError, TypeError):
        raise ValueError(error) from None


def network_settings():
    data = network_values()
    data.setdefault("happDns", False)
    data.setdefault("happDirect", "")
    data["compatible"] = available_network()
    data["canAdapterDns"] = adapter_dns_available()
    # A portable manager can run over an older installed resolver.
    tag = updates.installed()
    data["securityDnsFallback"] = bool(tag and updates.version(tag) >= updates.version("v2.4.1-rc.1"))
    data["canHappDns"] = data["canAdapterDns"] and happ_dns_available()
    data["happState"] = diag.happ_link() if data["canHappDns"] and data["happDns"] else "unknown"
    data["dnsNeedsMark"] = config().get("BPF", "1") != "1"
    data["interfaces"] = []
    data["records"] = []
    try:
        routes = routing.json_cmd("ip", "-j", "-4", "route", "show", "table", "main", "default")
        links = routing.json_cmd("ip", "-j", "-d", "link", "show")
        physical = {p.name for p in routing.NET.iterdir() if (p / "device").exists()}
        for name in sorted(physical):
            try:
                routing.select_interface(routes, links, physical, name)
                data["interfaces"].append(name)
            except ValueError:
                continue
        records = json.loads(read(Path("/run/novpn/domains.json")) or "{}")
        data["records"] = [
            dict(title=k, detail=", ".join(v["addresses"]) or "Нет адресов", stale=v["stale"])
            for k, v in sorted(records.items())
        ]
    except (ValueError, OSError, sp.SubprocessError, KeyError):
        pass
    return data


def apply_network(values):
    if not available_network():
        raise ValueError("Установите новые службы NoVPN для изменения сетевых настроек.")
    if not shutil.which("pkexec"):
        raise ValueError("Установите Polkit для подтверждения системных настроек.")
    domains = " ".join(routing.domains(values.get("domains", "")))
    iface = values.get("iface", "") if not values["auto"] else ""
    if not values["auto"] and not routing.NAME.fullmatch(iface):
        raise ValueError("Выберите активный адаптер.")
    args = [
        "/usr/bin/pkexec",
        "--disable-internal-agent",
        *([str(CORE), "network"] if CORE.is_file() else ["/usr/bin/python3", "-I", str(LEGACY_NETWORK)]),
        "configure",
        "--auto",
        str(int(values["auto"])),
        "--iface",
        iface,
        "--domains",
        domains,
    ]
    # Old backups must not silently expand an app-specific preference to
    # every direct lookup. The UI only sends an explicit adapter change.
    if "dnsTls" in values:
        raise ValueError("Используйте общую настройку «Защищённый DNS».")
    if "adapterDnsTls" in values:
        if type(values["adapterDnsTls"]) is not bool:
            raise ValueError("Укажите режим шифрования DNS на адаптере.")
        if not adapter_dns_available():
            raise ValueError("Для шифрования DNS на адаптере обновите системную часть NoVPN.")
        args.extend(["--dns-tls", "0", "--adapter-dns-tls", str(int(values["adapterDnsTls"]))])
    if "happDns" in values or "happDirect" in values:
        if type(values.get("happDns")) is not bool or "adapterDnsTls" not in values:
            raise ValueError("Укажите обе настройки защищённого DNS.")
        if values["happDns"] and not values["adapterDnsTls"]:
            raise ValueError("Для разделения DNS включите защищённый DNS на адаптере.")
        if not happ_dns_available():
            raise ValueError("Для разделения DNS обновите системную часть NoVPN.")
        rules = routing.happ_domains(values.get("happDirect"))
        args.extend(["--happ-dns", str(int(values["happDns"])), "--happ-rules-stdin"])
        result = sp.run(args, text=True, capture_output=True, input=rules)
    else:
        result = sp.run(args, text=True, capture_output=True, stdin=sp.DEVNULL)
    if result.returncode:
        if result.returncode in (126, 127):
            raise ValueError("Нет подтверждения администратора. Настройки не применены.")
        raise ValueError("Не удалось применить настройки. " + result.stderr.strip()[-300:])
    return {
        "message": "Сетевые настройки применены. Для уже открытых приложений может потребоваться перезапуск."
    }


# Only an inconclusive launch is delayed. Keep the existing event-driven
# refresh and 30 s safety check, without a new timer per application.
STARTUP_GRACE = 20
NOTICE_COOLDOWN = 300
MAX_RECENT = 768


def game_alerts(entries, old, starting=None, recent=None):
    """Report each active issue once, even if a launcher recreates its cgroup."""
    snapshot = game_state.snapshot(os.getuid())
    now = time.monotonic()
    prior = dict(starting or {})
    if starting is not None:
        starting.clear()
    if recent is not None:
        for appid, last in list(recent.items()):
            if now - last >= NOTICE_COOLDOWN:
                del recent[appid]
    seen = set()
    messages = []
    if snapshot is not None:
        if snapshot["limited"]:
            seen.add("limited")
            if "limited" not in old:
                messages.append(
                    "Часть запусков Steam не проверена. Откройте «Активность» → «Запуски Steam»."
                )
        for row in launch_rows(snapshot["rows"]):
            # The host observer cannot infer the route inside a split session.
            if route_meter.SESSION.fullmatch(row.get("path", "")) and row.get("status") in ("shared","system","inherited"):
                continue
            appid = row["appid"]
            game = entries.get(appid, {})
            status = row["status"]
            # The observer publishes all rows to Activity immediately.
            # Only the notification uses this grace period. A change of
            # launcher, PID or cgroup does not reset a known game's clock.
            identity = ("app", appid) if appid else ("group", row["ino"])
            uncertain = status == "unconfirmed" and row["mode"] == "?"
            if uncertain and starting is not None:
                since = starting[identity] = prior.get(identity, now)
                if now - since < STARTUP_GRACE:
                    continue
            issue = ""
            if status in game_state.WARNINGS:
                issue = game_state.STATUS[status]
            elif row["wanted"] != row["mode"] and row["mode"] != "?":
                issue = "Маршрут отличается от выбранного при запуске."
            elif row["reason"] != "explicit" and row["mode"] != "?":
                expected = {1: "direct", 2: "vpn"}.get(game.get("mode"))
                if expected and expected != row["mode"]:
                    issue = "Маршрут отличается от правила игры. Проверьте запуск клиента Steam."
            if not issue:
                continue
            # Preserve a change in direction or severity. Inconclusive
            # samples may disagree about the desired route before settling.
            key = (identity, status, issue) if uncertain else (
                identity, status, issue, row["wanted"], row["mode"]
            )
            if key in seen:
                continue
            seen.add(key)
            if key in old:
                continue
            if uncertain and appid and recent is not None:
                if appid in recent:
                    continue
                if len(recent) >= MAX_RECENT:
                    del recent[next(iter(recent))]
                recent[appid] = now
            label = game.get("title") or ("Steam " + appid if appid else "Steam")
            messages.append(f"{label}. {issue} Подробности в разделе «Активность» → «Запуски Steam».")
        if len(messages) > 3:
            messages = messages[:2] + [f"Ещё предупреждений о запуске Steam — {len(messages) - 2}."]
        return seen, messages
    cfg = config()
    client = entries.get("steam.desktop", {})
    state = read(Path(f"/run/novpn/steam-{os.getuid()}"))
    for scope, appid, mode in re.findall(r"(?m)^(app-steam-app(\d+)-\d+\.scope) (direct|vpn)$", state):
        game = entries.get(appid, {})
        choice = game.get("mode", 0)
        if not client.get("mode") and not choice:
            continue
        system = cfg.get("STEAM_GAMES") == "0" or appid in cfg.get("STEAM_VIA_VPN", "").split()
        expected = {1: "direct", 2: "vpn"}.get(
            choice, "vpn" if system or not client.get("mode") else "direct"
        )
        if mode != expected:
            seen.add(scope)
            if scope not in old:
                label = "напрямую" if mode == "direct" else "по настройкам системы"
                messages.append(
                    f"{game.get('title', 'Steam ' + appid)} запущена {label}. Режим отличается от правила. Проверьте параметры запуска игры."
                )
    return seen, messages


class DesktopInstance(QObject):
    """The ZIP and installed window share a lock. Isolate explicit lab runs.

    The private socket accepts no commands or paths. Connecting only asks the
    primary instance to show itself. QLockFile arbitrates simultaneous starts
    and allows us to remove a dead process's socket without unlinking a live one.
    """

    activated = Signal()

    def __init__(self, parent, *, portable=False):
        super().__init__(parent)
        runtime = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.RuntimeLocation)
        if not runtime:
            raise OSError("Не найден личный каталог сеанса.")
        folder = Path(runtime)
        perms = folder.lstat()
        if (
            folder.is_symlink()
            or not folder.is_dir()
            or perms.st_uid != os.getuid()
            or perms.st_mode & 0o077
        ):
            raise OSError("Проверьте права на каталог сеанса.")
        name = "novpn-joy-manager" if portable else "novpn-manager"
        self.name = str(folder / (name + ".sock"))
        self.lock = QLockFile(str(folder / (name + ".lock")))
        self.lock.setStaleLockTime(0)
        self.server = QLocalServer(self)
        self.server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self.server.newConnection.connect(self.wake)

    def acquire(self):
        for _ in range(40):
            if self.lock.tryLock(0):
                QLocalServer.removeServer(self.name)
                if self.server.listen(self.name):
                    return True
                self.lock.unlock()
                raise OSError("Не удаётся открыть локальный сокет окна NoVPN.")
            if self.lock.error() != QLockFile.LockError.LockFailedError:
                raise OSError("Нет доступа к файлу блокировки окна NoVPN.")
            peer = QLocalSocket()
            peer.connectToServer(self.name)
            if peer.waitForConnected(100):
                peer.disconnectFromServer()
                return False
            QThread.msleep(25)
        raise OSError("Уже открытое окно NoVPN не отвечает. Повторите запуск.")

    @Slot()
    def wake(self):
        while self.server.hasPendingConnections():
            peer = self.server.nextPendingConnection()
            peer.close()
            peer.deleteLater()
        self.activated.emit()

    def close(self):
        self.server.close()
        if self.lock.isLocked():
            self.lock.unlock()


class Manager(QObject):
    delivered = Signal(str, "QVariantMap")
    completed = Signal(str, object)
    notify = Signal(str)
    languageChanged = Signal()
    hideWindow = Signal()
    closeRequested = Signal()
    exitApproved = Signal()
    restartRequested = Signal(str, object)
    job = Signal(str, bool)

    def __init__(self, icons, *, portable=False):
        super().__init__()
        self.portable = portable
        self.icons = icons
        self.rules = Rules(resource("steam-bridge"))
        self.library = Library(self.rules.state)
        self.translator = DesktopTranslator(
            resource("en.json"), self.library.preferences().get("language"), QLocale.system().name()
        )
        self.meter = LiveMeter()
        self.session_meter = False
        self.last_meter = None
        self.meter_lock = threading.Lock()
        self.connection_cancel = threading.Event()
        self.removed = False
        self.review = None
        self.repair_tag = None
        self.update_review = None
        self.shortcut_review = None
        self.active = False
        self.jobs = set()
        self.imported = None
        self.warnings = set()
        self.starting = {}
        self.recent_launch_notices = {}
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(4)
        self.completed.connect(self.finish)
        self.release = None
        self.notified = ""
        self.installation = QFileSystemWatcher(self)
        self.installation.fileChanged.connect(self.sync_installation)
        self.installation.directoryChanged.connect(self.sync_installation)
        self.core_stamp = None
        self.periodic = QTimer(self)
        self.periodic.setInterval(6 * 3600 * 1000)
        self.periodic.timeout.connect(self.check_periodic)
        self.joy_stamp = None
        self.joy_recorded = False
        self.joy_watch = QFileSystemWatcher(self)
        self.joy_watch.directoryChanged.connect(self.joy_changed)
        self.changes = QFileSystemWatcher(self)
        self.settle = QTimer(self)
        self.settle.setSingleShot(True)
        self.settle.setInterval(900)
        self.settle.timeout.connect(self.watch_games)
        self.changes.directoryChanged.connect(self.schedule_watch)
        self.game_stamp = None
        self.watcher = QTimer(self)
        self.watcher.setInterval(30000)
        self.watcher.timeout.connect(self.watch_games)
        self.browsers = BrowserAlerts()
        self.browser_dir = (
            Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.RuntimeLocation))
            / "novpn-browsers"
        )
        self.browser_events = QFileSystemWatcher(self)
        self.browser_events.directoryChanged.connect(self.browser_changed)
        self.browser_settle = QTimer(self)
        self.browser_settle.setSingleShot(True)
        self.browser_settle.timeout.connect(self.check_browsers)
        self.browser_repeat = False
        self.watcher.timeout.connect(self.check_browsers)
        # The installed manager owns the shared events.json and desktop
        # notifications. Running another game/browser observer here would
        # duplicate work and append the same alerts twice to that journal.
        if not self.portable:
            self.watcher.start()
            QTimer.singleShot(1500, self.watch_games)
            QTimer.singleShot(0, self.check_browsers)
        self.sync_update_timer()

    def joy_changed(self, *_):
        # Game decision files are read with the live meter. Only rescan the
        # library on a transition of the session itself.
        if self.joy_recorded and (joy.RUNTIME / "session").is_file():
            return
        self.joy_stamp = None
        self.emit("joyChanged")

    def joy_task(self, kind, args):
        if self.jobs.intersection(joy.JOBS):
            return
        if self.jobs.intersection({"apply", "configure", "install", "maintenance", "connection", "compare"}):
            self.emit(kind, error="Дождитесь окончания других операций.")
            return
        if kind in ("joyDownloads", "joyForget"):
            if not joy.INSTALLED or set(args) != {"confirmed"} or args["confirmed"] is not True:
                self.emit(kind, error="Откройте установленный менеджер NoVPN.")
                return
            if kind == "joyForget":
                self.work(kind, joy.forget_downloads)
                return
            cancel = self.connection_cancel = threading.Event()
            self.work(kind, lambda: diag.connection(["direct", "steam-downloads"], cancel))
            return
        ids = joy.games_for(self.rules.entries)
        approval, self.joy_stamp = self.joy_stamp, None
        if kind == "joySet":
            self.work(kind, lambda: joy.change(ids, args))
            return
        if kind != "joyPlan" and (not approval or approval != args.get("stamp") or args.get("confirmed") is not True):
            self.emit(kind, error=joy.STALE)
            return
        self.work(kind, lambda: joy.perform(kind, ids, None, approval))

    def emit(self, kind, **values):
        self.delivered.emit(kind, values)

    @Property(bool, notify=languageChanged)
    def english(self):
        return self.translator.english

    @Slot(str, result=str)
    def caption(self, text):
        return self.translator.caption(text)

    def english_profile_title(self, key, names):
        # A profile saved in the Russian UI may already be named "Work" or
        # "Gaming". Disambiguate the built-in label, never the stored key.
        if key not in BUILTINS:
            return key
        title = self.translator.words[key]
        if title not in names:
            return title
        label = title + " (built-in)"
        count = 2
        while label in names:
            label = f"{title} (built-in {count})"
            count += 1
        return label

    def message(self, text, error=False):
        self.emit("message", message=text, error=error)

    def sync_installation(self, *_, force=False):
        if self.removed or "maintenance" in self.jobs:
            return
        # A ZIP installation replaces VERSION atomically. Watch the directory
        # as well as the file, and re-arm the file watch after a rename.
        path = updates.INSTALLED
        parent = path.parent if path.parent.is_dir() else path.parent.parent
        if parent.is_dir() and str(parent) not in self.installation.directories():
            self.installation.addPath(str(parent))
        if path.is_file() and str(path) not in self.installation.files():
            self.installation.addPath(str(path))
        stamp = (updates.installed(), path.exists() or path.is_symlink())
        if stamp == self.core_stamp and not force:
            return
        self.core_stamp = stamp
        self.emit(
            "installation",
            core=stamp[0],
            installed=os.access(NOVPN, os.X_OK),
            localInstaller=local_available(),
        )
        if self.release:
            try:
                updated = updates.for_installation(VERSION, self.release)
            except ValueError as exc:
                self.release = None
                self.emit("release", error=str(exc))
                return
            # Never revive an old offer after a rollback without a fresh access check.
            if updated["newer"] and not self.release["newer"]:
                self.release = None
                self.emit("release")
                return
            self.release = updated
            self.emit("release", **updated)

    def scan(self):
        self.sync_installation(force=True)
        apps, games = [], []
        cfg = config()
        exceptions = cfg.get("STEAM_VIA_VPN", "").split()
        self.icons.icons.clear()
        for item in self.rules.scan():
            row = item.copy()
            if row["key"].isdigit():
                row["system"] = row["key"] in exceptions or cfg.get("STEAM_GAMES") == "0"
                games.append(row)
            elif row["icon"]:
                index = hashlib.sha256(row["icon"].encode()).hexdigest()[:20]
                self.icons.icons[index] = row["icon"]
                row["icon"] = "image://apps/" + index
                apps.append(row)
            else:
                apps.append(row)
        counts = {key: 0 for key in CATEGORIES}
        for item in apps:
            counts[item["category"]] += 1
        categories = [dict(key="", title="Все категории", count=len(apps))]
        categories.extend(dict(key=k, title=v, count=counts[k]) for k, v in CATEGORIES.items() if counts[k])
        self.emit(
            "list",
            categories=categories,
            integratedBuild=joy.INSTALLED,
            installerWindow=bool(PIN) and not joy.INSTALLED,
            executableRules=executable_rules_available(),
            nativeRules=self.rules.native,
            routeWarning=self.rules.route_warning,
            strictProblem="" if self.rules.online else strict_support(),
            apps=apps,
            games=games,
            steam=os.access(STEAM, os.X_OK),
            advanced=available_network(),
            version=VERSION,
            prefs=self.library.preferences(),
        )
        self.refresh_library()

    def refresh_library(self):
        try:
            profiles, backups = self.library.listing(self.rules.entries)
            names = {p["title"] for p in profiles}
            for row in profiles:
                if row["builtin"]:
                    row["englishTitle"] = self.english_profile_title(row["title"], names)
            self.emit("library", profiles=profiles, backups=backups)
        except (ValueError, OSError) as exc:
            self.emit("library", profiles=[], backups=self.library.available_backups())
            self.message(str(exc), True)

    def work(self, kind, callback):
        if kind in self.jobs or self.removed or "maintenance" in self.jobs:
            return
        self.jobs.add(kind)
        self.job.emit(kind, True)

        def run():
            try:
                result = callback()
            except updates.SignatureError as exc:
                result = {"error": str(exc), "proofError": True}
            except Exception as exc:
                result = {"error": str(exc)[:550] or "Не удалось завершить действие."}
            self.completed.emit(kind, result)

        self.pool.start(run)

    @Slot(str, object)
    def finish(self, kind, result):
        self.jobs.discard(kind)
        self.job.emit(kind, False)
        if kind == "updatePlan":
            self.update_review = result.get("review")
            self.delivered.emit(kind,self.update_review.display() if self.update_review else result)
            return
        if kind in joy.JOBS:
            if kind == "joyPlan":
                self.joy_stamp = result.get("stamp")
                self.joy_recorded = bool(result.get("recorded"))
                location = str(joy.RUNTIME)
                watching = location in self.joy_watch.directories()
                if result.get("active") and not watching and joy.RUNTIME.is_dir():
                    self.joy_watch.addPath(location)
                elif watching and not result.get("active"):
                    self.joy_watch.removePath(location)
            self.delivered.emit(kind, result)
            return
        if kind in ("integrity", "removalPlan", "maintenance"):
            if kind == "removalPlan":
                self.review = result if result.get("token") else None
            else:
                self.repair_tag = result["tag"] if result.get("repairable") else None
            if result.get("removed"):
                self.removed = True
                self.active = False
                for timer in (self.periodic, self.settle, self.watcher, self.browser_settle):
                    timer.stop()
            elif kind == "maintenance":
                self.sync_installation(force=True)
            self.delivered.emit(kind, result)
            return
        if self.removed or "maintenance" in self.jobs:
            return
        if kind == "shortcutPreview":
            self.shortcut_review = result if result.get("token") else None
            self.delivered.emit(kind, result)
            return
        if kind == "shortcutDecision":
            if result.get("migrated") or result.get("error"):
                self.scan()
            self.delivered.emit(kind, result)
            return
        if kind == "fileRules":
            if not result.get("error") and result.get("action") != "list":
                self.scan()
            self.delivered.emit(kind, result)
            return
        if kind == "connection":
            # Never write an entered host or raw probe failure to the journal.
            self.delivered.emit(kind, result)
            return
        if kind == "browsers":
            if result and "rows" in result:
                self.browsers.update(result["rows"], time.monotonic())
                self.show_browsers()
                pending = any(row["escaped"] and not row["warning"] for row in self.browsers.rows.values())
                if self.browser_repeat or pending:
                    self.browser_repeat = False
                    if not self.browser_settle.isActive():
                        self.browser_settle.start(1500)
            else:
                self.emit("browsers", rows=[], unavailable=True)
            return
        if kind == "meter" and not self.active:
            self.meter.close()
            return
        if result is None:
            return
        if kind in ("release", "periodic", "download", "signature", "install"):
            self.sync_installation()
        if kind in ("release", "periodic") and not result.get("error"):
            try:
                # The worker may have finished just before an external install.
                result = updates.for_installation(VERSION, result)
            except ValueError as exc:
                result = {"error": str(exc)}
        if kind == "download" and (not self.release or not self.release["newer"]):
            return
        if kind == "signature" and (not self.release or not self.release.get("canVerify")):
            return
        if result.get("error"):
            if result.get("proofError") and self.release and kind in ("signature", "download", "install"):
                self.release = None
                self.emit("release", proofError=result["error"])
                return
            if kind in ("apply", "configure", "install"):
                self.refresh_library()
            if kind not in ("meter", "watch", "release", "periodic", "download", "signature"):
                self.library.event(result["error"])
            if kind not in ("meter", "periodic", "release", "download", "signature"):
                self.message(result["error"], True)
            if kind in ("release", "periodic", "download", "signature", "install"):
                self.release = None
                self.emit("release", error=result["error"])
            return
        if kind in ("release", "periodic"):
            self.release = result
        elif kind == "install":
            self.release = None
            self.imported = None
            self.emit("install")
            self.library.event(result["message"])
            self.restartRequested.emit(result["tag"], result["proof"])
            return
        if kind == "torrentCheck":
            self.message(result["message"])
            return
        if kind in ("apply", "configure"):
            self.imported = None
            self.scan()
            self.refresh()
            self.library.event(result["message"])
            self.message(result["message"])
            if kind == "apply" and "draft" in result:
                self.emit("draft", **result["draft"])
        if kind == "tray":
            self.notify.emit(
                self.caption(result["state"])
                + "\nNoVPN — "
                + (result["direct"] or self.caption("нет данных"))
                + self.caption("\nСистема — ")
                + (result["regular"] or self.caption("нет данных"))
            )
            self.emit("network", **result)
            return
        if (kind in ("periodic", "release") and result.get("newer") and result["tag"] != self.notified
                and (result.get("available") or result.get("archive"))):
            self.notified = result["tag"]
            self.notify.emit(self.caption("Доступно обновление NoVPN ") + self.notified)
        if kind == "meter":
            if not self.session_meter and self.browsers.traffic(result):
                self.show_browsers()
            for row in result.get("launches", []):
                game = self.rules.entries.get(row["appid"], {})
                row["title"] = game.get("title") or (
                    "Steam " + row["appid"] if row["appid"] else "Неизвестный запуск"
                )
                row["icon"] = game.get("icon", "")
            for row in result["items"]:
                game = self.rules.entries.get(row["appid"])
                if game:
                    row["title"] = game["title"]
        self.delivered.emit("release" if kind == "periodic" else kind, result)

    def refresh(self):
        self.work("network", diag.diagnostics)
        self.work("settings", network_settings)

    def schedule_watch(self, *_):
        if self.removed or "maintenance" in self.jobs:
            return
        paths = [game_state.RUNTIME / f"steam-{os.getuid()}{suffix}" for suffix in (".tsv", "")]

        def stamp(p):
            try:
                return p.stat().st_mtime_ns
            except OSError:
                return 0

        current = tuple(map(stamp, paths))
        if current != self.game_stamp:
            self.game_stamp = current
            if not self.settle.isActive():
                self.settle.start()

    def watch_games(self):
        if self.portable or self.removed or "maintenance" in self.jobs:
            return
        if not self.changes.directories() and game_state.RUNTIME.is_dir():
            self.changes.addPath(str(game_state.RUNTIME))
        if not self.library.preferences().get("notifications", True):
            self.starting.clear()
            self.warnings.clear()
            self.recent_launch_notices.clear()
            return
        self.warnings, messages = game_alerts(
            self.rules.entries, self.warnings, self.starting, self.recent_launch_notices
        )
        for msg in messages:
            self.library.event(msg)
            self.notify.emit(self.caption(msg))
            self.message(msg, True)

    def sync_update_timer(self):
        # Only the installed manager performs automatic update checks.
        enabled = (joy.INSTALLED and not self.portable and not self.removed
                   and self.library.preferences().get("updates", False))
        if enabled and not self.periodic.isActive():
            self.periodic.start()
            QTimer.singleShot(0, self.check_periodic)
        elif not enabled:
            self.periodic.stop()

    def check_periodic(self):
        if not self.periodic.isActive() or self.removed or "maintenance" in self.jobs:
            return
        if self.library.preferences().get("updates", False) and not self.update_busy():
            self.work("periodic", lambda: updates.check(VERSION))

    def browser_changed(self, *_):
        if self.removed or "maintenance" in self.jobs:
            return
        # A burst of helpers at launch requires only two settling samples.
        self.browser_repeat = True
        if not self.browser_settle.isActive():
            self.browser_settle.start(900)

    def check_browsers(self):
        if self.removed or "maintenance" in self.jobs:
            return
        if "browsers" in self.jobs:
            self.browser_repeat = True
            return
        try:
            if not self.browser_dir.is_absolute():
                return
            if not self.browser_dir.exists():
                self.browser_dir.mkdir(mode=0o700, exist_ok=True)
            details = self.browser_dir.lstat()
            if self.browser_dir.is_symlink() or details.st_uid != os.getuid() or details.st_mode & 0o077:
                self.emit("browsers", rows=[], unavailable=True)
                return
            if not self.portable and str(self.browser_dir) not in self.browser_events.directories():
                self.browser_events.addPath(str(self.browser_dir))
            if not any(self.browser_dir.iterdir()):
                self.browser_repeat = False
                self.browsers.update([], time.monotonic())
                self.show_browsers()
                return
        except OSError:
            self.emit("browsers", rows=[], unavailable=True)
            return
        known = tuple(self.browsers.versions)
        self.work("browsers", lambda: browser_sample(CORE, known))

    def show_browsers(self):
        self.emit("browsers", rows=list(self.browsers.rows.values()), unavailable=False)
        if not self.portable and self.browsers.rows and self.library.preferences().get("browserAlerts", True):
            for msg in self.browsers.messages():
                self.library.event(msg)
                self.notify.emit(self.caption(msg))

    def update_busy(self):
        return not self.jobs.isdisjoint(
            {"install", "updatePlan", "release", "periodic", "download", "signature"}
        )

    def apply(self, changes):
        if not os.access(NOVPN, os.X_OK):
            raise ValueError("Установите NoVPN перед изменением правил.")
        if any(k.endswith(".desktop") and v == 2 for k, v in changes.items()) and not available_network():
            raise ValueError("Для выбора DNS нужно обновить системные службы NoVPN.")
        if 3 in changes.values() and not self.rules.native:
            check_torrent()
        if any(k.isdecimal() and v for k, v in changes.items()) and not os.access(STEAM, os.X_OK):
            raise ValueError("Не найден системный скрипт запуска Steam.")
        imported = self.imported

        def backup(actual, tx):
            if imported:
                tx.get(self.library.profiles)
            self.library.backup(actual, recover=bool(imported))
            if imported:
                tx.after[self.library.profiles] = pack(imported["profiles"])

        self.rules.apply(changes, backup)
        if any(k.endswith(".desktop") for k in changes):
            refresh_menus(self.rules.local)
        if imported:
            return dict(
                message="Правила и профили восстановлены. Проверьте сетевые параметры в разделе «Настройки».",
                draft=imported["network"],
            )
        if 3 in changes.values():
            return dict(
                message="Сохранено. Полностью закройте торрент-клиент, включая трей, и запустите заново."
            )
        if any(k.isdecimal() for k in changes):
            if (Path("/run/novpn") / f"apps-{os.getuid()}.sock").is_socket():
                try:
                    if joy.preference()["enabled"]:
                        report = joy.call("steam-sync")
                        if report.get("available"):
                            status = report.get("state")
                            if status == "on":
                                return dict(message="Правила сохранены. Полностью закройте Steam и откройте его обычным способом.")
                            if status == "dns-down":
                                return dict(message="Правила сохранены. DNS Steam недоступен. Проверьте разделение до запуска игры.")
                            if status in {"waiting", "degraded"}:
                                return dict(message="Правила сохранены. Дождитесь восстановления сети перед запуском Steam.")
                            return dict(message="Правила сохранены. Проверьте состояние разделения Steam.")
                except (ValueError, OSError):
                    return dict(message="Правила сохранены. Перед запуском игры проверьте разделение Steam в разделе «Дополнительно».")
            return dict(message="Готово. Перезапустите Steam через NoVPN, затем откройте игру.")
        return dict(message="Готово. Полностью закройте и заново запустите изменённые приложения.")

    def restore(self, key):
        if key:
            path = next((p for p in self.library.files() if p.name == key), None)
            if not path:
                raise ValueError("Копия не найдена.")
        else:
            name, _ = QFileDialog.getOpenFileName(
                None, self.caption("Открыть копию NoVPN"), str(Path.home()), "NoVPN (*.json)"
            )
            if not name:
                return
            path = Path(name)
        data = load_backup(path)
        changes, skipped = difference(self.rules.entries, data["rules"])
        self.imported = data
        self.emit("stage", changes=changes, skipped=skipped, restore=True, name="Восстановление копии")

    def meter_job(self):
        with self.meter_lock:
            if not self.active:
                self.meter.close()
                return
            single = self.session_meter
            if single != self.last_meter:
                self.meter.close()
                self.last_meter = single
            data = self.meter.poll_session(joy.UNIT + ".service") if single else self.meter.poll()
            if not self.active or single != self.session_meter:
                self.meter.close()
                return
            return data

    @Slot(str, "QVariantMap")
    def request(self, kind, args):
        try:
            self.handle(kind, args)
        except Exception as exc:
            self.message(str(exc), True)

    def handle(self, kind, args):
        if self.removed or "maintenance" in self.jobs:
            if kind == "exit" and self.removed:
                self.exitApproved.emit()
            return
        if kind in ("shortcutPreview", "shortcutDecision"):
            if not self.rules.native or updates.installed() != VERSION or self.portable:
                self.emit(kind, error="Откройте установленный менеджер NoVPN.")
                return
            if not self.jobs.isdisjoint({"install", "apply", "configure", "fileRules",
                                        "shortcutPreview", "shortcutDecision"}):
                self.emit(kind, error="Дождитесь окончания предыдущей операции.")
                return
            previous, self.shortcut_review = self.shortcut_review, None
            if kind == "shortcutPreview":
                self.work(kind, lambda: self.rules.review_shortcuts(args.get("automatic") is True))
            elif previous and args.get("token") == previous["token"] and type(args.get("restore")) is bool:
                self.work(kind, lambda: self.rules.answer_shortcuts(previous, args["restore"]))
            else:
                self.emit(kind, error="Проверьте список ярлыков заново.")
            return
        if kind == "pickFile":
            path, _ = QFileDialog.getOpenFileName(None, self.caption("Выберите исполняемый файл"), str(Path.home()))
            if path:
                self.emit("pickedFile", path=path)
            return
        if kind == "fileRules":
            action, path = args.get("action"), args.get("path", "")
            self.work(kind, lambda: self.rules.file_rules(action, path, executable_rules))
            return
        if kind in joy.JOBS:
            self.joy_task(kind, args)
            return
        if kind == "cancelUpdatePlan":
            self.update_review = None
            return
        if kind in ("apply", "configure", "install", "updatePlan", "repairFiles", "removeSystem") and (
                self.jobs.intersection({"joyCheck", "joyStart", "joySet", "joyDownloads", "joyForget"}) or joy.RUNTIME.is_dir()):
            raise ValueError("Дождитесь окончания проверки или завершите сеанс Steam через меню «Выход».")
        if kind in ("integrity", "removalPlan", "repairFiles", "removeSystem"):
            if self.update_busy() or self.jobs.intersection(
                    {"install", "apply", "configure", "connection", "compare", "integrity", "removalPlan"}):
                raise ValueError("Дождитесь окончания других операций.")
            if kind == "integrity":
                self.repair_tag = None
                self.work(kind, lambda: integrity.check(INSTALLER, PIN))
            elif kind == "removalPlan":
                self.review = None
                self.work(kind, lambda: maintenance.preview(self.rules, args.get("purge")))
            elif kind == "repairFiles":
                tag, self.repair_tag = self.repair_tag, None
                if not tag or tag != args.get("tag"):
                    raise ValueError("Сначала проверьте целостность установленной версии.")
                self.work("maintenance", lambda: maintenance.repair(tag, INSTALLER, PIN))
            else:
                review, self.review = self.review, None
                if not review or review["token"] != args.get("token"):
                    raise ValueError("Сначала проверьте список удаления.")
                # Validate the word in the active UI language. The maintenance
                # worker independently requires its original confirmation token.
                confirmation = args.get("confirmation")
                if review["purge"]:
                    if confirmation != self.caption("УДАЛИТЬ"):
                        raise ValueError("Удаление не подтверждено.")
                    confirmation = "УДАЛИТЬ"
                script = resource("uninstall.sh")
                self.work("maintenance", lambda: maintenance.remove(
                    self.rules, script, review, confirmation))
        elif kind == "scan":
            if not self.jobs.intersection({"install", "apply", "configure"}):
                self.scan()
            self.refresh()
        elif kind == "refresh":
            self.refresh()
        elif kind == "advanced":
            self.work(kind, lambda: dict(rows=diag.extra_checks()))
        elif kind == "route":
            self.work(kind, lambda: dict(result=diag.inspect_route(args["target"])))
        elif kind == "connection":
            if self.jobs.intersection({"connection", "install", "configure", "apply", "maintenance", "joyDownloads", "joyForget"}):
                return
            try:
                request = diag.connection_args(self.rules.entries, args)
            except ValueError as exc:
                self.emit(kind, error=str(exc))
                return
            cancel = self.connection_cancel = threading.Event()
            self.work(kind, lambda: diag.connection(request, cancel, connection_binary()))
        elif kind == "stopConnection":
            self.connection_cancel.set()
        elif kind == "compare":
            if self.jobs.intersection({"install", "joyDownloads"}):
                return
            self.work(kind, lambda: diag.compare(args["action"], args["target"]))
        elif kind == "meter":
            single = args.get("session") is True
            if args["active"] and not single and (not self.active or self.session_meter):
                self.check_browsers()
            self.session_meter = single
            self.active = args["active"]
            self.work(kind, self.meter_job)
        elif kind == "browsers":
            self.check_browsers()
        elif kind == "journal":
            self.work(kind, lambda: dict(rows=diag.journal(), events=self.library.events()))
        elif kind == "release":
            if not self.update_busy():
                self.work(kind, lambda: updates.check(VERSION))
        elif kind == "preference":
            if args["key"] == "closeOnUpdate":
                if type(args["value"]) is not bool or "install" in self.jobs:
                    raise ValueError("Дождитесь окончания обновления.")
                self.update_review = None
            self.library.preferences_set(args["key"], args["value"])
            if args["key"] == "language":
                self.translator.set_language(args["value"])
                self.languageChanged.emit()
            if args["key"] == "updates":
                self.sync_update_timer()
            self.emit("prefs", prefs=self.library.preferences())
        elif kind == "hide":
            self.hideWindow.emit()
        elif kind == "exit":
            if self.jobs.intersection({"apply", "configure", "install"}):
                self.message("Дождитесь сохранения изменений.", True)
            else:
                self.exitApproved.emit()
        elif kind == "cancel":
            self.imported = None
        elif self.jobs.intersection({"apply", "configure", "install"}):
            raise ValueError("Дождитесь сохранения изменений.")
        elif kind == "happImport":
            self.work(kind, import_happ)
        elif kind == "torrentCheck":
            self.work(kind, self.rules.check_torrent_bindings if self.rules.online else check_torrent)
        elif kind == "group":
            choices, skipped = category_choices(self.rules.entries, args["key"], args["mode"])
            if args["mode"] == 3 and not self.rules.online and (problem := strict_support()):
                raise ValueError(problem)
            self.emit("group", choices=choices, skipped=skipped)
        elif kind == "apply":
            self.work(kind, lambda: self.apply(args["changes"]))
        elif kind == "configure":

            def configure_system():
                self.library.backup(self.rules.entries)
                return apply_network(args)

            self.work(kind, configure_system)
        elif kind == "profile":
            presets = self.library.presets(self.rules.entries)
            name = args["name"]
            profile = presets[name]
            changes, skipped = difference(self.rules.entries, profile)
            self.imported = None
            label = self.english_profile_title(name, presets) if self.english else name
            self.emit("stage", name=label, changes=changes, skipped=skipped, restore=False)
        elif kind == "save":
            self.library.save(args["name"], self.rules.entries, args["changes"])
            self.refresh_library()
            self.message("Профиль сохранён.")
        elif kind == "remove":
            self.library.remove(args["name"], self.rules.entries)
            self.refresh_library()
            self.message("Профиль удалён. Создана резервная копия.")
        elif kind == "export":
            path, _ = QFileDialog.getSaveFileName(
                None,
                self.caption("Сохранить копию NoVPN"),
                str(Path.home() / "Documents" / "NoVPN.json"),
                "NoVPN (*.json)",
            )
            if path:
                dest = Path(path)
                if dest.suffix.lower() != ".json":
                    raise ValueError("Выберите имя с расширением .json.")
                self.library.backup(self.rules.entries, dest)
                self.message("Копия сохранена в " + str(dest))
        elif kind == "restore":
            self.restore(args.get("key", ""))
        elif kind in ("install", "updatePlan", "download", "signature"):
            if kind in ("install","updatePlan") and self.jobs.intersection({"integrity", "connection", "compare", "removalPlan"}):
                raise ValueError("Дождитесь окончания проверки.")
            if self.update_busy():
                return
            self.sync_installation()
            release = self.release
            local = kind in ("install","updatePlan") and args.get("local") is True
            if not local and kind != "signature" and release and not release["newer"]:
                return
            if not local and (not release or release["tag"] != args.get("tag")
                              or release["revision"] != args.get("revision")):
                raise ValueError("Состав выпуска изменился. Повторите проверку.")
            if kind == "signature":
                def check_signature():
                    updates.checked_installer(VERSION, release, check_only=True)
                    return {"tag": release["tag"], "revision": release["revision"]}

                self.work(kind, check_signature)
                return
            if kind == "download":
                location = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
                if not location or not Path(location).is_absolute():
                    raise ValueError("Не удалось определить папку загрузок.")

                def download():
                    path = updates.download_archive(VERSION, release, Path(location))
                    return {"path": str(path), "folder": path.parent.as_uri()}

                self.work(kind, download)
                return

            target=(VERSION if local else release["tag"],None if local else release["revision"],updates.installed())
            auto=bool(target[2]) and self.library.preferences().get("closeOnUpdate") is True
            if kind == "updatePlan":
                if not auto:
                    raise ValueError(update_exit.STALE)
                self.update_review=None
                self.work(kind,lambda: {"review":update_exit.Review(target)})
                return
            reviewed,self.update_review=self.update_review,None
            if auto:
                if not reviewed:
                    raise ValueError(update_exit.STALE)
                reviewed.approved(target,args.get("review"))
            elif "review" in args:
                raise ValueError(update_exit.STALE)

            language = "en" if self.english else "ru"

            def update():
                def backup():
                    self.library.backup(self.rules.entries)

                def close():
                    if (self.library.preferences().get("closeOnUpdate") is not True
                            or updates.installed()!=target[2]):
                        raise ValueError(update_exit.STALE)
                    self.delivered.emit("waitingForApps",{})
                    reviewed.close()
                    self.delivered.emit("appsClosed",{})

                options = {"language": language}
                if auto:
                    options["before_replace"] = close
                if local:
                    tag = updates.install_local(INSTALLER, PIN, VERSION, backup,**options)
                else:
                    tag = updates.install_release(VERSION, release, backup,**options)
                # Failure to verify the new window must not be reported
                # as an installation failure or close the working window.
                try:
                    proof = installed_manager_proof(tag)
                except (OSError, ValueError, sp.SubprocessError):
                    proof = None
                return dict(tag=tag, proof=proof, message="Установлена версия " + tag + ".")

            self.work(kind, update)
        else:
            raise ValueError("Неизвестное действие.")

    def shutdown(self):
        self.connection_cancel.set()
        self.active = False
        for timer in (self.periodic, self.settle, self.watcher, self.browser_settle):
            timer.stop()
        self.pool.clear()
        self.pool.waitForDone()
        self.meter.close()


def main(start_joy=False):
    if os.geteuid() == 0:
        sys.exit(DesktopTranslator(resource("en.json"), "system", QLocale.system().name()).caption(
            "Откройте NoVPN от обычного пользователя без sudo."))
    app = QApplication(sys.argv)
    try:
        instance = DesktopInstance(app, portable=start_joy)
        if not instance.acquire():
            return 0
    except OSError as exc:
        caption = DesktopTranslator(resource("en.json"), "system", QLocale.system().name()).caption
        print(f"NoVPN: {caption(str(exc))}", file=sys.stderr)
        return 1
    # Closing a QQuickWindow does not always quit a QApplication with a
    # QMenu in the tray. Both the title bar and the tray use one exit path.
    app.setQuitOnLastWindowClosed(False)
    try:
        return desktop(app, instance, start_joy)
    finally:
        instance.close()


def desktop(app, instance, start_joy=False):
    if not QIcon.themeName():
        QIcon.setThemeSearchPaths(
            [str(Path.home() / ".local/share/icons"), "/usr/local/share/icons", "/usr/share/icons"]
        )
        QIcon.setThemeName("breeze")
        QIcon.setFallbackThemeName("hicolor")
    app.setApplicationName("NoVPN")
    app.setApplicationVersion(VERSION)
    QQuickStyle.setStyle("Basic")
    logo = QPixmap()
    logo.loadFromData(resource("logo.svg"), "SVG")
    app.setWindowIcon(QIcon(logo))
    engine = QQmlApplicationEngine()
    icons = Icons()
    engine.addImageProvider("apps", icons)
    manager = Manager(icons, portable=start_joy)
    tray = QSystemTrayIcon(app.windowIcon(), app)
    context = engine.rootContext()
    context.setContextProperty("backend", manager)
    # The installed manager owns its tray icon. A portable window must not
    # create a second indistinguishable icon or wake the installed manager.
    has_tray = not start_joy and tray.isSystemTrayAvailable()
    resume = None if start_joy else restored_view(sys.argv[1:], has_tray)
    context.setContextProperty("hasTray", has_tray)
    context.setContextProperty("startHidden", bool(resume and resume[1] != "window"))
    engine.loadData(resource("Main.qml"), QUrl("qrc:/Main.qml"))
    if not engine.rootObjects():
        manager.shutdown()
        return 1
    window = engine.rootObjects()[0]
    if start_joy:
        window.setProperty("page", 9)

    def show(*_):
        window.showNormal()
        window.raise_()
        window.requestActivate()

    instance.activated.connect(show)
    leaving = False

    def quit_now():
        nonlocal leaving
        if leaving:
            return
        leaving = True
        tray.hide()
        window.hide()
        # Let the tray menu finish dispatching its click before the event
        # loop stops. exit() cannot trigger a second close confirmation.
        QTimer.singleShot(0, lambda: app.exit(0))

    manager.exitApproved.connect(quit_now)
    app.aboutToQuit.connect(tray.hide)

    def open_page(page):
        window.setProperty("page", page)
        show()

    if has_tray:
        menu = QMenu()
        actions = []

        def action(label, callback=None):
            item = menu.addAction(manager.caption(label))
            if callback is not None:
                item.triggered.connect(callback)
            actions.append((item, label))
            return item

        action("Открыть NoVPN", show)
        action("Проверить маршруты", lambda: manager.work("tray", diag.diagnostics))
        profile_menu = menu.addMenu(manager.caption("Выбрать профиль"))
        network_state = ""

        def update_tooltip(kind, data):
            nonlocal network_state
            if kind == "network":
                network_state = data["state"]
                tray.setToolTip("NoVPN · " + manager.caption(network_state))

        def translate_tray():
            for item, label in actions:
                item.setText(manager.caption(label))
            profile_menu.setTitle(manager.caption("Выбрать профиль"))
            if network_state:
                tray.setToolTip("NoVPN · " + manager.caption(network_state))

        manager.languageChanged.connect(translate_tray)

        def preview_profile(name):
            open_page(5)
            if window.property("busy") or window.property("pending"):
                manager.message("Сначала сохраните или отмените правки.", True)
                return
            if not window.property("installed"):
                manager.message("Установите NoVPN перед применением профиля.", True)
                return
            manager.request("profile", {"name": name})

        def profile_items():
            profile_menu.clear()
            try:
                presets = manager.library.presets(manager.rules.entries)
                for key in presets:
                    name = manager.english_profile_title(key, presets) if manager.english else key
                    profile_menu.addAction(
                        name.replace("&", "&&"), lambda checked=False, n=key: preview_profile(n)
                    )
            except (OSError, ValueError):
                profile_menu.addAction(manager.caption("Восстановить из копии"), lambda: open_page(5))

        profile_menu.aboutToShow.connect(profile_items)
        menu.addSeparator()
        for label, page in [
            ("Приложения", 0),
            ("Игры Steam", 1),
            ("Активность", 2),
            ("Диагностика", 3),
            ("Настройки", 4),
            ("Дополнительно", 10),
            ("Обновления", 7),
        ]:
            action(label, lambda checked=False, n=page: open_page(n))
        menu.addSeparator()

        quit_action = action("Выйти")
        quit_action.setObjectName("trayExit")
        quit_action.triggered.connect(lambda _checked=False: manager.closeRequested.emit())
        tray.setContextMenu(menu)
        tray.setToolTip("NoVPN")
        tray.activated.connect(
            lambda reason: show() if reason == QSystemTrayIcon.ActivationReason.Trigger else None
        )
        manager.hideWindow.connect(window.hide)
        manager.notify.connect(lambda text: tray.showMessage("NoVPN", text))
        manager.delivered.connect(update_tooltip)
        tray.show()
    def restart(tag, proof):
        nonlocal leaving
        if leaving:
            return

        def keep_open(reason):
            manager.refresh_library()
            manager.refresh()
            manager.message("Установлена версия " + tag + ". " + reason, True)

        if window.property("pending") or window.property("dirty"):
            keep_open("Сохраните правки и перезапустите NoVPN из меню.")
            return
        view = "window"
        if not window.isVisible() and has_tray:
            view = "tray"
        elif window.visibility() == QWindow.Visibility.Minimized:
            view = "minimized"
        try:
            args = restart_arguments(tag, proof, window.property("page"), view)
        except (OSError, ValueError):
            keep_open("Не удалось проверить новый менеджер. Проверьте целостность в разделе «Обслуживание».")
            return

        # Use the same user and PID. Release the single-instance lock before
        # exec, or the new process would try to activate its own old window.
        # No shell command, detached launcher, timer or persistent state file.
        leaving = True
        tray.hide()
        window.hide()
        instance.close()
        try:
            os.execv(args[0], args)
        except OSError:
            # exec failed synchronously. The current Qt event loop and all
            # its state are still alive. Do not retry on subsequent scans.
            try:
                owner = instance.acquire()
            except OSError:
                owner = False
            if not owner:
                app.exit(1)
                return
            leaving = False
            if has_tray:
                tray.show()
            if view == "window":
                show()
            elif view == "minimized":
                window.showMinimized()
            keep_open("Автоперезапуск не удался. Перезапустите NoVPN из меню.")

    manager.restartRequested.connect(restart)
    if resume:
        page, view = resume
        window.setProperty("page", page)
        if view == "minimized":
            window.showMinimized()
        manager.message("Менеджер обновлён до " + VERSION + ".")
    try:
        return app.exec()
    finally:
        tray.hide()
        tray.setContextMenu(None)
        manager.shutdown()


if __name__ == "__main__":
    sys.exit(main())
