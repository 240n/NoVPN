"""User-owned NoVPN rules. Nothing here runs a .desktop command or sources config."""

import argparse
import configparser
import fcntl
import hashlib
import os
import re
import shlex
import stat
import subprocess as sp
import sys
import tempfile
from pathlib import Path

NOVPN = "/usr/local/bin/novpn"
MARK = "X-Novpn=true"
OLD_BRIDGES = {
    "3b34b2b9536a2f566352f85b262a43594498a34d526e915fc48a204033ec6cf0",
    "36410fb73ac050b7203a318ad8d65e00262cb1e586ecb5557627bc380185c395",
    "2c8e147b82c8ec53998449c7f415d31e204e674b3064cd730cc8e7f8e0524fc4",
    "844fd869b717d6b5fe8d198c6605264630df5e178b8da24e9f9c9aaaf501ec69",
}


def executable_rules_available():
    return Path(f"/run/novpn/apps-{os.getuid()}.sock").is_socket()


def executable_rules(action, path=""):
    """UI adapter only. The Rust client validates paths and talks to systemd."""
    if not executable_rules_available():
        raise ValueError("Правила по файлу недоступны в этом сеансе.")
    if action not in ("list", "direct", "via", "strict", "remove"):
        raise ValueError("Неизвестный режим приложения.")
    command = [NOVPN, "--apps", action]
    if action != "list":
        if not isinstance(path, str) or not path.startswith("/") or any(ord(c) < 32 for c in path):
            raise ValueError("Укажите полный путь к исполняемому файлу.")
        command.append(path)
    result = sp.run(command, capture_output=True, text=True, timeout=7, stdin=sp.DEVNULL)
    if result.returncode:
        raise ValueError(result.stderr.strip()[:300] or "Не удалось изменить правило.")
    rows = []
    for line in result.stdout.splitlines():
        mode, sep, target = line.partition("\t")
        if not sep or mode not in ("direct", "via", "strict") or not target.startswith("/"):
            raise ValueError("Проверьте версию системной части NoVPN.")
        rows.append(dict(mode=mode, path=target, name=Path(target).name))
    return dict(rows=rows, action=action)


def read(path):
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def config():
    values = dict(
        re.findall(
            r"""(?m)^\s*(?:export[ \t]+)?NOVPN_(\w+)=["']?([\w. :/-]*)""", read(Path("/etc/novpn.conf"))
        )
    )
    current = read(Path("/run/novpn/iface")).strip()
    if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", current):
        values["IFACE"] = current
    return values


def snapshot(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f"Необычный тип файла. Проверьте {path}")
    if path.exists():
        return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
    return None


def write(path, value):
    if value is None:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    data, mode = value
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            tmp.chmod(mode)
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


class Changes:
    def __init__(self):
        self.before = {}
        self.after = {}

    def get(self, path):
        if path not in self.before:
            self.before[path] = snapshot(path)
        return self.before[path]

    def commit(self):
        changed = []
        try:
            for path, value in self.before.items():
                if snapshot(path) != value:
                    raise ValueError(f"Файл изменился. Обновите список — {path.name}")
            for path, value in self.after.items():
                write(path, value)
                changed.append(path)
        except Exception:
            for path in reversed(changed):
                write(path, self.before[path])
            raise


# Keys are stable across languages and profile exports. Desktop-file tokens
# alone are insufficient: VPNs and torrent clients often both say "Network".
CATEGORIES = {
    "torrents": "Торренты",
    "vpn": "VPN",
    "games": "Игры",
    "ai": "ИИ и модели",
    "browsers": "Браузеры",
    "chat": "Общение",
    "downloads": "Загрузки",
    "media": "Аудио и видео",
    "graphics": "Графика",
    "office": "Документы",
    "development": "Разработка",
    "network": "Сеть",
    "tools": "Утилиты",
    "other": "Прочее",
}
TORRENT_CLIENTS = {
    "qbittorrent",
    "qbittorrent-nox",
    "transmission-qt",
    "transmission-gtk",
    "ktorrent",
    "hydralauncher",
    "hydra-launcher",
    "hydra-neo",
}
HYDRA_IMAGE = re.compile(r"hydra(?:-?launcher|-neo)?(?:[-_][0-9][a-z0-9._-]*)?\.appimage")
STRICT = Path("/usr/local/lib/novpn/torrent.py")


def strict_support():
    if not (STRICT.with_name("novpn-core").is_file() or STRICT.is_file()):
        return "Обновите службы до NoVPN 2.1, чтобы использовать отдельный DNS для торрентов."
    if not os.access("/usr/bin/bwrap", os.X_OK):
        return "Для отдельного DNS нужен пакет bubblewrap."
    if config().get("BPF", "1") != "1":
        return "Для привязки к адаптеру включите NOVPN_BPF=1 и перезапустите службы."
    if not Path(f"/run/novpn/torrent-{os.getuid()}.sock").is_socket():
        return "Сокет службы торрентов недоступен. Проверьте службы NoVPN."
    return ""


def check_torrent():
    if problem := strict_support():
        raise ValueError(problem)
    # This runs the actual launch path in a temporary scope without a client.
    # It opens empty sockets to verify their bindings, never contacts a tracker.
    try:
        test = sp.run(
            [NOVPN, "--torrent", "--check"],
            timeout=18,
            stdin=sp.DEVNULL,
            capture_output=True,
            text=True,
            env={**os.environ, "NOVPN_SILENT": "1"},
        )
    except sp.TimeoutExpired as exc:
        raise ValueError("Служба торрентов не ответила. Правила не изменены.") from exc
    if test.returncode or not test.stdout.strip():
        reason = test.stderr.strip()[-260:] or "Проверьте службу торрентов и поддержку bubblewrap."
        raise ValueError("Проверка привязки не пройдена. " + reason)
    return dict(message=test.stdout.strip()[-250:])


def original_command(command):
    if command.startswith(NOVPN + " "):
        command = command[len(NOVPN) + 1 :]
        for prefix in ("--dns=system ", "--torrent "):
            if command.startswith(prefix):
                return command[len(prefix) :]
    return command


def program_path(command):
    try:
        args = shlex.split(original_command(command.strip()))
    except ValueError:
        args = []
    return Path(args[0].lower() if args else "")


def torrent_client(program, fields):
    if program.name in TORRENT_CLIENTS or HYDRA_IMAGE.fullmatch(program.name):
        return True
    # The unrelated CLI /usr/bin/hydra also exists. Require launcher metadata or its install path.
    return program.name == "hydra" and (
        program.parent.name in {"hydra", "hydra-neo", "hydra launcher"}
        or fields.get("Name", "").casefold() == "hydra launcher"
        or "game" in fields.get("Categories", "").lower().split(";")
        or "x-scheme-handler/hydralauncher" in fields.get("MimeType", "").lower().split(";")
    )


def category(path, fields):
    program = program_path(fields.get("Exec", ""))
    exe = program.name
    names = " ".join((path.stem, exe, fields.get("Name", ""))).casefold()
    compact = re.sub(r"[^a-z0-9]", "", names)
    types = set(fields.get("MimeType", "").lower().split(";"))
    tokens = set(fields.get("Categories", "").lower().split(";"))
    if "vpn" in compact or any(
        n in compact
        for n in (
            "singbox",
            "clashverge",
            "hiddify",
            "tailscale",
            "wireguard",
            "nekoray",
            "v2rayn",
            "nekobox",
        )
    ):
        return "vpn"
    if (
        torrent_client(program, fields)
        or types & {"application/x-bittorrent", "x-scheme-handler/magnet", "x-scheme-handler/hydralauncher"}
        or fields.get("Name", "").casefold() == "hydra launcher"
        or any(
            n in compact
            for n in (
                "qbittorrent",
                "ktorrent",
                "transmissionqt",
                "transmissiongtk",
                "delugegtk",
                "bittorrent",
            )
        )
    ):
        return "torrents"
    if any(
        n in compact for n in ("pinokio", "ollama", "lmstudio", "comfyui", "openwebui", "janai", "gpt4all")
    ):
        return "ai"
    if (
        exe in {"steam", "steam-native", "steam-runtime", "steam.sh", "lutris", "heroic", "bottles"}
        or "game" in tokens
    ):
        return "games"
    for values, group in [
        ({"webbrowser"}, "browsers"),
        (
            {
                "email",
                "instantmessaging",
                "chat",
                "ircclient",
                "videoconference",
                "telephony",
                "telephonytools",
            },
            "chat",
        ),
        ({"filetransfer", "p2p"}, "downloads"),
        ({"audiovideo", "video", "audio", "player"}, "media"),
        ({"graphics", "photography"}, "graphics"),
        ({"office", "education", "sciences", "science", "viewer"}, "office"),
        ({"development", "ide", "debugger"}, "development"),
        ({"network", "remoteaccess", "webdevelopment"}, "network"),
        ({"utility", "system", "settings", "security", "filesystem"}, "tools"),
    ]:
        if tokens & values:
            return group
    return "other"


def supported_torrent(text, fields=None):
    if fields is None:
        parser = configparser.ConfigParser(interpolation=None, strict=False, delimiters=("=",))
        parser.read_string(text)
        fields = parser["Desktop Entry"]
    commands = re.findall(r"(?m)^Exec[ \t]*=[ \t]*(.+)$", text)
    return bool(commands) and all(torrent_client(program_path(cmd), fields) for cmd in commands)


def category_choices(entries, name, mode):
    if name not in CATEGORIES or type(mode) is not int or mode not in (0, 1, 2, 3):
        raise ValueError("Укажите категорию и режим.")
    if name == "vpn" and mode:
        raise ValueError("Для VPN-клиентов оставьте системный маршрут.")
    if (mode == 3 and name != "torrents") or (name == "torrents" and mode not in (0, 3)):
        raise ValueError("Для торрентов выберите отдельный DNS или системный режим.")
    choices = {}
    skipped = []
    for key, row in entries.items():
        if row.get("category") != name:
            continue
        if mode == 3 and not row["strict"]:
            skipped.append(key)
        else:
            choices[key] = mode
    return choices, skipped


def patched(data, mode=1):
    text = data.decode("utf-8").replace("\r\n", "\n")
    # Match the CLI format, including desktop actions.
    if not re.search(r"(?m)^\[Desktop Entry\][ \t]*$", text) or not re.search(r"(?m)^Exec[ \t]*=.+", text):
        raise ValueError("У ярлыка нет стандартного поля Exec.")
    text = re.sub(r"(?m)^DBusActivatable[ \t]*=.*\n?", "", text)
    if mode == 3 and not supported_torrent(text):
        raise ValueError(
            "Отдельный режим доступен для нативных qBittorrent, Transmission, KTorrent и Hydra Launcher."
        )
    prefix = NOVPN + {1: " ", 2: " --dns=system ", 3: " --torrent "}[mode]

    def wrap(match):
        command = original_command(match[1].strip())
        return "Exec=" + prefix + command

    text = re.sub(r"(?m)^Exec[ \t]*=[ \t]*(.+)$", wrap, text)
    return re.sub(r"(?m)^\[Desktop Entry\][ \t]*$", "[Desktop Entry]\n" + MARK, text, count=1).encode()


def entry_mode(data):
    if MARK.encode() not in data.splitlines():
        return 0
    if ("Exec=" + NOVPN + " --torrent ").encode() in data:
        return 3
    return 2 if ("Exec=" + NOVPN + " --dns=system ").encode() in data else 1


def desktop_entry(path, include_hidden=False):
    parser = configparser.ConfigParser(interpolation=None, strict=False, delimiters=("=",))
    parser.optionxform = str
    try:
        raw = read(path)
        parser.read_string(raw)
        fields = parser["Desktop Entry"]
        direct = fields.get("X-Novpn") == "true"
        if not direct and (
            fields.get("Type") != "Application"
            or not fields.get("Exec")
            or (not include_hidden and any(fields.get(k) == "true" for k in ("Hidden", "NoDisplay")))
        ):
            return
        group = category(path, fields)
        return dict(
            category=group,
            categoryTitle=CATEGORIES[group],
            strict=group == "torrents" and supported_torrent(raw, fields),
            title=fields.get("Name[ru]") or fields.get("Name") or path.stem,
            icon=fields.get("Icon", ""),
            mode=entry_mode(raw.encode("utf-8")) if direct else 0,
        )
    except (KeyError, configparser.Error):
        return


def steam_art(cache, appid):
    """Use cached banners from both the old and hashed Steam library layouts."""
    folder = cache / appid
    for pattern in (
        "library_header_russian.*",
        "library_header.*",
        "header.*",
        "library_header_*.*",
        "library_hero.*",
        "library_600x900*.*",
        "library_capsule.*",
    ):
        for prefix in ("*/", ""):
            for path in sorted(folder.glob(prefix + pattern)):
                if path.suffix.casefold() in (".jpg", ".jpeg", ".png", ".webp") and path.is_file():
                    return path.as_uri()
    for tail in ("_header.jpg", "_library_600x900.jpg"):
        path = cache / (appid + tail)
        if path.is_file():
            return path.as_uri()
    return ""


class Rules:
    def __init__(self, bridge):
        self.home = Path.home()
        self.local = Path(os.environ.get("XDG_DATA_HOME") or self.home / ".local/share") / "applications"
        self.auto = Path(os.environ.get("XDG_CONFIG_HOME") or self.home / ".config") / "autostart"
        dirs = (os.environ.get("XDG_DATA_DIRS") or "/usr/local/share:/usr/share").split(":")
        self.system = [Path(d) / "applications" for d in dirs if d.startswith("/")]
        self.state = Path(os.environ.get("XDG_STATE_HOME") or self.home / ".local/state") / "novpn"
        self.games = self.home / ".local/share/novpn/steam"
        self.helper = self.home / ".local/bin/novpn-steam-shell"
        self.bridge = bridge
        self.entries = {}

    def applications(self, include_hidden=False):
        seen = set()
        for folder in [self.local, *self.system]:
            for path in folder.glob("*.desktop"):
                name = path.name
                if name in seen or name == "novpn-manager.desktop" or not path.is_file():
                    continue
                seen.add(name)
                entry = desktop_entry(path, include_hidden)
                if entry:
                    yield dict(key=name, detail=name, **entry)

    def steam(self):
        roots = [self.home / ".local/share/Steam", self.home / ".steam/steam"]
        found = set()
        for root in dict.fromkeys(p.resolve() for p in roots if p.is_dir()):
            library = read(root / "steamapps/libraryfolders.vdf")
            folders = [root] + [Path(p) for p in re.findall(r'"path"\s+"(/[^"]+)"', library)]
            for folder in dict.fromkeys(folders):
                for path in (folder / "steamapps").glob("appmanifest_*.acf"):
                    values = dict(re.findall(r'"(appid|name)"\s+"([^"]+)"', read(path)))
                    key, title = values.get("appid", ""), values.get("name", "")
                    if not re.fullmatch("[0-9]+", key) or key in found or not title:
                        continue
                    if title.startswith(("Steam Linux Runtime", "Steamworks Common", "Proton ", "Proton -")):
                        continue
                    found.add(key)
                    cache = root / "appcache/librarycache"
                    mode = {"direct": 1, "vpn": 2}.get(read(self.games / key).strip(), 0)
                    yield dict(
                        key=key,
                        title=title,
                        detail="AppID " + key,
                        available=True,
                        icon=steam_art(cache, key),
                        mode=mode,
                    )
        for file in self.games.glob("*"):
            if re.fullmatch("[0-9]+", file.name) and file.name not in found:
                yield dict(
                    key=file.name,
                    title="Steam · " + file.name,
                    detail="Игра недоступна",
                    available=False,
                    icon="",
                    mode={"direct": 1, "vpn": 2}.get(read(file).strip(), 0),
                )

    def scan(self):
        self.entries = {e["key"]: e for e in [*self.applications(), *self.steam()]}
        return sorted(self.entries.values(), key=lambda e: (not e["mode"], e["title"].casefold()))

    def shortcut(self, tx, name, mode, outside=None):
        if not name.endswith(".desktop") or Path(name).name != name or name == "novpn-manager.desktop":
            raise ValueError("Укажите имя приложения.")
        local = self.local / name
        system = next((d / name for d in self.system if (d / name).is_file()), None)
        if system and system.is_symlink():
            system = system.resolve(strict=True)
        record = self.state / "shortcuts" / hashlib.sha256(name.encode()).hexdigest()

        def fingerprint(value):
            return hashlib.sha256(value[0]).hexdigest().encode(), 0o600

        for path in (local, self.auto / name):
            current = tx.get(path)
            if path != local and not current:
                continue
            before = entry_mode(current[0]) if current else 0
            if before == mode:
                continue
            backup = path.with_name(name + ".novpn-bak")
            original = tx.get(backup)
            if before:
                generated = not original and path == local
                known = generated and tx.get(record) == fingerprint(current)
                source = original or (tx.get(system) if generated and system else None)
                if not source and (mode or not known):
                    raise ValueError(f"Нет исходного ярлыка {name}. Файл оставлен без изменений.")
                if not known and patched(source[0], before).rstrip(b"\n") != current[0].rstrip(b"\n"):
                    raise ValueError(f"Ярлык {name} изменён после настройки. Сверьте его с оригиналом.")
                if mode:
                    tx.after[path] = patched(source[0], mode), current[1]
                    if generated:
                        tx.after[record] = fingerprint(tx.after[path])
                else:
                    tx.after[path] = original
                    if original:
                        tx.after[backup] = None
                    elif tx.get(record):
                        tx.after[record] = None
                continue
            if original:
                raise ValueError(f"Сохранена старая копия {backup.name}. Проверьте её перед заменой.")
            if current:
                source = current
                tx.after[backup] = current
            elif outside and outside.resolve() != system:
                source = tx.get(outside)
                tx.after[backup] = source
            elif system:
                source = tx.get(system)
            else:
                raise ValueError(f"Ярлык {name} исчез. Обновите список.")
            if not source:
                raise ValueError(f"Не найден файл {name}.")
            tx.after[path] = patched(source[0], mode), current[1] if current else 0o644
            if path == local and backup not in tx.after:
                tx.get(record)
                tx.after[record] = fingerprint(tx.after[path])

    def apply(self, choices, before_commit=None):
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.state / "rules.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self._apply(choices, before_commit)

    def _apply(self, choices, before_commit):
        actual = {row["key"]: row for row in [*self.applications(), *self.steam()]}
        tx = Changes()
        for key, mode in choices.items():
            if key not in actual or actual[key] != self.entries.get(key):
                raise ValueError("Список изменился. Обновите его и повторите выбор.")
            if key.endswith(".desktop") and type(mode) is int and mode in (0, 1, 2, 3):
                if mode == 3 and not actual[key]["strict"]:
                    raise ValueError("Нет отдельного режима для этого клиента.")
                if mode and actual[key]["category"] == "vpn":
                    raise ValueError("VPN-клиент должен использовать системный маршрут.")
                self.shortcut(tx, key, mode)
            elif re.fullmatch("[0-9]+", key) and type(mode) is int and mode in (0, 1, 2):
                path = self.games / key
                found = tx.get(path)
                if found and found[0] not in (b"direct\n", b"vpn\n"):
                    raise ValueError(f"Неизвестный формат файла {key}. Правила не изменены.")
                tx.after[path] = ((b"direct\n" if mode == 1 else b"vpn\n"), 0o600) if mode else None
                if mode:
                    if self.helper not in tx.after:
                        self.prepare_bridge(tx)
            else:
                raise ValueError("Некорректное правило запуска.")
        if before_commit:
            before_commit(actual, tx)
        tx.commit()

    def prepare_bridge(self, tx):
        current = tx.get(self.helper)
        if current and current[0] != self.bridge:
            if hashlib.sha256(current[0]).hexdigest() not in OLD_BRIDGES:
                raise ValueError("Установлен другой обработчик Steam. Он сохранён без изменений.")
            backup = self.helper.with_suffix(".novpn-bak")
            if not tx.get(backup):
                tx.after[backup] = current
        if current != (self.bridge, 0o755):
            tx.after[self.helper] = self.bridge, 0o755

    def install_bridge(self):
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.state / "rules.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            tx = Changes()
            try:
                self.prepare_bridge(tx)
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return False
            tx.commit()
            return True


def refresh_menus(local):
    for args in [("update-desktop-database", "-q", str(local)), ("kbuildsycoca6",)]:
        try:
            sp.run(args, timeout=8, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        except (OSError, sp.SubprocessError):
            pass


def desktop_cli():
    parser = argparse.ArgumentParser(prog="novpn-desktop", description="Настройка ярлыков NoVPN")
    parser.add_argument("action", choices=["list", "add", "remove", "categories", "category"])
    parser.add_argument("name", nargs="?")
    parser.add_argument("--dns", choices=["direct", "system"], default="direct")
    parser.add_argument("--mode", choices=["system", "direct", "system-dns", "torrent"])
    parser.add_argument("--apply", action="store_true", help="сохранить правила для категории")
    args = parser.parse_args()
    client = Rules(b"")
    marked = sorted(
        path
        for directory in [client.local, client.auto]
        for path in directory.glob("*.desktop")
        if path.is_file() and MARK in read(path).splitlines()
    )
    if args.action == "list":
        for path in marked:
            print(path)
        return
    if args.action == "categories":
        entries = list(client.applications())
        for key, title in CATEGORIES.items():
            n = sum(e["category"] == key for e in entries)
            if n:
                print(f"{key:14} {title} · {n}")
        return
    if args.action == "category":
        if args.name not in CATEGORIES or not args.mode:
            parser.error("Укажите категорию и --mode. Узнать названия можно через novpn-desktop categories.")
        client.scan()
        value = {"system": 0, "direct": 1, "system-dns": 2, "torrent": 3}[args.mode]
        choices, skipped = category_choices(client.entries, args.name, value)
        choices = {key: v for key, v in choices.items() if client.entries[key]["mode"] != v}
        for key in skipped:
            print("Пропускаю неподдерживаемый клиент", key)
        if not choices:
            print("Нет изменений.")
            return
        for key in choices:
            print(f"{key} → {args.mode}")
        if not args.apply:
            print("Предпросмотр. Для сохранения повторите команду с --apply.")
            return
        if value == 3:
            check_torrent()
        client.apply(choices)
        refresh_menus(client.local)
        print("Сохранено. Полностью перезапустите выбранные приложения.")
        return
    if args.mode or args.apply:
        parser.error("--mode и --apply используются с командой category.")
    if not args.name:
        parser.error("Укажите приложение или файл .desktop.")
    path = Path(args.name).expanduser().absolute()
    outside = None
    if args.action == "add" and path.is_file():
        name = path.name
        target = desktop_entry(path, True)
        if not target:
            raise ValueError("Укажите корректный ярлык приложения.")
        outside = path
    else:
        query = path.name.lower().removesuffix(".desktop")
        details = {item["key"]: item for item in client.applications(True)}
        entries = {key: item["title"] for key, item in details.items()}
        if args.action == "remove":
            entries = {p.name: entries.get(p.name, p.stem) for p in marked}
        candidates = [key for key in entries if key.lower() == query + ".desktop"]
        if not candidates:
            candidates = [
                key for key, title in entries.items() if query in key.lower() or query in title.lower()
            ]
        if not candidates:
            raise ValueError("Ярлык не найден: " + args.name)
        if len(candidates) != 1:
            raise ValueError("Уточните имя ярлыка: " + ", ".join(candidates[:15]))
        name = candidates[0]
        target = details.get(name)
    if args.action == "add":
        if target and target["category"] == "vpn":
            raise ValueError("VPN-клиент должен использовать системный маршрут.")
        if target and target["category"] == "torrents":
            raise ValueError(
                "Выберите «Только напрямую» в приложении или выполните novpn-desktop category torrents --mode=torrent для предпросмотра."
            )
    client.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (client.state / "rules.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        tx = Changes()
        mode = (2 if args.dns == "system" else 1) if args.action == "add" else 0
        client.shortcut(tx, name, mode, outside)
        tx.commit()
    refresh_menus(client.local)
    print(f"{name} · {'напрямую' if mode else 'как в системе'}. Полностью перезапустите приложение.")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--install-bridge"]:
            Rules(Path(__file__).with_name("steam-bridge").read_bytes()).install_bridge()
        else:
            desktop_cli()
    except (ValueError, OSError) as exc:
        sys.exit("novpn-desktop: " + str(exc))
