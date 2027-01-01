"""User-owned NoVPN rules. Nothing here runs a .desktop command or sources config."""

import argparse
import configparser
import fcntl
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess as sp
import sys
import tempfile
from pathlib import Path

NOVPN = "/usr/local/bin/novpn"
INSTALLED_VERSION = Path("/usr/local/lib/novpn/VERSION")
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
    if action not in ("list", "direct", "via", "strict", "routed", "remove"):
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
        if not sep or mode not in ("direct", "via", "strict", "routed") or not target.startswith("/"):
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

    def validate(self):
        for path, value in self.before.items():
            if snapshot(path) != value:
                raise ValueError(f"Файл изменился. Обновите список — {path.name}")

    def commit(self):
        changed = []
        try:
            self.validate()
            for path, value in self.after.items():
                if path in self.before and snapshot(path) != self.before[path]:
                    raise ValueError(f"Файл изменился. Обновите список — {path.name}")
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
    parts = command.split(None, 1)
    if parts and parts[0] in ("novpn", NOVPN):
        if len(parts) != 2:
            return ""
        command = parts[1]
        parts = command.split(None, 1)
        if parts and parts[0] in ("--dns=system", "--torrent"):
            return parts[1] if len(parts) == 2 else ""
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
        if not editable(row) or (mode == 3 and not row["strict"]):
            skipped.append(key)
        else:
            choices[key] = mode
    return choices, skipped


def editable(row):
    return row.get("backend") not in ("manual", "conflict", "offline")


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
        if not command:
            raise ValueError("Исходная команда запуска неизвестна. Ярлык сохранён.")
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
            englishTitle=fields.get("Name[en]") or fields.get("Name") or fields.get("Name[ru]") or path.stem,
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


# This adapter uses the existing desktop editor's lock, original-file checks
# and rollback. Routing, executable discovery, matching and batch validation
# live in novpn-core. A source tree or a portable archive never migrates HOME.
def installed_editor():
    return (Path(__file__).absolute() == Path("/usr/local/lib/novpn/rules.py") or
            Path(__file__).absolute().parent == Path("/usr/local/bin/novpn-manager"))


def route_call(action, data=b""):
    if action not in ("desktop-plan", "restore-match", "list", "batch", "verify"):
        raise ValueError("Неизвестная команда.")
    try:
        proc = sp.run([NOVPN, "--apps", action], input=data, capture_output=True, timeout=12)
    except (OSError, sp.TimeoutExpired) as exc:
        raise ValueError("Служба правил недоступна. Ярлыки не изменены.") from exc
    if proc.returncode:
        raise ValueError(proc.stderr.decode("utf-8", "replace").strip()[-320:] or "Правило не подтверждено.")
    return proc.stdout.decode("utf-8")


def desktop_dir(home, config):
    # user-dirs.dirs is data. Do not source it, run expansions or follow
    # a user-provided directory outside HOME when looking for desktop copies.
    path = home / "Desktop"
    setting = re.search(r'(?m)^XDG_DESKTOP_DIR="([^"\n]+)"$', read(config / "user-dirs.dirs"))
    if setting:
        raw = setting[1]
        path = home / raw[6:] if raw.startswith("$HOME/") else Path(raw)
    if (path == home or not path.is_absolute() or ".." in path.parts or
            not path.is_relative_to(home) or path.resolve() != path or not path.is_dir()):
        return None
    return path


def require_key(key):
    return key.endswith(".desktop") and Path(key).name == key and not re.search(r"[\x00-\x1f\x7f]", key)


def proof(original, copy):
    if not original or not copy or max(len(original), len(copy)) > 2 * 1024 * 1024:
        return 0
    return int(route_call("restore-match", len(original).to_bytes(4, "big") + original + copy))


def route_table(rows):
    table = {}
    for row in rows.splitlines():
        mode, sep, path = row.partition("\t")
        if not sep or mode not in ("direct", "via", "strict", "routed") or not path.startswith("/") or path in table:
            raise ValueError("Ошибка чтения активных правил.")
        table[path] = mode
    return table


def binding_rows(data):
    if not data:
        return []
    if len(data) > 512 * 1024:
        raise ValueError("Файл привязок слишком большой.")
    rows = data.decode("utf-8").splitlines()
    for row in rows:
        f = row.split("\t")
        if len(f) != 4 or f[0] != "B" or not require_key(f[1]) or f[2] not in ("1", "3") or not f[3].startswith("/"):
            raise ValueError("Повреждён список привязок NoVPN. Проверьте раздел «По файлу».")
    return rows


def encoded(rows):
    return "".join(row + "\n" for row in rows).encode("utf-8")


class RouteSession:
    def __init__(self, client, *, verify=False):
        self.client = client
        self.bindings = client.state / "executable-bindings.tsv"
        self.intent = client.state / "executable-change.json"
        self.desktop = desktop_dir(client.home, client.auto.parent)
        self.live = route_table(route_call("verify" if verify else "list"))
        self._reset_plan()

    def _reset_plan(self):
        # A single session previews the current state before planning an edit.
        # Never carry rows, backups or operations across those two plans.
        self.files = {}
        self.skipped = []
        self.moves = {}
        self.rows = []
        self.patch = []
        self.legacy_strict = False
        self.pending = None

    @staticmethod
    def matches(live, batch, column):
        return all(live.get(path, "-") == (old, new)[column] for old, new, path in batch)

    def recover(self, saved):
        # A terminated editor may have lost the reply to its one batch.
        # A preview must not modify even the ownership ledger. Reconcile
        # it only when the user confirms a new operation under rules.lock.
        if not self.intent.exists():
            return saved
        try:
            if self.intent.is_symlink() or self.intent.stat().st_size > 2 * 1024 * 1024:
                raise ValueError
            self.pending = snapshot(self.intent)
            job = json.loads(self.pending[0])
            if (saved[0] if saved else b"") not in (encoded(job["before"]), encoded(job["after"])):
                raise ValueError
            for column, slot in ((1, "after"), (0, "before")):
                if self.matches(self.live, job["patch"], column):
                    data = encoded(job[slot])
                    binding_rows(data)
                    return (data, 0o600) if data else None
        except (OSError, TypeError, KeyError, ValueError):
            pass
        raise ValueError("Предыдущее изменение прервано. Проверьте доступность службы и правила по файлу.")

    def candidate(self, key, physical, migrate):
        client = self.client
        local = client.local / key
        system = next((p / key for p in client.system if (p / key).is_file()), None)
        source = local if local.is_file() else system
        if not source:
            raise ValueError("Нет исходного ярлыка.")
        copies = Changes()
        if migrate:
            # A new rule may need no file write. Still bind it to the
            # command the user selected and to the absence of an override.
            value = copies.get(local) or copies.get(source.resolve(strict=True))
            if not value:
                raise ValueError("Исходный ярлык исчез.")
            raw = value[0].decode("utf-8")
        else:
            raw = read(source)
        old = physical
        # The legacy format may omit X-Novpn on a separately copied desktop
        # launcher, or contain just Exec=novpn. Only a proven original can
        # replace these. Never reconstruct parameters from the file name.
        if migrate:
            for path in (local, client.auto / key, self.desktop / key if self.desktop else None):
                if not path or not path.is_file() or path.is_symlink():
                    if path and path.is_symlink() and path in (local, client.auto / key):
                        raise ValueError("Нестандартный ярлык.")
                    continue
                value = copies.get(path)
                if not value:
                    raise ValueError("Ярлык исчез во время проверки.")
                text = value[0].decode("utf-8")
                tagged = MARK in text.splitlines()
                bare = re.search(r"(?m)^Exec[ \t]*=[ \t]*(?:/usr/local/bin/)?novpn(?:[ \t]|\r?$)", text)
                if not tagged and not bare:
                    continue
                if path == local and not tagged and not system and not (local.parent / (key+".novpn-bak")).exists():
                    raise ValueError("Нет оригинала.")
                backup = path.with_name(path.name + ".novpn-bak")
                original = copies.get(backup)
                sources = [original] if original else []
                if path != local:
                    prior = copies.get(local.with_name(key+".novpn-bak"))
                    if prior:
                        sources.append(prior)
                    if local.is_file() and MARK not in read(local).splitlines():
                        sources.append(copies.get(local))
                if system and not original:
                    sources.append(copies.get(system.resolve(strict=True)))
                proofs = [(match, src) for src in sources if src and (match := proof(src[0],value[0]))]
                if not proofs or len({(n, src[0]) for n, src in proofs}) != 1:
                    if path.parent == self.desktop and not tagged:
                        self.skipped.append(key)
                        continue
                    raise ValueError("Оригинал ярлыка не подтверждён.")
                n, src = proofs[0]
                if old and n != old:
                    raise ValueError("Разные маршруты в ярлыках.")
                old = n
                if path == local:
                    raw = src[0].decode("utf-8")
                if original:
                    copies.after[path] = original
                    copies.after[backup] = None
                elif path == local and tagged:
                    copies.after[path] = None
                else:
                    copies.after[path] = (src[0], value[1])
                if path == local:
                    record = client.state / "shortcuts" / hashlib.sha256(key.encode()).hexdigest()
                    stamp = copies.get(record)
                    if stamp and stamp == (hashlib.sha256(value[0]).hexdigest().encode(), 0o600):
                        copies.after[record] = None
                if path != local:
                    # Include only matching application commands in a migration.
                    # Rust rejects actions that route a different executable.
                    raw += "\n" + src[0].decode("utf-8")
            self.files[key] = copies
        commands = [original_command(v.strip()) for v in re.findall(r"(?m)^Exec[ \t]*=[ \t]*(.+)$",raw)]
        if any(re.search(r"[\x00-\x1f\x7f]", s) for s in commands):
            commands = []
        return old, commands

    def plan(self, apps, choices, tx, automatic=False, steam_policy=None):
        self._reset_plan()
        state = self.recover(tx.get(self.bindings) if tx else snapshot(self.bindings))
        self.previous = binding_rows(state[0] if state else b"")
        if steam_policy is None:
            steam_policy = self.client.needs_game_bridge({})
        raw = self.previous + ["L\t"+mode+"\t"+path for path,mode in self.live.items()]
        for key, app in apps.items():
            if not require_key(key):
                if key in choices:
                    raise ValueError("Некорректный файл приложения.")
                continue
            request = "M" if automatic else str(choices.get(key,"-"))
            kind = "vpn" if app["category"]=="vpn" else "strict" if app.get("strict") else "ok"
            old = app["mode"]
            try:
                old, commands = self.candidate(key, old, request!="-")
                if key == "steam.desktop" and steam_policy:
                    kind = "steam-policy"
            except (ValueError,OSError) as exc:
                if key in choices:
                    raise ValueError(f"{key} — не удалось проверить оригинал. {exc}") from exc
                if old: self.skipped.append(key)
                kind, commands = "blocked", []
            raw.append("\t".join(["A",key,str(old),request,kind,*commands]))
        out = route_call("desktop-plan",encoded(raw))
        for row in out.splitlines():
            f = row.split("\t")
            if f[0]=="B":
                self.rows.append(row)
            elif f[0]=="P" and len(f)==4:
                self.patch.append(f[1:])
            elif f[0]=="R" and len(f)==6 and f[1] in apps:
                _,key,n,backend,action,reason = f
                app = apps[key]
                app.update(mode=int(n),backend=backend,routeReason=reason)
                if key in choices and backend == "file" and action == "keep":
                    for path, value in self.files[key].before.items():
                        if tx.get(path) != value:
                            raise ValueError("Команда запуска изменилась во время проверки.")
                if action=="restore":
                    self.moves[key]=self.files[key]
                elif action=="shortcut":
                    self.client.shortcut(tx,key,int(n))
                    self.legacy_strict |= n == "3"
                elif automatic and backend in ("shortcut","conflict"):
                    self.skipped.append(key)
            else:
                raise ValueError("Некорректный ответ NoVPN.")
        if self.legacy_strict:
            check_torrent()
        if tx is None:
            if self.patch or self.moves:
                raise ValueError("Ошибка чтения маршрутов.")
            return
        for changes in self.moves.values():
            for path,value in changes.before.items():
                if tx.get(path)!=value:
                    raise ValueError("Ярлык изменился во время проверки.")
            tx.after.update(changes.after)
        if sorted(self.rows)!=sorted(self.previous):
            tx.after[self.bindings]=(encoded(self.rows),0o600) if self.rows else None

    def commit(self, tx):
        if self.pending is not None:
            tx.validate()
            if self.pending != snapshot(self.intent):
                raise ValueError("Состояние восстановления изменилось. Обновите список.")
            data = encoded(self.previous)
            value = (data, 0o600) if data else None
            write(self.bindings, value)
            tx.before[self.bindings] = value
            self.intent.unlink()
        if not self.patch:
            tx.commit()
            return
        if not self.matches(self.live,self.patch,0):
            raise ValueError("Правила изменились. Обновите список.")
        tx.validate()
        job = dict(before=self.previous,after=self.rows,patch=self.patch)
        write(self.intent,(json.dumps(job,ensure_ascii=False).encode(),0o600))
        try:
            got = route_table(route_call("batch",encoded("\t".join(p) for p in self.patch)))
            if not self.matches(got,self.patch,1):
                raise ValueError("Ядро не подтвердило новые правила.")
            tx.commit()
        except Exception as exc:
            try:
                current = route_table(route_call("list"))
                if not self.matches(current,self.patch,0):
                    if not self.matches(current,self.patch,1):
                        raise ValueError
                    rollback = encoded("\t".join((b,a,p)) for a,b,p in self.patch if a!=b)
                    current = route_table(route_call("batch",rollback))
                    if not self.matches(current,self.patch,0):
                        raise ValueError
                self.intent.unlink()
            except (OSError,ValueError):
                raise ValueError("Состояние правил не подтверждено. Изменение будет проверено при следующем запуске.") from exc
            raise
        self.intent.unlink(missing_ok=True)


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
        self.native = installed_editor()
        self.route_warning = ""
        self.online = False
        self.offered = self.state / "shortcut-offer"

    def needs_game_bridge(self, choices):
        """Per-game exceptions in legacy Steam require its launch shell."""
        cfg = config()
        if cfg.get("STEAM_GAMES") == "0" or cfg.get("STEAM_VIA_VPN", "").strip():
            return True
        if any(key.isdecimal() and value == 2 for key, value in choices.items()):
            return True
        return any(p.name.isdecimal() and p.name not in choices and read(p).strip() == "vpn"
                   for p in self.games.glob("*"))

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

    def _session(self):
        if not self.native:
            return None
        try:
            return RouteSession(self)
        except (ValueError, OSError) as exc:
            self.route_warning = str(exc)
            return None

    def file_rules(self, action, path, run=executable_rules):
        """A launch script and its real program are one application rule."""
        if not self.native:
            return run(action, path)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.state / "rules.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            store = self.state / "executable-bindings.tsv"
            saved = snapshot(store)
            rows = binding_rows(saved[0] if saved else b"")
            groups = {f[3]: f[1] for f in (r.split("\t") for r in rows)}
            if action != "list":
                if not isinstance(path, str) or not path.startswith("/"):
                    raise ValueError("Укажите полный путь к исполняемому файлу.")
                owner = groups.get(path) or groups.get(str(Path(path).resolve()))
                if owner and self.entries.get(owner, {}).get("backend") == "file":
                    raise ValueError("Измените маршрут во вкладке «Приложения». Он связан с несколькими способами запуска.")
                if (self.state / "executable-change.json").exists():
                    raise ValueError("Сначала завершите восстановление правил.")
            out = run(action, path)
            if action != "list" and owner:
                # The menu was removed or the rule was independently edited.
                # Leave the remaining exact paths as standalone manual rules.
                remaining = [row for row in rows if row.split("\t")[1] != owner]
                write(store, (encoded(remaining), 0o600) if remaining else None)
            for row in out["rows"]:
                app = self.entries.get(groups.get(row["path"]), {})
                if app.get("backend") == "file":
                    row["application"] = app["title"]
            return out

    def _view(self, apps, session):
        if session:
            session.plan(apps, {}, None)
            return
        if not self.native:
            return
        for row in apps.values():
            row.update(backend="shortcut" if row["mode"] else "system", routeReason="offline")
        previous = snapshot(self.state / "executable-bindings.tsv")
        for line in binding_rows(previous[0] if previous else b""):
            key = line.split("\t")[1]
            if key in apps:
                apps[key].update(backend="offline", routeReason="offline")

    def review_shortcuts(self, automatic=False):
        return self._transfer(preview=True, automatic=automatic)

    def check_torrent_bindings(self):
        """Check the active file policies, not an unrelated legacy launch."""
        session = RouteSession(self, verify=True)
        apps = {row["key"]: row for row in self.applications()}
        session.plan(apps, {}, None)
        for key, row in self.entries.items():
            if row.get("mode") != 3 or row.get("backend") not in ("file", "manual"):
                continue
            found = apps.get(key, {})
            if (found.get("mode") != 3 or found.get("backend") != row["backend"] or
                    found.get("routeReason") in ("changed", "unsupported", "modified")):
                raise ValueError("Активное правило торрент-клиента изменилось. Обновите список.")
        count = sum(mode == "strict" for mode in session.live.values())
        if not count:
            return check_torrent()
        message = (f"Строгих правил по файлу — {count}. "
                   "Проверены привязка к адаптеру и фильтры DNS в ядре.")
        if any(row["mode"] == 3 and row["backend"] == "shortcut" for row in apps.values()):
            message += " " + check_torrent()["message"]
        return dict(message=message)

    def answer_shortcuts(self, review, restore):
        if not self.native or not review.get("token") or type(restore) is not bool:
            raise ValueError("Сначала проверьте список ярлыков.")
        if restore:
            return self._transfer(expected=review)
        # Declining works even if the network or routing service went away.
        if review["automatic"]:
            write(self.offered, ((review["edition"] + "\n").encode(), 0o600))
        return dict(declined=True)

    def migrate(self):
        """Only for an explicit CLI request (novpn-desktop restore-shortcuts)."""
        return self._transfer()

    def _transfer(self, *, preview=False, automatic=False, expected=None):
        if not self.native:
            return dict(migrated=0, skipped=0)
        edition = read(INSTALLED_VERSION).strip()
        if automatic and (not edition or read(self.offered).strip() == edition):
            return {}
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.state / "rules.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            session = RouteSession(self)
            apps = {row["key"]: row for row in self.applications()}
            tx = Changes()
            session.plan(apps, {}, tx, automatic=True)
            tx.validate()
            report = dict(migrated=len(session.moves), skipped=len(set(session.skipped)))
            if preview or expected is not None:
                # Bind confirmation to the exact affected files, original bytes,
                # permissions, target rules and current installation. No executable
                # paths or file contents are sent to the window or kept in a log.
                digest = hashlib.sha256()
                for part in (edition, session.pending, session.patch, session.rows, sorted(session.moves),
                             sorted(tx.before.items()), sorted(tx.after.items())):
                    digest.update(repr(part).encode("utf-8", "surrogateescape") + b"\0")
                if preview:
                    if not session.moves:
                        return report
                    names = [apps[k]["title"] or k for k in sorted(session.moves)]
                    return dict(**report, names=names, token=digest.hexdigest(), edition=edition,
                                automatic=automatic,
                                files=sum(p.suffix == ".desktop" for p in tx.after))
                if expected["token"] != digest.hexdigest() or not session.moves:
                    raise ValueError("Список ярлыков или правил изменился. Проверьте его заново.")
                if expected["automatic"] and read(self.offered).strip() == edition:
                    raise ValueError("Предложение уже обработано. Ярлыки не изменены.")
                tx.get(self.offered)
                tx.after[self.offered] = ((edition + "\n").encode(), 0o600)
            session.commit(tx)
        if session.moves:
            refresh_menus(self.local)
        return report

    def scan(self):
        # Opening the window, listing rules and previewing a category are
        # read-only. Restoration requires a separate affirmative decision.
        self.route_warning = ""
        apps = {row["key"]: row for row in self.applications()}
        session = self._session()
        self.online = session is not None
        try:
            self._view(apps,session)
        except (ValueError,OSError) as exc:
            self.online = False
            self.route_warning = str(exc)
            for entry in apps.values():
                entry.update(backend="conflict",routeReason="offline")
        self.entries = {**apps, **{e["key"]: e for e in self.steam()}}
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
        apps = {row["key"]: row for row in self.applications()}
        session = self._session()
        view = {key:row.copy() for key,row in apps.items()}
        self._view(view,session)
        actual = {**view, **{e["key"]:e for e in self.steam()}}
        tx = Changes()
        routes = {}
        legacy_strict = False
        for key, mode in choices.items():
            if key not in actual or actual[key] != self.entries.get(key):
                raise ValueError("Список изменился. Обновите его и повторите выбор.")
            if key.endswith(".desktop") and type(mode) is int and mode in (0, 1, 2, 3):
                if not editable(actual[key]):
                    raise ValueError("Правило не подтверждено или задано отдельно. Проверьте раздел «По файлу».")
                if mode == 3 and not actual[key]["strict"]:
                    raise ValueError("Нет отдельного режима для этого клиента.")
                if mode and actual[key]["category"] == "vpn":
                    raise ValueError("VPN-клиент должен использовать системный маршрут.")
                if session:
                    routes[key] = mode
                else:
                    self.shortcut(tx, key, mode)
                    legacy_strict |= mode == 3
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
        if session and any(k.isdecimal() for k in choices):
            steam = view.get("steam.desktop", {})
            if steam.get("mode") == 1 and editable(steam):
                routes.setdefault("steam.desktop", 1)
        if session and routes:
            session.plan(apps, routes, tx, steam_policy=self.needs_game_bridge(choices))
        if legacy_strict and self.native:
            check_torrent()
        if before_commit:
            before_commit(actual, tx)
        if session and routes:
            session.commit(tx)
        else:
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


def after_install(version):
    """Unprivileged installer front end. A headless install defers to the manager."""
    if not os.getuid() or not installed_editor() or read(INSTALLED_VERSION).strip() != version:
        return
    title = "NoVPN " + version
    # The post-install helper also runs on systems without Qt or the desktop
    # catalog. Match the installer's locale without importing the manager.
    locale = next((os.environ[k] for k in ("NOVPN_UI_LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG")
                   if os.getenv(k)), "C")
    english = locale.lower().split("_")[0].split(".")[0] not in ("ru", "c", "posix")
    yes, no = ("Restore", "Keep as is") if english else ("Восстановить", "Оставить как есть")
    gui = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    if gui and os.access("/usr/bin/kdialog", os.X_OK):
        question = ["/usr/bin/kdialog", "--title", title, "--yes-label", yes,
                    "--no-label", no, "--yesno"]
        notice = ["/usr/bin/kdialog", "--title", title, "--msgbox"]
    elif gui and os.access("/usr/bin/zenity", os.X_OK):
        question = ["/usr/bin/zenity", "--title", title, "--question", "--no-markup",
                    "--ok-label", yes, "--cancel-label", no, "--text"]
        notice = ["/usr/bin/zenity", "--title", title, "--info", "--no-markup", "--text"]
    elif sys.stdin.isatty():
        question, notice = None, None
    else:
        return
    c = Rules(b"")
    review = c.review_shortcuts(automatic=True)
    if not review.get("token"):
        return
    names = [re.sub(r"[\x00-\x1f\x7f<>&]", " ", v)[:64] for v in review["names"]]
    summary = ", ".join(names[:6]) + (" и другие" if len(names) > 6 else "")
    skipped = (f"Останутся без изменений из-за несовместимости или правок — {review['skipped']}.\n"
               if review.get("skipped") else "")
    text = ("Восстановить исходные ярлыки?\n\n"
            f"Приложения ({len(names)}) — {summary}.\n"
            f"Ярлыков и записей автозапуска — {review['files']}.\n{skipped}\n"
            "NoVPN перенесёт правила на исполняемые файлы и вернёт исходные команды запуска. "
            "Выбранные маршруты сохранятся. Можно сделать это позже в «Приложения → По файлу».")
    if english:
        summary = ", ".join(names[:6]) + (" and others" if len(names) > 6 else "")
        skipped = (f"Incompatible or edited entries to keep unchanged: {review['skipped']}.\n"
                   if review.get("skipped") else "")
        text = ("Restore original shortcuts?\n\n"
                f"Applications ({len(names)}) — {summary}.\n"
                f"Shortcuts and startup entries: {review['files']}.\n{skipped}\n"
                "NoVPN will move rules to executables and restore the original launch commands. "
                "Your routes will stay the same. You can also do this later in Applications → By executable.")
    if question:
        answer = sp.run([*question, text], check=False).returncode
        if answer not in (0, 1):
            return
        approved = answer == 0
    else:
        try:
            prompt = "\nRestore? [y/N] " if english else "\nВосстановить? [д/Н] "
            approved = input(text + prompt).strip().lower() in ("да", "д", "y", "yes")
        except EOFError:
            return
    try:
        result = c.answer_shortcuts(review, approved)
    except (OSError, ValueError) as exc:
        message = f"Check rules in the manager. {exc}" if english else f"Проверьте правила в менеджере. {exc}"
    else:
        if not approved:
            return
        message = (f"Перенесено приложений — {result['migrated']}. "
                   "Новые правила действуют после перезапуска приложений.")
        if english:
            message = f"Apps migrated: {result['migrated']}. Restart the apps to use the new rules."
    if notice:
        sp.run([*notice, message], check=False)
    else:
        print(message)


def desktop_cli():
    parser = argparse.ArgumentParser(prog="novpn-desktop", description="Правила приложений NoVPN")
    parser.add_argument("action", choices=["list", "add", "remove", "categories", "category", "restore-shortcuts"])
    parser.add_argument("name", nargs="?")
    parser.add_argument("--dns", choices=["direct", "system"], default="direct")
    parser.add_argument("--mode", choices=["system", "direct", "system-dns", "torrent"])
    parser.add_argument("--apply", action="store_true", help="сохранить правила для категории")
    args = parser.parse_args()
    client = Rules(b"")
    if args.action == "restore-shortcuts":
        print("Перенесено приложений: {migrated}. Пропущено: {skipped}.".format(**client.migrate()))
        return
    marked = sorted(
        path
        for directory in [client.local, client.auto]
        for path in directory.glob("*.desktop")
        if path.is_file() and MARK in read(path).splitlines()
    )
    if args.action == "list":
        if client.native:
            for row in client.scan():
                if row.get("backend") in ("file","manual","offline","conflict"):
                    print(row["key"],row["backend"],row["mode"],sep="\t")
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
        if value == 3 and not client.native:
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
            if client.native:
                for row in client.scan():
                    if row.get("backend")=="file":
                        entries[row["key"]]=row["title"]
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
    if client.native:
        client.scan()
        if name in client.entries and (not outside or outside.resolve() in {
                (d/name).resolve() for d in [client.local,*client.system]}):
            mode = (2 if args.dns=="system" else 1) if args.action=="add" else 0
            client.apply({name:mode})
            refresh_menus(client.local)
            print(f"{name} · Сохранено. Перезапустите приложение.")
            return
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
        elif len(sys.argv) == 3 and sys.argv[1] == "--after-install":
            after_install(sys.argv[2])
        else:
            desktop_cli()
    except (ValueError, OSError) as exc:
        sys.exit("novpn-desktop: " + str(exc))
