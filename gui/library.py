"""Rule presets and portable backups. Backups never contain executable shortcuts."""

import datetime as dt
import json
import re
import secrets

from network import NAME, VIRTUAL, domains, happ_domains
from rules import config, editable, read, write
from rules import snapshot as file_snapshot

FORMAT = "NoVPN Desktop 2"
BUILTINS = {"Игровой", "Рабочий"}
FLAGS = ("updates", "notifications", "browserAlerts", "closeOnUpdate")
LANGUAGES = ("system", "ru", "en")
LIMIT = 2 * 1024 * 1024


def title(text):
    if (
        not isinstance(text, str)
        or not text.strip()
        or len(text.strip()) > 48
        or not text.isprintable()
        or text.strip() in BUILTINS
    ):
        raise ValueError("Укажите уникальное название профиля длиной до 48 знаков.")
    return text.strip()


def validate_rules(data):
    if not isinstance(data, dict) or len(data) > 10000:
        raise ValueError("Некорректный список правил.")
    for key, value in data.items():
        if (
            not isinstance(key, str)
            or len(key) > 255
            or not key.isprintable()
            or not (re.fullmatch(r"[0-9]{1,12}", key) or (key.endswith(".desktop") and "/" not in key))
            or type(value) is not int
            or (value not in (1, 2) and not (key.endswith(".desktop") and value == 3))
        ):
            raise ValueError("Недопустимый ключ или режим в файле правил.")
    return data


def validate_profiles(data):
    if not isinstance(data, dict) or len(data) > 50:
        raise ValueError("Допускается до 50 пользовательских профилей.")
    result = {title(k): validate_rules(v) for k, v in data.items()}
    if len(result) != len(data):
        raise ValueError("В копии совпадают имена профилей.")
    return result


def snapshot(entries, changes=None):
    modes = {k: v["mode"] for k, v in entries.items() if editable(v)}
    modes.update(changes or {})
    return validate_rules({k: v for k, v in modes.items() if v})


def difference(entries, desired):
    validate_rules(desired)
    available = {k: row for k, row in entries.items() if editable(row)}
    changes = {
        key: desired.get(key, 0) for key, item in available.items() if item["mode"] != desired.get(key, 0)
    }
    return changes, sorted(set(desired) - set(available))


def network_values():
    cfg = config()
    values = dict(
        auto=cfg.get("AUTO_IFACE", "0" if cfg.get("IFACE") else "1") == "1",
        iface=cfg.get("IFACE", ""),
        domains=cfg.get("VIA_VPN_DOMAINS", ""),
        dnsTls=cfg.get("DNS_TLS", "0") == "1",
        adapterDnsTls=cfg.get("ADAPTER_DNS_TLS", "0") == "1",
    )
    if "HAPP_DNS" in cfg or "HAPP_DIRECT_DNS" in cfg:
        values.update(happDns=cfg.get("HAPP_DNS") == "1",
                      happDirect=happ_domains(cfg.get("HAPP_DIRECT_DNS", "")))
    return values


def pack(data):
    raw = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True).encode()
    if len(raw) > LIMIT:
        raise ValueError("Резервная копия превышает 2 МиБ.")
    return raw, 0o600


def load_backup(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > LIMIT:
        raise ValueError("Укажите обычный файл NoVPN размером до 2 МиБ.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as err:
        raise ValueError("Ошибочный формат файла резервной копии.") from err
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ValueError("Этот файл создан не в NoVPN Desktop 2.")
    validate_rules(data.get("rules"))
    data["profiles"] = validate_profiles(data.get("profiles"))
    net = data.get("network", {})
    if (
        not isinstance(net, dict)
        or type(net.get("auto")) is not bool
        or any(k in net and type(net[k]) is not bool for k in ("dnsTls", "adapterDnsTls", "happDns"))
        or ("happDns" in net) != ("happDirect" in net)
        or ("happDns" in net and "adapterDnsTls" not in net)
        or (net.get("happDns") and not net.get("adapterDnsTls"))
        or not isinstance(net.get("iface"), str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{0,15}", net["iface"])
        or not isinstance(net.get("domains"), str)
        or len(net["domains"]) > 8192
    ):
        raise ValueError("Проверьте сетевые параметры копии.")
    if net["iface"] and (not NAME.fullmatch(net["iface"]) or VIRTUAL.match(net["iface"])):
        raise ValueError("Некорректный адаптер в файле копии.")
    net["domains"] = " ".join(domains(net["domains"]))
    if "happDirect" in net:
        net["happDirect"] = happ_domains(net["happDirect"])
    return data


class Library:
    def __init__(self, base):
        self.base = base
        self.backups = base / "backups"
        self.profiles = base / "profiles.json"
        self.log = base / "events.json"
        self.prefs = base / "preferences.json"

    def preferences(self):
        try:
            values = json.loads(read(self.prefs) or "{}")
            if not isinstance(values, dict):
                return {}
            return {
                k: v
                for k, v in values.items()
                if (k in FLAGS and type(v) is bool)
                or (k == "language" and v in LANGUAGES)
            }
        except (ValueError, RecursionError):
            return {}

    def preferences_set(self, key, value):
        if key in FLAGS:
            value = bool(value)
        elif key != "language" or value not in LANGUAGES:
            raise ValueError("Неизвестный параметр.")
        write(self.prefs, pack({**self.preferences(), key: value}))

    def custom(self):
        if not self.profiles.exists():
            return {}
        try:
            return validate_profiles(json.loads(self.profiles.read_text()))
        except (ValueError, RecursionError) as err:
            raise ValueError(
                "Повреждён profiles.json. Сохраните файл и восстановите его из копии."
            ) from err

    def presets(self, entries):
        # Keep individual game overrides when switching the Steam client to direct.
        gaming = {k: item["mode"] for k, item in entries.items() if k.isdecimal() and item["mode"]}
        gaming["steam.desktop"] = entries.get("steam.desktop", {}).get("mode") or 1
        # A preset for work or games should not silently send a protected
        # torrent back to the system DNS resolver.
        protected = {k: v["mode"] for k, v in entries.items() if v["mode"] == 3}
        return {"Игровой": {**gaming, **protected}, "Рабочий": protected, **self.custom()}

    def save(self, name, entries, changes):
        key = title(name)
        profiles = self.custom()
        if key in profiles:
            raise ValueError("Это имя уже занято. Выберите другое название.")
        profiles[key] = snapshot(entries, changes)
        write(self.profiles, pack(validate_profiles(profiles)))

    def remove(self, name, entries):
        key = title(name)
        profiles = self.custom()
        if key not in profiles:
            raise ValueError("Профиль не найден.")
        self.backup(entries)
        del profiles[key]
        write(self.profiles, pack(profiles))

    def backup(self, entries, path=None, recover=False):
        try:
            profiles = self.custom()
        except ValueError:
            if not recover or path:
                raise
            original = file_snapshot(self.profiles)
            if not original:
                raise
            self.backups.mkdir(parents=True, mode=0o700, exist_ok=True)
            saved = self.backups / ("profiles-broken-" + secrets.token_hex(8) + ".json")
            write(saved, (original[0], 0o600))
            self.event("Повреждённые профили сохранены в " + str(saved))
            profiles = {}
        data = dict(
            format=FORMAT,
            rules=snapshot(entries),
            profiles=profiles,
            network=network_values(),
            saved=dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        )
        if path:
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise ValueError("Выберите обычный файл.")
            write(path, pack(data))
            return
        self.backups.mkdir(parents=True, mode=0o700, exist_ok=True)
        suffix = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f") + "-" + secrets.token_hex(3)
        write(self.backups / ("rules-" + suffix + ".json"), pack(data))
        for old in self.files()[20:]:
            old.unlink(missing_ok=True)

    def files(self):
        return sorted(
            [
                p
                for p in self.backups.glob("rules-*.json")
                if re.fullmatch(r"rules-\d{8}-\d{6}-\d{6}-[a-f0-9]{6}\.json", p.name)
                and p.is_file()
                and not p.is_symlink()
            ],
            reverse=True,
        )

    def listing(self, entries):
        presets = self.presets(entries)
        profiles = []
        for name, rules in presets.items():
            detail = {
                "Игровой": "Steam напрямую, отдельный режим торрентов сохраняется",
                "Рабочий": "Правила снимаются, кроме отдельного режима торрентов",
            }.get(name)
            profiles.append(
                dict(
                    title=name,
                    builtin=name in BUILTINS,
                    detail=detail
                    or f"Приложений: {sum(k.endswith('.desktop') for k in rules)}   ·   Игр: {sum(k.isdecimal() for k in rules)}",
                )
            )
        return profiles, self.available_backups()

    def available_backups(self):
        copies = []
        for path in self.files():
            try:
                data = load_backup(path)
                stamp = dt.datetime.fromisoformat(data["saved"]).strftime("%d.%m.%Y в %H:%M:%S")
                copies.append(
                    dict(
                        key=path.name,
                        title=stamp,
                        detail=f"Правил: {len(data['rules'])}   ·   Профилей: {len(data['profiles'])}",
                    )
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return copies

    def events(self):
        try:
            data = json.loads(read(self.log) or "[]")
            return (
                [
                    item
                    for item in data
                    if isinstance(item, dict)
                    and all(isinstance(item.get(k), str) for k in ("title", "detail"))
                ][:150]
                if isinstance(data, list)
                else []
            )
        except (ValueError, RecursionError):
            return []

    def event(self, text):
        try:
            now = dt.datetime.now().strftime("%d.%m %H:%M:%S")
            write(self.log, pack([dict(title=text[:400], detail=now), *self.events()[:149]]))
        except (ValueError, OSError):
            pass
