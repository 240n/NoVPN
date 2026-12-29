"""Explicit, on-demand maintenance. Only the system step runs as root.

No commands, filenames, shell fragments or rule definitions come from QML.
Home directory work always happens with the current user's own permissions.
"""
import datetime
import fcntl
import hashlib
import os
import re
import secrets
import stat
import subprocess as sp
import tempfile
from pathlib import Path

import integrity
import library
import rules
import updates


def _admin(script, *args):
    procedure = sp.run(
        ["/usr/bin/pkexec", "--disable-internal-agent", "/usr/bin/bash", str(script), *args],
        capture_output=True, stdin=sp.DEVNULL, text=True, errors="replace",
    )
    if procedure.returncode in (126, 127):
        raise ValueError("Операция отменена или права администратора не предоставлены.")
    if procedure.returncode:
        reason = (procedure.stderr or procedure.stdout).strip().splitlines()
        raise ValueError("Системная операция не завершена. " + (reason[-1][:360] if reason else "Проверьте журнал служб."))
    return procedure.stdout


def repair(tag, portable=None, pin=""):
    """Never use the update path or silently upgrade/downgrade during repair."""
    status = integrity.check(portable, pin)
    if status["tag"] != tag or not status["repairable"]:
        raise ValueError("Состояние файлов изменилось или восстановление недоступно. Повторите проверку.")
    (data, sig, _), source = integrity.kit_for(tag, portable, pin)
    with tempfile.TemporaryDirectory(prefix="novpn-repair-") as directory:
        script = Path(directory) / updates.ASSET
        script.write_bytes(data)
        script.chmod(0o500)
        signature = script.with_name(script.name + ".sig")
        signature.write_bytes(sig)
        if status["needsSupport"]:
            dest = script.parent / "support"
            dest.mkdir(mode=0o700)
            for name in updates.SUPPORT:
                (dest / name).write_bytes(updates.support_file(source.parent / "support", name))
        updates.verify_signature(script.read_bytes(), signature, tag)
        _admin(script, "--reinstall", "--repair-same", "--confirmed-state", "installed")
    result = integrity.check(portable, pin)
    if result["tag"] != tag or not result["signed"] or result["rows"]:
        result["error"] = "После восстановления остались замечания. Проверьте результаты."
    else:
        result["message"] = f"Файлы {tag} восстановлены. Повторная проверка пройдена."
    return result


def _directory(folder):
    if not folder.is_absolute() or folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise ValueError("Проверьте каталог. Ссылки не обрабатываются — " + str(folder))


def _records(client):
    return Path(f"/run/user/{os.getuid()}/novpn-browsers")


def _files(folder):
    _directory(folder)
    return list(folder.iterdir()) if folder.exists() else []


def _shortcuts(client):
    """Reuse the normal fingerprint / original-file checks, including autostart-only entries."""
    tx = rules.Changes()
    modes = {}
    for folder in (client.local, client.auto):
        for path in _files(folder):
            if not path.name.endswith(".desktop") or path.is_symlink() or not path.is_file():
                continue
            if mode := rules.entry_mode(integrity.regular(path, library.LIMIT)):
                modes.setdefault(path.name, mode)
    for name in sorted(modes):
        client.shortcut(tx, name, 0)
    # Removal must not install a previously backed-up version of our own bridge.
    # A bridge installed by a third party must never be touched.
    known = {*rules.OLD_BRIDGES, hashlib.sha256(client.bridge).hexdigest()}
    for path in [client.helper, client.helper.with_suffix(".novpn-bak")]:
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= 256 * 1024:
            if hashlib.sha256(tx.get(path)[0]).hexdigest() in known:
                tx.after[path] = None
    return tx, modes


def _steam_dir(client):
    root = client.auto.parent if client.auto.is_absolute() else client.home / ".config"
    if ".." in root.parts:
        raise ValueError("Проверьте путь к настройкам Steam.")
    return root / "novpn-joy"


def _steam_files(client):
    folder = _steam_dir(client)
    if not os.path.lexists(folder):
        return
    _directory(folder)
    meta = folder.lstat()
    if meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("Проверьте права каталога " + str(folder))
    for path in folder.iterdir():
        if path.name != "steam.conf" and not re.fullmatch(r"\.steam-[0-9]+-[0-9]+", path.name):
            continue
        meta = path.lstat()
        if (stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == os.getuid()
                and not meta.st_mode & 0o077 and meta.st_size <= 41_100):
            yield path


def _purge_files(client, archive, tx):
    """Never recurse through the home directory. Unknown files are reported."""
    yield from _steam_files(client)
    for path in (archive.log, archive.profiles, archive.prefs, client.state / "executable-bindings.tsv",
                 client.state / "executable-change.json", client.state / "shortcut-offer"):
        if path.is_file() and not path.is_symlink():
            yield path
    for path in _files(archive.backups):
        if re.fullmatch(r"(rules-\d{8}-\d{6}-\d{6}-[a-f0-9]{6}|profiles-broken-[a-f0-9]{16})\.json", path.name):
            if path.is_file() and not path.is_symlink():
                yield path
    for path in _files(client.state / "shortcuts"):
        if (path not in tx.after and re.fullmatch("[0-9a-f]{64}", path.name)
                and not path.is_symlink() and path.is_file() and path.stat().st_size == 64
                and re.fullmatch(rb"[0-9a-f]{64}", integrity.regular(path, 64))):
            yield path
    for path in _files(client.games):
        if (re.fullmatch("[0-9]{1,12}", path.name) and not path.is_symlink() and path.is_file()
                and path.stat().st_size <= 7 and integrity.regular(path, 7) in (b"direct\n", b"vpn\n")):
            yield path
    for path in _files(_records(client)):
        if (re.fullmatch(r"\d+\.\d+\.[dst]\.(?:novpn-[\w-]+|app-[A-Za-z0-9_.]+-\d+)\.scope", path.name)
                and not path.is_symlink() and path.is_file() and path.stat().st_size == 0):
            yield path


def _identity(path):
    stat_info = path.lstat()
    return (stat_info.st_dev, stat_info.st_ino, stat_info.st_size,
            stat_info.st_mtime_ns, stat_info.st_ctime_ns)


def _plan(client, purge):
    if type(purge) is not bool:
        raise ValueError("Выберите вариант удаления.")
    tag = integrity.installed_tag()
    if not tag:
        raise ValueError("Не удалось определить версию NoVPN. Проверьте установку.")
    for folder in (client.state, client.state / "shortcuts", client.state / "backups",
                   client.helper.parent, client.games.parent, client.games):
        _directory(folder)
    tx, modes = _shortcuts(client)
    archive = library.Library(client.state)
    files = {path: _identity(path) for path in _purge_files(client, archive, tx)} if purge else {}
    # Bind confirmation to the exact reviewed version and affected user files.
    digest = hashlib.sha256(f"{tag}:{purge}".encode())
    for path in sorted(set(tx.before) | set(files)):
        info = _identity(path) if path.exists() else None
        digest.update(repr((str(path), info)).encode())
    summary = dict(tag=tag, purge=purge, token=digest.hexdigest(), count=len(files),
                   shortcuts=sum(p.parent == client.local and p.suffix == ".desktop" for p in tx.after),
                   startup=sum(p.parent == client.auto and p.suffix == ".desktop" for p in tx.after),
                   state=str(client.state), games=str(client.games), backups=str(archive.backups))
    return summary, tx, modes, files


def preview(client, purge):
    return _plan(client, purge)[0]


def _save_rules(client, tx, modes):
    archive = library.Library(client.state)
    # Include hidden applications and rules for missing games in this snapshot.
    entries = {name: {"mode": value} for name, value in modes.items()}
    for path in _files(client.games):
        if (re.fullmatch("[0-9]{1,12}", path.name) and not path.is_symlink() and path.is_file()
                and path.stat().st_size <= 7):
            mode = {b"direct\n": 1, b"vpn\n": 2}.get(integrity.regular(path, 7))
            if mode:
                entries[path.name] = {"mode": mode}
    if not entries:
        return ""
    # No automatic rotation of existing backups during uninstall.
    suffix = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f") + "-" + secrets.token_hex(3)
    path = archive.backups / ("rules-" + suffix + ".json")
    if tx.get(path) is not None:
        raise ValueError("Конфликт имён резервных копий. Повторите попытку.")
    # Do not dereference a replacement link or discard a damaged profile
    # file. The original profiles.json stays in place in keep-data mode.
    try:
        profiles = archive.custom() if not archive.profiles.is_symlink() else {}
    except (ValueError, OSError):
        profiles = {}
    data = dict(format=library.FORMAT, rules=library.snapshot(entries), profiles=profiles,
                network=library.network_values(), saved=datetime.datetime.now().astimezone().isoformat(timespec="seconds"))
    tx.after[path] = library.pack(data)
    return str(path)


def _clean(client, files, tx, lock):
    remaining = set()
    for path, before in files.items():
        try:
            if path not in tx.after:
                _directory(client.state)
                _directory(client.games.parent)
                _directory(path.parent)
                if _identity(path) != before or not stat.S_ISREG(path.lstat().st_mode):
                    raise ValueError
                path.unlink()
        except FileNotFoundError:
            pass
        except (ValueError, OSError):
            remaining.add(str(path))
    try:
        if not client.state.is_symlink() and os.path.samestat((client.state / "rules.lock").lstat(), os.fstat(lock)):
            (client.state / "rules.lock").unlink()
    except OSError:
        remaining.add(str(client.state / "rules.lock"))
    for directory in (client.state / "shortcuts", client.state / "backups", client.state,
                      client.games, client.games.parent, _records(client), _steam_dir(client)):
        try:
            _directory(client.state)
            _directory(client.games.parent)
            _directory(directory)
            directory.rmdir()
        except FileNotFoundError:
            pass
        except (ValueError, OSError):
            remaining.add(str(directory))
    return remaining


def remove(client, script_data, review, confirmation):
    purge = review["purge"]
    if confirmation != ("УДАЛИТЬ" if purge else "keep"):
        raise ValueError("Удаление не подтверждено.")
    _directory(client.state)
    client.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(client.state / "rules.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Проверьте файл блокировки правил.")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current, tx, modes, files = _plan(client, purge)
        if review != current:
            raise ValueError("Состав файлов изменился. Откройте подтверждение заново.")
        backup = "" if purge else _save_rules(client, tx, modes)
        with tempfile.TemporaryDirectory(prefix="novpn-remove-") as directory:
            script = Path(directory) / "uninstall.sh"
            script.write_bytes(script_data)
            script.chmod(0o500)
            tx.commit()
            try:
                output = _admin(script, "--purge" if purge else "--keep", "--expected", review["tag"])
                if "NOVPN_REMOVED" not in output.splitlines():
                    raise ValueError("Удаление системных компонентов не подтверждено.")
            except Exception:
                # Restore exactly what we changed, never overwrite a concurrent edit.
                undo = rules.Changes()
                undo.before = dict(tx.after)
                undo.after = {p: tx.before[p] for p in tx.after}
                undo.commit()
                raise
        remaining = {line[5:] for line in output.splitlines() if line.startswith("LEFT ")}
        if purge:
            remaining.update(_clean(client, files, tx, fd))
        for path in [*(p for p, _ in integrity.layout().values()), integrity.INDEX,
                     integrity.CACHE, integrity.SIGNATURE]:
            if path.exists() or path.is_symlink():
                remaining.add(str(path))
    rules.refresh_menus(client.local)
    return dict(removed=True, purge=purge, backup=backup, remaining=sorted(remaining),
                message="Удаление завершено с замечаниями." if remaining else "NoVPN удалён.")
