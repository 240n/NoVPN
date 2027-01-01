"""Read-only inventory of a NoVPN installation. No execution of installed code.

The release signature covers the installer, including its file inventory.
Never take a list of paths to open from a local JSON file or the GUI.
"""
import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import stat
import tarfile
import tempfile
from pathlib import Path

import network
import updates

LIB = Path("/usr/local/lib/novpn")
STAMP = LIB / "VERSION"
INDEX = LIB / "integrity.json"
CACHE = LIB / updates.ASSET
SIGNATURE = LIB / (updates.ASSET + ".sig")
CONFIG = Path("/etc/novpn.conf")
DNS = Path("/etc/novpn-dns.conf")
USER_MANAGER = "/usr/local/bin/novpn-manager"
MANAGER = "native/novpn-manager"


def extension():
    files = {"native/" + name: (LIB / name, 0o755)
             for name in ("joy-boy", "joy-shell", "joy-dns")}
    for folder, units in (
        ("system", ("apps@.service", "apps@.socket", "split-session@.service", "split-resolver@.service")),
        ("user", ("games.service", "games.path")),
    ):
        for component in units:
            name = "novpn-" + component
            src = "extension/systemd/" + ("" if folder == "system" else "user/") + name
            files[src] = (Path("/etc/systemd") / folder / name, 0o644)
    return files


def layout(extended=True):
    """The build, the installer and the verifier share this exact allow-list."""
    result = {
        "VERSION": (STAMP, 0o644),
        "gui/rules.py": (LIB / "rules.py", 0o644),
        MANAGER: (Path(USER_MANAGER), 0o755),
        "gui/novpn-manager.desktop": (Path("/usr/local/share/applications/novpn-manager.desktop"), 0o644),
        "gui/logo.svg": (Path("/usr/local/share/icons/hicolor/scalable/apps/novpn-manager.svg"), 0o644),
        "networkmanager/50-novpn": (Path("/etc/NetworkManager/dispatcher.d/50-novpn"), 0o755),
    }
    for name in ("novpn", "viavpn", "novpn-desktop"):
        result["bin/" + name] = (Path("/usr/local/bin") / name, 0o755)
    for name in ("novpn-route", "novpn-dns-rules", "novpn-steam-watch", "novpn-steam-shell", "steam-bridge"):
        result["bin/" + name] = (LIB / name, 0o755)
    for name in ("novpn-core", "novpn-steam-rs", "novpn-net-watch", "novpn-first", "novpn-diagnose"):
        result["native/" + name] = (LIB / name, 0o755)
    for folder, units in (
        ("system", (
            "route.service", "dns.service", "mark@.service", "steam@.service", "network.service",
            "domains.service", "maintain.service", "resume.service",
            "traffic@.service", "traffic@.socket", "torrent@.socket", "torrent@.service",
        )),
        ("user", ("anchor.service",)),
    ):
        for unit in units:
            name = f"systemd/{folder}/novpn-{unit}"
            result[name] = (Path("/etc") / name, 0o644)
    for unit in ("novpn.slice", "novpn-systemdns.slice"):
        name = f"systemd/user/{unit}"
        result[name] = (Path("/etc") / name, 0o644)
    if extended:
        result.update(extension())
    return result


def make_index(version, files):
    updates.version(version)
    doc = {"schema": 1, "version": version, "files": {}}
    for path, mode in layout().values():
        block, actual = files[path]
        if mode != actual:
            raise ValueError(f"Неправильные права в сборке — {path}")
        doc["files"][str(path)] = [hashlib.sha256(block).hexdigest(), mode, len(block)]
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def parse_index(block):
    try:
        index = json.loads(block)
        extended = updates.version(index["version"]) >= updates.version("v2.3.2-rc.10")
        expected = {str(path): mode for path, mode in layout(extended).values()}
        if type(index["schema"]) is not int or index["schema"] != 1 or set(index["files"]) != set(expected):
            raise ValueError
        for path, mode in expected.items():
            checksum, rights, length = index["files"][path]
            if (not re.fullmatch("[a-f0-9]{64}", checksum) or type(rights) is not int or rights != mode
                    or type(length) is not int or not 0 < length <= updates.MAX_SIZE):
                raise ValueError
        return index
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ValueError("Повреждён список файлов NoVPN.") from exc


def regular(path, limit, *, owner=None):
    """Bounded, non-blocking read of a regular file. Reject symlinks."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("Необычный тип или размер файла — " + path.name)
        if owner is not None and (st.st_uid != owner or st.st_mode & 0o022):
            raise ValueError("Проверьте владельца и права — " + path.name)
        data = stream.read(limit + 1)
        if st.st_size != len(data):
            raise ValueError("Содержимое файла изменилось во время проверки.")
        return data


# Only an older, same-version recovery kit needs its original private gh files.
# Never look up or run gh. The current installer retires its own copies on upgrade.
LEGACY_SUPPORT = {
    "gh": (41455472, "e47ae82bafcf83567321b1793421c82c2ec1fb7b8ef339aba3774cbe5492c2b3"),
    "GitHub-CLI-LICENSE.txt": (1068, "6da4adc42392c8485e40b4251c7e332fc3352df1947c9ffade71dd60b14a7a4f"),
}


def legacy_support_file(package, name):
    directory = package.parent / "support"
    size, digest = LEGACY_SUPPORT[name]
    if directory.is_symlink():
        raise ValueError("Недопустимая папка support.")
    data = regular(directory / name, size)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Неверная контрольная сумма файла старого комплекта.")
    return data


def installed_tag():
    try:
        version = regular(STAMP, 64, owner=0).decode().strip()
        updates.version(version)
        return version
    except (ValueError, OSError):
        # If VERSION was accidentally removed, use the independent inventory.
        try:
            return parse_index(regular(INDEX, 65536, owner=0))["version"]
        except (ValueError, OSError):
            return ""


def verified_kit(path, version, pin=""):
    """Read the exact signed bytes, authenticate before parsing the tarball."""
    updates.version(version)
    block = regular(path, updates.MAX_SIZE)
    if pin and hashlib.sha256(block).hexdigest() != pin:
        raise updates.SignatureError("Установщик отличается от комплекта переносного менеджера.")
    header = block[:4096]
    if not re.search(rb"(?m)^version='" + re.escape(version.encode()) + rb"'$", header):
        raise updates.SignatureError("Для восстановления требуется та же версия NoVPN.")
    sig = regular(path.with_name(path.name + ".sig"), updates.MAX_SIGNATURE)
    with tempfile.TemporaryDirectory(prefix="novpn-proof-") as work:
        snapshot = Path(work) / "kit.sig"
        snapshot.write_bytes(sig)
        updates.verify_signature(block, snapshot, version)
    digest = re.search(rb"(?m)^digest='([0-9a-f]{64})'$", header)
    try:
        encoded = block.split(b"<<'NOVPN_PAYLOAD'\n", 1)[1].split(b"\nNOVPN_PAYLOAD\n", 1)[0]
        archive = base64.b64decode(b"".join(encoded.splitlines()), validate=True)
        if not digest or hashlib.sha256(archive).hexdigest().encode() != digest[1]:
            raise ValueError
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            info = tar.getmember("integrity.json")
            if info.size > 65536 or not info.isfile():
                raise ValueError
            index = tar.extractfile(info).read()
        if parse_index(index)["version"] != version:
            raise ValueError
    except (ValueError, KeyError, IndexError, OSError, tarfile.TarError) as exc:
        raise updates.SignatureError("В комплекте нет проверяемого списка файлов этой версии.") from exc
    return block, sig, index


def fixed_issue(path, expected):
    digest, mode, size = expected
    try:
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode):
            return "Необычный тип файла"
        if meta.st_uid != 0 or stat.S_IMODE(meta.st_mode) != mode:
            return "Изменены владелец или права"
        if meta.st_size != size or hashlib.sha256(regular(path, size, owner=0)).hexdigest() != digest:
            return "Изменён"
    except FileNotFoundError:
        return "Отсутствует"
    except (OSError, ValueError):
        return "Не удалось прочитать"
    return ""


def settings_issues():
    issues = []
    for path in (CONFIG, DNS):
        try:
            data = regular(path, 256 * 1024, owner=0).decode()
            if path == CONFIG:
                network.settings(data)
            else:
                # This checks the NoVPN invariants only. dnsmasq performs
                # its full parser check again during installer preflight.
                lines = [line.split("#", 1)[0].strip() for line in data.splitlines()]
                upstream = False
                for line in lines:
                    if line.startswith("server=") and "@" in line and not line.startswith("server=/"):
                        address, _, interface = line[7:].partition("@")
                        ipaddress.ip_address(address)
                        if not network.NAME.fullmatch(interface) or network.VIRTUAL.match(interface):
                            raise ValueError
                        upstream = True
                    if line.startswith("port=") and line != "port=53":
                        raise ValueError
                if "no-resolv" not in lines or "listen-address=127.0.0.55" not in lines or not upstream:
                    raise ValueError
        except (OSError, ValueError, UnicodeError):
            issues.append(dict(title=str(path), value="Проверьте настройки", detail="Отдельно от файлов версии", ok=False))
    return issues


def kit_for(tag, portable=None, pin=""):
    failures = []
    for path, expected in ((portable, pin), (CACHE, "")):
        if not path or (path == portable and not pin):
            continue
        try:
            return verified_kit(path, tag, expected), path
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as exc:
            failures.append(str(exc))
    raise updates.SignatureError(failures[0] if failures else "Нет подписанного комплекта этой версии.")


def check(portable=None, pin=""):
    tag = installed_tag()
    if not tag:
        raise ValueError("Не удалось определить установленную версию NoVPN. Проверьте VERSION и список файлов.")
    if updates.version(tag) < updates.version("v2.3.0-rc.1"):
        raise ValueError(f"В {tag} ещё нет списка файлов для проверки. Эта функция доступна с NoVPN 2.3.")
    signed = True
    warning = ""
    package = None
    try:
        (installer, signature, raw), package = kit_for(tag, portable, pin)
    except updates.SignatureError as exc:
        signed = False
        warning = str(exc)
        try:
            raw = regular(INDEX, 65536, owner=0)
        except (OSError, ValueError) as missing:
            raise ValueError(f"{warning} Для проверки нужен комплект NoVPN {tag} со списком файлов.") from missing
    index = parse_index(raw)
    if index["version"] != tag:
        raise ValueError("Версия списка файлов отличается от установленной. Восстановление отключено.")
    expected = index["files"].copy()
    def include(path, data):
        expected[str(path)] = [hashlib.sha256(data).hexdigest(), 0o644, len(data)]

    if signed:
        include(INDEX, raw)
        # A portable manager can also repair the local offline recovery kit.
        include(CACHE, installer)
        include(SIGNATURE, signature)
    support = (updates.version(tag) <= updates.version("v2.5.1") and
               ((LIB / "support.installed").exists() or any((LIB / k).is_file() for k in LEGACY_SUPPORT)))
    if support:
        include(LIB / "support.installed", b"1\n")
        for name, (size, digest) in LEGACY_SUPPORT.items():
            expected[str(LIB / name)] = [digest, 0o755 if name == "gh" else 0o644, size]
    errors = []
    for name, meta in sorted(expected.items()):
        if problem := fixed_issue(Path(name), meta):
            errors.append(dict(title=name, value=problem, detail="Файл программы", ok=False))
    needs_support = any(Path(e["title"]).name in LEGACY_SUPPORT for e in errors)
    # A local inventory can report missing legacy files without a verified ZIP.
    available = package is not None
    if needs_support and available:
        try:
            for name in LEGACY_SUPPORT:
                legacy_support_file(package, name)
        except (OSError, ValueError):
            available = False
            warning = "Для восстановления GitHub CLI откройте распакованный ZIP той же версии с папкой support."
    if any(row["value"] == "Необычный тип файла" for row in errors):
        available = False
        warning = "Обнаружена папка или символическая ссылка вместо файла. Проверьте её перед восстановлением."
    settings = settings_issues()
    if not signed:
        warning += (" Файлы сверены по локальному списку. Для восстановления откройте переносной "
                    "менеджер из полного подписанного ZIP этой же версии.")
    return dict(tag=tag, signed=signed, count=len(expected), changed=len(errors), settings=len(settings),
                rows=errors + settings, warning=warning, needsSupport=needs_support,
                repairable=bool(signed and available and errors and not settings))
