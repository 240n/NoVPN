"""Public release client with a pinned NoVPN publisher key."""

import hashlib
import io
import json
import os
import re
import stat
import subprocess as sp
import tempfile
import zipfile
from pathlib import Path

import release_http

REPO = "240n/NoVPN"
REPO_ID = 1505642998
ASSET = "NoVPN-Linux.sh"
SIGNERS = Path("/etc/novpn-release-signers")
# Trust is established by the client, never by a key from the download.
# SHA256:p8VAkuymi1jmoAvuXHWwI47dSLQNM9qxGJ/rWmGXWqg
PUBLISHER = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOK2l4rvlK7E77PW79OgylSicDHQ3JT3P2uiB1mcp3qM"
KEYGEN = "/usr/bin/ssh-keygen"
MAX_SIGNATURE = 65536
INSTALLED = Path("/usr/local/lib/novpn/VERSION")
MAX_SIZE = 32 * 1024 * 1024
TAG = re.compile(r"v(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})(?:-rc\.([1-9][0-9]{0,6}))?")


class SignatureError(ValueError):
    """Publisher or file verification failed, independently of transport."""


def version(tag):
    parts = TAG.fullmatch(tag) if isinstance(tag, str) else None
    if not parts:
        raise ValueError("Некорректный номер версии NoVPN.")
    a, b, c, rc = parts.groups()
    return int(a), int(b), int(c), rc is None, int(rc or 0)


def installed():
    try:
        tag = INSTALLED.read_text().strip()
        version(tag)
        return tag
    except (OSError, ValueError):
        return ""


def checked_core():
    core = installed()
    if not core and (INSTALLED.exists() or INSTALLED.is_symlink()):
        raise ValueError("Установленная версия неизвестна. Проверьте файл VERSION.")
    return core


def for_installation(desktop, release):
    """Revalidate a queued result against the live system, including external installs."""
    core = checked_core()
    newer = version(release["tag"]) > max(version(desktop), version(core or desktop))
    current = core == release["tag"] and version(core) >= version(desktop)
    complete = release.get("complete", release["available"])
    result = dict(release, newer=newer, core=core, canVerify=complete and (newer or current))
    if not newer:
        result.update(archive=None, available=False)
    return result


def check(desktop):
    """Pin the public project identity, release and asset digests without an account."""
    path = f"/repos/{REPO}"
    repo = release_http.metadata(path)
    if (repo.get("id") != REPO_ID or type(repo.get("id")) is not int or
            repo.get("full_name") != REPO or repo.get("private") is not False):
        raise ValueError("Не удалось подтвердить публичный репозиторий NoVPN на GitHub.")
    info = release_http.metadata(path + "/releases/latest")
    if info.get("draft") is not False or info.get("prerelease") is not False:
        raise ValueError("Последняя стабильная версия не найдена.")
    tag = info.get("tag_name")
    version(tag)
    if "-rc." in tag:
        raise ValueError("Последняя стабильная версия не найдена.")
    rid, items, notes = info.get("id"), info.get("assets"), info.get("body")
    if (type(rid) is not int or rid < 1 or info.get("url") != f"https://api.github.com{path}/releases/{rid}"
            or not isinstance(items, list) or (notes is not None and not isinstance(notes, str))):
        raise ValueError("Некорректные сведения о выпуске NoVPN.")
    assets = {}
    for item in items:
        if (not isinstance(item, dict) or not isinstance(item.get("name"), str)
                or not item["name"] or item["name"] in assets):
            raise ValueError("Не удалось однозначно определить файлы выпуска NoVPN.")
        assets[item["name"]] = item

    def asset(name, limit):
        # Ignore unrecognized fields such as download_count (changes on every download).
        obj = assets.get(name, {})
        ident, size, digest = obj.get("id"), obj.get("size"), obj.get("digest")
        if (obj.get("state") != "uploaded" or type(ident) is not int or ident <= 0
                or type(size) is not int or not 0 < size <= limit
                or not isinstance(digest, str) or not re.fullmatch("sha256:[a-f0-9]{64}", digest)
                or obj.get("browser_download_url") != f"https://github.com/{REPO}/releases/download/{tag}/{name}"):
            return None
        return dict(id=str(ident), name=name, size=size, digest=digest)

    filename = f"NoVPN-{tag}-linux-x86_64.zip"
    proofs = [asset(ASSET, MAX_SIZE), asset("SHA256SUMS", 65536), asset(ASSET + ".sig", MAX_SIGNATURE),
              asset(filename + ".sig", MAX_SIGNATURE)]
    archive = asset(filename, MAX_SIZE) if proofs[3] else None
    complete = all(proofs[:3])
    # Bind open dialogs and the list of applications to close to this exact file set.
    revision = hashlib.sha256(json.dumps([rid, tag, proofs, archive], sort_keys=True).encode()).hexdigest()
    release = dict(
        releaseId=str(rid), revision=revision, tag=tag, notes=(notes or "")[:5000],
        available=complete, complete=complete, signed=bool(proofs[2]), zipSigned=bool(proofs[3]),
        proofs=proofs, archive=archive,
    )
    return for_installation(desktop, release)


def recheck(desktop, expected, *, check_only=False):
    release = check(desktop)
    same = check_only and expected.get("newer") is False and release["canVerify"]
    if not release["newer"] and not same:
        raise ValueError("Эта или более новая версия уже установлена.")
    if any(release[k] != expected.get(k) for k in ("revision", "tag", "archive", "proofs")):
        raise ValueError("Релиз изменился. Повторите проверку.")
    return release


def fetch(tag, asset):
    # Paths are constructed from validated versions and locally chosen filenames only.
    path = f"/{REPO}/releases/download/{tag}/{asset['name']}"
    data = release_http.download(path, asset["size"])
    if len(data) != asset["size"] or "sha256:" + hashlib.sha256(data).hexdigest() != asset["digest"]:
        raise SignatureError("Размер или контрольная сумма файла выпуска не совпадает.")
    return data


def download_archive(desktop, expected, directory):
    """Verify before publishing the bytes under a new name in Downloads."""
    release = recheck(desktop, expected)
    archive = release["archive"]
    if not archive:
        raise ValueError("У релиза нет подходящего ZIP с контрольной суммой и подписью.")
    filename = archive["name"]
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory, prefix=".novpn-") as temp:
            source = Path(temp) / filename
            proof = Path(temp) / (filename + ".sig")
            proof.write_bytes(fetch(release["tag"], release["proofs"][3]))
            data = fetch(release["tag"], archive)
            verify_signature(data, proof, release["tag"], archive=True)
            if not zipfile.is_zipfile(io.BytesIO(data)):
                raise SignatureError("ZIP не прошёл проверку целостности. Файл не сохранён.")
            recheck(desktop, release)
            # Publish the bytes verified above, never the download path after a network wait.
            with tempfile.NamedTemporaryFile(dir=temp, delete=False) as stream:
                stream.write(data)
                verified = Path(stream.name)
            require_upgrade(release["tag"])
            # Publish atomically and never replace a file or follow an existing symlink.
            for suffix in range(100):
                target = directory / (filename if not suffix else f"{source.stem} ({suffix}).zip")
                try:
                    os.link(verified, target)
                    return target
                except FileExistsError:
                    continue
            raise ValueError("Освободите место для новой копии ZIP в папке загрузок.")
    except OSError as exc:
        raise ValueError("Не удалось сохранить ZIP. Проверьте папку загрузок и свободное место.") from exc


def trusted_signers(directory):
    """An explicit administrator policy always takes precedence, even when broken."""
    try:
        details = SIGNERS.lstat()
    except FileNotFoundError:
        allowed = directory / "publisher"
        allowed.write_bytes(b'novpn namespaces="novpn-linux-v*" ' + PUBLISHER + b"\n")
        return allowed
    except OSError as exc:
        raise SignatureError("Не удалось прочитать список доверенных издателей NoVPN.") from exc
    if not stat.S_ISREG(details.st_mode) or details.st_uid != 0 or details.st_mode & 0o022:
        raise SignatureError("Проверьте владельца и права /etc/novpn-release-signers.")
    return SIGNERS


def verify_signature(data, signature, tag, *, archive=False):
    """Verify exact bytes with OpenSSH. Never accept a key delivered with a release."""
    version(tag)
    namespace = "novpn-linux-" + tag + ("-zip" if archive else "")
    target = "ZIP" if archive else "установщика"
    with tempfile.TemporaryDirectory(prefix="novpn-verify-") as name:
        work = Path(name)
        allowed = trusted_signers(work)
        # Snapshot the small detached signature, including for a local portable kit.
        try:
            fd = os.open(signature, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_SIGNATURE:
                    raise SignatureError(f"Некорректный файл подписи {target}.")
                blob = stream.read(MAX_SIGNATURE + 1)
        except OSError as exc:
            raise SignatureError(f"Нет подписи доверенного издателя для {target}.") from exc
        if not blob or len(blob) > MAX_SIGNATURE:
            raise SignatureError(f"Некорректный файл подписи {target}.")
        proof = work / "signature"
        proof.write_bytes(blob)
        try:
            proc = sp.run(
                [KEYGEN, "-Y", "verify", "-f", str(allowed), "-I", "novpn", "-n", namespace, "-s", str(proof)],
                input=data,
                capture_output=True,
                timeout=20,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
        except FileNotFoundError as exc:
            raise SignatureError("Для проверки подписи NoVPN установите OpenSSH (ssh-keygen).") from exc
        except (OSError, sp.TimeoutExpired) as exc:
            raise SignatureError("Не удалось завершить проверку подписи через OpenSSH.") from exc
        if proc.returncode:
            raise SignatureError(f"Подпись {target} не подтверждена.")


def verify(directory, tag):
    version(tag)
    asset = directory / ASSET
    sums = directory / "SHA256SUMS"
    for path, limit in [(asset, MAX_SIZE), (sums, 65536)]:
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= limit:
            raise SignatureError("Неполный комплект файлов релиза.")
    data = asset.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    matches = re.findall(r"(?m)^([a-fA-F0-9]{64}) [ *]NoVPN-Linux\.sh$", sums.read_text())
    if [m.lower() for m in matches] != [digest]:
        raise SignatureError("Контрольная сумма установщика не совпадает. Запуск отменён.")
    verify_signature(data, directory / (ASSET + ".sig"), tag)
    # Match the tag to the installer without executing its --version handler.
    if not re.search(rb"(?m)^version='" + re.escape(tag.encode()) + rb"'$", data[:4096]):
        raise SignatureError("Версия установщика отличается от версии релиза.")
    return digest


def linked_installer(path, digest, tag):
    """Read only the installer pinned into this particular portable zipapp."""
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("У этой сборки нет связанного установщика.")
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_SIZE:
        raise ValueError("Поместите NoVPN-Linux.sh рядом с NoVPN-Desktop.sh.")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Контрольная сумма установщика отличается от ожидаемой. Запуск отменён.")
    if not re.search(rb"(?m)^version='" + re.escape(tag.encode()) + rb"'$", data[:4096]):
        raise ValueError("Установщик и интерфейс собраны для разных версий.")
    require_upgrade(tag)
    return data


def require_upgrade(tag):
    core = checked_core()
    if core and version(core) >= version(tag):
        raise ValueError("Установленная версия уже обновлена.")


def run_installer(data, expected, backup, *, signature=None, before_replace=None, language=None):
    # Use a private copy of the exact bytes that passed validation.
    with tempfile.TemporaryDirectory(prefix="novpn-install-") as name:
        script = Path(name) / ASSET
        script.write_bytes(data)
        script.chmod(0o500)
        if signature is not None:
            proof = script.with_name(ASSET + ".sig")
            proof.write_bytes(signature)
            verify_signature(data, proof, expected)
        backup()
        if script.read_bytes() != data:
            raise SignatureError("Установщик изменён после проверки.")
        require_upgrade(expected)
        flags = []
        if before_replace is not None:
            if not signature:
                raise SignatureError("Закрытие приложений доступно только после проверки подписи.")
            if proof.read_bytes() != signature:
                raise SignatureError("Подпись изменилась после проверки.")
            before_replace()
            require_upgrade(expected)
            if script.read_bytes() != data or proof.read_bytes() != signature:
                raise SignatureError("Комплект изменён во время ожидания. Повторите проверку.")
            flags.append("--require-idle")
        # Only the installer child gets the selected UI language. In particular,
        # keep the ambient locale of concurrent network probes unchanged.
        env = {**os.environ, "NOVPN_UI_LANGUAGE": language} if language in ("ru", "en") else None
        result = sp.run(["/usr/bin/bash", str(script), *flags], stdin=sp.DEVNULL, env=env)
        if result.returncode or installed() != expected:
            raise ValueError("Установка отменена или не завершена. Проверьте журнал и версию служб.")
        return expected


def install_local(path, digest, tag, backup, *, before_replace=None, language=None):
    data = linked_installer(path, digest, tag)
    verify_signature(data, path.with_name(ASSET + ".sig"), tag)
    return run_installer(data, tag, backup,
                         signature=path.with_name(ASSET + ".sig").read_bytes(),
                         before_replace=before_replace, language=language)


def checked_installer(desktop, expected, *, check_only=False, with_signature=False):
    """Fetch and verify in a worker. No installer is executed or persisted here."""
    release = recheck(desktop, expected, check_only=check_only)
    if not release["signed"]:
        raise SignatureError("Нет подписи издателя. Установка заблокирована.")
    if not release["canVerify"]:
        raise SignatureError("Неполный комплект файлов релиза.")
    tag = release["tag"]
    with tempfile.TemporaryDirectory(prefix="novpn-update-") as name:
        dest = Path(name)
        for asset in release["proofs"][:3]:
            (dest / asset["name"]).write_bytes(fetch(tag, asset))
        digest = verify(dest, tag)
        data = (dest / ASSET).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise SignatureError("Установщик изменён после проверки.")
        current = recheck(desktop, release, check_only=check_only)
        if not current["canVerify"]:
            raise ValueError("Релиз изменился. Повторите проверку.")
        return (data, (dest / (ASSET + ".sig")).read_bytes()) if with_signature else data


def install_release(desktop, expected, backup, *, before_replace=None, language=None):
    """Always verify a fresh copy, even if a manual signature check just succeeded."""
    data, signature = checked_installer(desktop, expected, with_signature=True)
    return run_installer(data, expected["tag"], backup, signature=signature,
                         before_replace=before_replace, language=language)
