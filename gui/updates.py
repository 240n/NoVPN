"""GitHub release client. Never runs code from unsigned or older downloads."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess as sp
import tempfile
from pathlib import Path

REPO = "240n/NoVPN"
ASSET = "NoVPN-Linux.sh"
SIGNERS = Path("/etc/novpn-release-signers")
INSTALLED = Path("/usr/local/lib/novpn/VERSION")
MAX_SIZE = 32 * 1024 * 1024
TAG = re.compile(
    r"v(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})(?:-rc\.([1-9][0-9]{0,6}))?"
)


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


def github():
    gh = shutil.which("gh")
    if not gh:
        raise ValueError(
            "Не найден GitHub CLI. Установите пакет github-cli или откройте релизы в браузере."
        )
    return gh


def environment():
    return dict(
        os.environ,
        GH_HOST="github.com",
        GH_PROMPT_DISABLED="1",
        GH_NO_UPDATE_NOTIFIER="1",
        GH_NO_EXTENSION_UPDATE_NOTIFIER="1",
        NO_COLOR="1",
        GH_PAGER="cat",
        LC_ALL="C",
    )


def gh(*args, timeout=120):
    result = sp.run(
        [github(), *args],
        capture_output=True,
        env=environment(),
        text=True,
        errors="replace",
        timeout=timeout,
        stdin=sp.DEVNULL,
    )
    if result.returncode:
        # Never copy gh diagnostics to the journal. They can contain identifying information.
        raise ValueError("Нет ответа GitHub. Проверьте подключение, вход и доступ к 240n/NoVPN.")
    return result.stdout


def check(desktop):
    raw = gh("release", "view", "--repo", REPO, "--json", "tagName,body,assets,isDraft,isPrerelease")
    info = json.loads(raw)
    tag = info["tagName"]
    if info.get("isDraft") or info.get("isPrerelease") or "-rc." in tag:
        raise ValueError("Последняя стабильная версия не найдена.")
    core = installed()
    if not core and INSTALLED.exists():
        raise ValueError("Не удалось определить установленную версию. Проверьте файл VERSION.")
    newer = version(tag) > max(version(desktop), version(core or desktop))
    names = {entry["name"]: entry.get("size", 0) for entry in info.get("assets", [])}
    available = 0 < names.get(ASSET, 0) <= MAX_SIZE and 0 < names.get("SHA256SUMS", 0) <= 65536
    return dict(
        tag=tag,
        notes=(info.get("body") or "")[:5000],
        newer=newer,
        available=available,
        signed=0 < names.get(ASSET + ".sig", 0) <= 65536,
    )


def verify(directory, tag):
    version(tag)
    asset = directory / ASSET
    sums = directory / "SHA256SUMS"
    for path, limit in [(asset, MAX_SIZE), (sums, 65536)]:
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= limit:
            raise ValueError("Неполный комплект файлов релиза.")
    data = asset.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    matches = re.findall(r"(?m)^([a-fA-F0-9]{64}) [ *]NoVPN-Linux\.sh$", sums.read_text())
    if [m.lower() for m in matches] != [digest]:
        raise ValueError("Контрольная сумма установщика не совпадает. Запуск отменён.")
    if SIGNERS.exists() or SIGNERS.is_symlink():
        details = SIGNERS.lstat()
        signature = directory / (ASSET + ".sig")
        if not stat.S_ISREG(details.st_mode) or details.st_uid != 0 or details.st_mode & 0o022:
            raise ValueError("Проверьте владельца и права /etc/novpn-release-signers.")
        if signature.is_symlink() or not signature.is_file() or signature.stat().st_size > 65536:
            raise ValueError("Нет подписи доверенного издателя. Обновление не запущено.")
        proc = sp.run(
            [
                "/usr/bin/ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(SIGNERS),
                "-I",
                "novpn",
                "-n",
                "novpn-linux-" + tag,
                "-s",
                str(signature),
            ],
            input=data,
            capture_output=True,
            timeout=15,
        )
        if proc.returncode:
            raise ValueError("Подпись установщика не подтверждена. Обновление не запущено.")
    else:
        try:
            gh(
                "attestation",
                "verify",
                str(asset),
                "--repo",
                REPO,
                "--signer-workflow",
                REPO + "/.github/workflows/release.yml",
                "--source-ref",
                "refs/tags/" + tag,
                "--deny-self-hosted-runners",
            )
        except ValueError as exc:
            raise ValueError(
                "Не подтверждено происхождение сборки GitHub. Автоустановка отменена."
            ) from exc
    # Match the tag to the installer without executing its --version handler.
    if not re.search(rb"(?m)^version='" + re.escape(tag.encode()) + rb"'$", data[:4096]):
        raise ValueError("Версия установщика отличается от версии релиза.")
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
    core = installed()
    if INSTALLED.exists() and (not core or version(core) >= version(tag)):
        raise ValueError("Установленная версия уже обновлена или её номер неизвестен.")
    return data


def run_installer(data, expected, backup):
    # Use a private copy of the exact bytes that passed validation.
    with tempfile.TemporaryDirectory(prefix="novpn-install-") as name:
        script = Path(name) / ASSET
        script.write_bytes(data)
        script.chmod(0o500)
        backup()
        if script.read_bytes() != data:
            raise ValueError("Установщик изменён после проверки.")
        result = sp.run(["/usr/bin/bash", str(script)], stdin=sp.DEVNULL)
        if result.returncode or installed() != expected:
            raise ValueError("Установка отменена или не завершена. Проверьте журнал и версию служб.")
        return expected


def install_local(path, digest, tag, backup):
    data = linked_installer(path, digest, tag)
    return run_installer(data, tag, backup)


def install_release(desktop, expected, backup):
    """The normal installer still requires its own state check and administrator confirmation."""
    release = check(desktop)
    if not release["newer"] or release["tag"] != expected or not release["available"]:
        raise ValueError("Релиз изменился или уже установлен. Повторите проверку.")
    with tempfile.TemporaryDirectory(prefix="novpn-update-") as name:
        dest = Path(name)
        args = [
            "release",
            "download",
            expected,
            "--repo",
            REPO,
            "--dir",
            name,
            "--pattern",
            ASSET,
            "--pattern",
            "SHA256SUMS",
        ]
        if release["signed"] and SIGNERS.exists():
            args.extend(["--pattern", ASSET + ".sig"])
        gh(*args, timeout=240)
        digest = verify(dest, expected)
        data = (dest / ASSET).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Установщик изменён после проверки.")
        return run_installer(data, expected, backup)
