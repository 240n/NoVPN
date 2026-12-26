"""GitHub release client. Never runs code from unsigned or older downloads."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = "240n/NoVPN"
REPO_ID = 1505642998
# A single authenticated request binds the visible account to this private release.
RELEASE_QUERY = """
query {
  viewer { id login }
  repository(owner:"240n", name:"NoVPN") {
    databaseId nameWithOwner
    latestRelease {
      id tagName isDraft isPrerelease description
      releaseAssets(first:100) { nodes { id name size digest } }
    }
  }
}
"""
ASSET = "NoVPN-Linux.sh"
SIGNERS = Path("/etc/novpn-release-signers")
INSTALLED = Path("/usr/local/lib/novpn/VERSION")
PRIVATE_GH = INSTALLED.with_name("gh")
# github-cli 2.108.0-1 x86_64 from the signed Arch Linux package.
SUPPORT = {
    "gh": (41455472, "e47ae82bafcf83567321b1793421c82c2ec1fb7b8ef339aba3774cbe5492c2b3"),
    "GitHub-CLI-LICENSE.txt": (1068, "6da4adc42392c8485e40b4251c7e332fc3352df1947c9ffade71dd60b14a7a4f"),
}
MAX_SIZE = 32 * 1024 * 1024
TAG = re.compile(r"v(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})(?:-rc\.([1-9][0-9]{0,6}))?")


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
    result = dict(release, newer=newer, core=core)
    if not newer:
        result.update(archive=None, available=False)
    return result


def support_file(directory, name):
    """Only these exact bytes can enter the privileged installer payload."""
    size, digest = SUPPORT[name]
    try:
        if directory.is_symlink() or not (directory / name).is_file():
            raise ValueError("Распакуйте ZIP целиком, включая папку support.")
        fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size != size:
                raise ValueError("Неверный размер файла из папки support.")
            data = stream.read(size + 1)
    except OSError as exc:
        raise ValueError("Не удалось прочитать файлы GitHub CLI из папки support.") from exc
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Контрольная сумма файла из папки support не совпала.")
    return data


def github_path():
    system = shutil.which("gh")
    if system:
        return Path(system)
    portable = Path(sys.argv[0]).resolve().parent / "support" / "gh"
    for path in (PRIVATE_GH, portable):
        if not path.is_symlink() and path.is_file() and os.access(path, os.X_OK):
            return path
    return None


def github():
    path = github_path()
    if path is None:
        raise ValueError("Не найден GitHub CLI. Распакуйте ZIP целиком или установите пакет github-cli.")
    if path == PRIVATE_GH or path.parent.name == "support":
        support_file(path.parent, "gh")
    return str(path)


def environment(*, login=False):
    env = dict(
        os.environ,
        GH_PROMPT_DISABLED="1",
        GH_NO_UPDATE_NOTIFIER="1",
        GH_NO_EXTENSION_UPDATE_NOTIFIER="1",
        NO_COLOR="1",
        GH_PAGER="cat",
        LC_ALL="C",
    )
    # Always use the selected github.com account, including after a browser login.
    # Unrelated CI tokens would otherwise override gh's stored credentials.
    for key in ("GH_TOKEN", "GITHUB_TOKEN", "GH_DEBUG", "GH_FORCE_TTY", "GH_REPO", "GH_HOST"):
        env.pop(key, None)
    if login:
        env.pop("GH_PROMPT_DISABLED", None)
    return env


def access_error(payload):
    """Keep arbitrary response text, credentials and device codes out of UI and logs."""
    data = payload.get("data") if isinstance(payload, dict) else None
    viewer = data.get("viewer") if isinstance(data, dict) else None
    name = viewer.get("login") if isinstance(viewer, dict) else None
    account = f" для @{name}" if isinstance(name, str) and re.fullmatch(r"[\w-]{1,100}", name) else ""
    return ValueError(
        f"Не удалось подтвердить доступ{account} к {REPO}. "
        "Проверьте приглашение в репозиторий или войдите через другой аккаунт."
    )


def gh(*args, timeout=120):
    env = environment()
    # Setting GH_HOST on an empty profile makes gh assume it has credentials.
    # Login and the identity query use explicit --hostname instead.
    if args[0] in ("release", "attestation"):
        env["GH_HOST"] = "github.com"
    try:
        result = sp.run(
            [github(), *args],
            capture_output=True,
            env=env,
            check=False,
            text=True,
            errors="replace",
            timeout=timeout,
            stdin=sp.DEVNULL,
        )
    except sp.TimeoutExpired as exc:
        raise ValueError("GitHub не ответил вовремя. Повторите проверку.") from exc
    if result.returncode:
        if result.returncode == 4 or any(
            s in result.stderr for s in ("HTTP 401", "gh auth login", "Bad credentials")
        ):
            raise ValueError("Войдите через GitHub и повторите проверку.")
        if "rate limit exceeded" in result.stderr.lower():
            raise ValueError("Достигнут лимит запросов GitHub. Повторите проверку позже.")
        if args[:2] == ("api", "graphql"):
            try:
                body = json.loads(result.stdout)
            except ValueError:
                body = {}
            if isinstance(body, dict) and body.get("errors"):
                raise access_error(body)
        if "HTTP 404" in result.stderr or "HTTP 403" in result.stderr:
            raise access_error({})
        raise ValueError("Нет ответа GitHub. Проверьте подключение, вход и доступ к 240n/NoVPN.")
    return result.stdout


def check(desktop):
    raw = gh("api", "graphql", "--hostname", "github.com", "-f", "query=" + RELEASE_QUERY)
    try:
        payload = json.loads(raw)
        data = payload["data"]
        viewer, repo = data["viewer"], data["repository"]
        if (
            payload.get("errors")
            or not viewer
            or not repo
            or repo["nameWithOwner"] != REPO
            or repo["databaseId"] != REPO_ID
            or not isinstance(viewer["id"], str)
            or not viewer["id"]
            or not re.fullmatch(r"[\w-]{1,100}", viewer["login"])
        ):
            raise access_error(payload)
        info = repo["latestRelease"]
        if not info or info["isDraft"] is not False or info["isPrerelease"] is not False:
            raise ValueError("Последняя стабильная версия не найдена.")
        tag = info["tagName"]
        files = info["releaseAssets"]["nodes"]
        assets = {item["name"]: item for item in files}
        if (
            len(assets) != len(files)
            or not isinstance(info["id"], str)
            or not info["id"]
            or not isinstance(info.get("description") or "", str)
        ):
            raise ValueError("Некорректные данные релиза GitHub.")
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError) as exc:
        raise ValueError("Не удалось прочитать данные аккаунта и релиза GitHub.") from exc
    version(tag)
    if "-rc." in tag:
        raise ValueError("Последняя стабильная версия не найдена.")

    def usable(name, limit):
        size = assets.get(name, {}).get("size")
        return type(size) is int and 0 < size <= limit

    filename = f"NoVPN-{tag}-linux-x86_64.zip"
    archive = assets.get(filename)
    if not (
        usable(filename, MAX_SIZE)
        and isinstance(archive.get("id"), str)
        and archive["id"]
        and isinstance(archive.get("digest"), str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", archive["digest"])
    ):
        archive = None
    release = dict(
        account=viewer["login"],
        accountId=viewer["id"],
        releaseId=info["id"],
        tag=tag,
        notes=(info.get("description") or "")[:5000],
        available=usable(ASSET, MAX_SIZE) and usable("SHA256SUMS", 65536),
        signed=usable(ASSET + ".sig", 65536),
        archive=archive,
    )
    return for_installation(desktop, release)


def recheck(desktop, expected):
    release = check(desktop)
    if release["accountId"] != expected["accountId"]:
        raise ValueError("Аккаунт GitHub изменился. Проверьте доступ заново.")
    if not release["newer"]:
        raise ValueError("Эта или более новая версия уже установлена.")
    if any(release[k] != expected[k] for k in ("releaseId", "tag", "archive")):
        raise ValueError("Релиз изменился. Повторите проверку.")
    return release


def download_archive(desktop, expected, directory):
    """Save a private release asset without extracting or running any of its contents."""
    release = recheck(desktop, expected)
    archive = release["archive"]
    if not archive:
        raise ValueError("У релиза нет подходящего ZIP с контрольной суммой.")
    filename = archive["name"]
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory, prefix=".novpn-") as temp:
            source = Path(temp) / filename
            gh(
                "release",
                "download",
                release["tag"],
                "--repo",
                REPO,
                "--pattern",
                filename,
                "--dir",
                temp,
                timeout=240,
            )
            if (
                source.is_symlink()
                or not source.is_file()
                or source.stat().st_size != archive["size"]
                or "sha256:" + hashlib.sha256(source.read_bytes()).hexdigest() != archive["digest"]
                or not zipfile.is_zipfile(source)
            ):
                raise ValueError("ZIP не прошёл проверку целостности. Файл не сохранён.")
            # gh may be switched externally, or access revoked, during a transfer.
            recheck(desktop, release)
            source.chmod(0o600)
            # Publish atomically and never replace a file or follow an existing symlink.
            for suffix in range(100):
                target = directory / (filename if not suffix else f"{source.stem} ({suffix}).zip")
                try:
                    os.link(source, target)
                    return target
                except FileExistsError:
                    continue
            raise ValueError("Освободите место для новой копии ZIP в папке загрузок.")
    except OSError as exc:
        raise ValueError("Не удалось сохранить ZIP. Проверьте папку загрузок и свободное место.") from exc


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
            raise ValueError("Не подтверждено происхождение сборки GitHub. Автоустановка отменена.") from exc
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
    require_upgrade(tag)
    return data


def require_upgrade(tag):
    core = checked_core()
    if core and version(core) >= version(tag):
        raise ValueError("Установленная версия уже обновлена.")


def run_installer(data, expected, backup, support=None):
    # Use a private copy of the exact bytes that passed validation.
    with tempfile.TemporaryDirectory(prefix="novpn-install-") as name:
        script = Path(name) / ASSET
        script.write_bytes(data)
        script.chmod(0o500)
        if support is not None:
            dest = script.parent / "support"
            dest.mkdir(mode=0o700)
            for component in SUPPORT:
                (dest / component).write_bytes(support_file(support, component))
        backup()
        if script.read_bytes() != data:
            raise ValueError("Установщик изменён после проверки.")
        require_upgrade(expected)
        result = sp.run(["/usr/bin/bash", str(script)], stdin=sp.DEVNULL)
        if result.returncode or installed() != expected:
            raise ValueError("Установка отменена или не завершена. Проверьте журнал и версию служб.")
        return expected


def install_local(path, digest, tag, backup):
    data = linked_installer(path, digest, tag)
    support = path.parent / "support"
    return run_installer(data, tag, backup, support if (support / "gh").exists() else None)


def install_release(desktop, expected, backup):
    """The normal installer still requires its own state check and administrator confirmation."""
    release = recheck(desktop, expected)
    if not release["available"]:
        raise ValueError("Релиз изменился или уже установлен. Повторите проверку.")
    tag = release["tag"]
    with tempfile.TemporaryDirectory(prefix="novpn-update-") as name:
        dest = Path(name)
        args = [
            "release",
            "download",
            tag,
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
        digest = verify(dest, tag)
        data = (dest / ASSET).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Установщик изменён после проверки.")
        current = recheck(desktop, release)
        if not current["available"]:
            raise ValueError("Релиз изменился или уже установлен. Повторите проверку.")
        return run_installer(data, tag, backup)
