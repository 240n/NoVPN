"""Build the Rust executables, or read the ELFs from an offline kit."""

import fcntl
import os
import pwd
import platform
import shutil
import subprocess as sp
import tempfile
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = "native/novpn-steam-rs"
DEST = Path("/usr/local/lib/novpn/novpn-steam-rs")
FIRST_BINARY = "native/novpn-first"
FIRST_DEST = DEST.with_name("novpn-first")
NET_BINARY = "native/novpn-net-watch"
NET_DEST = DEST.with_name("novpn-net-watch")
CORE_BINARY = "native/novpn-core"
CORE_DEST = DEST.with_name("novpn-core")
DIAG_BINARY = "native/novpn-diagnose"
DIAG_DEST = DEST.with_name("novpn-diagnose")
PROGRAMS = {
    DIAG_BINARY: (DIAG_DEST, "novpn_diagnose", "diagnose/src/main.rs"),
    CORE_BINARY: (CORE_DEST, "novpn_core", "src/sys/main.rs"),
    BINARY: (DEST, "novpn_steam_watch", "src/main.rs"),
    FIRST_BINARY: (FIRST_DEST, "novpn_first", "src/first.rs"),
    NET_BINARY: (NET_DEST, "novpn_net_watch", "src/net_watch.rs"),
}
for helper in ("joy-boy", "joy-shell", "joy-dns"):
    PROGRAMS["native/" + helper] = (DEST.with_name(helper), helper, "")
ARCHES = {"x86_64": 62, "aarch64": 183}


def validate(data):
    target = ARCHES.get(platform.machine())
    if not target:
        raise ValueError("Для этой архитектуры нужна отдельная сборка NoVPN.")
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or int.from_bytes(data[18:20], "little") != target:
        raise ValueError(f"Компонент NoVPN несовместим с {platform.machine()}. Проверьте сборку.")
    return data


def _diagnose(version):
    # The network-facing client is a separate, unprivileged process. Never link
    # TLS/DNS crates into a root service or contact a registry during install.
    folder = ROOT / "native/diagnose"
    args = ["cargo", "build", "--release", "--locked", "--offline", "-j", "4"]
    # Source installs with sudo should neither use a different crate cache
    # nor run third-party build scripts with administrative privileges.
    if os.geteuid() == 0:
        uid = int(os.environ.get("SUDO_UID", "0"))
        if uid < 1:
            raise ValueError("Соберите комплект от обычного пользователя.")
        who = pwd.getpwuid(uid)
        return validate(sp.check_output([
            "runuser", "-u", who.pw_name, "--", "/usr/bin/python3", "-IB", "-c",
            "import sys; sys.path.insert(0,sys.argv[1]); import build_native; "
            "sys.stdout.buffer.write(build_native._diagnose(sys.argv[2]))",
            str(ROOT / "packaging"), version,
        ]))
    env = {**os.environ, "NOVPN_BUILD_VERSION": version.removeprefix("v")}
    cache = Path(env.get("CARGO_HOME", str(Path.home() / ".cargo")))
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        ["--remap-path-prefix", f"{ROOT}=novpn", "--remap-path-prefix", f"{cache}=cargo"]
    )
    # Do not let a caller redirect the expected location of this output.
    env["CARGO_TARGET_DIR"] = str(folder / "target/kit")
    try:
        target = Path(env["CARGO_TARGET_DIR"])
        target.mkdir(parents=True, exist_ok=True)
        with (target / ".novpn-build.lock").open("a") as lock:
            # Cargo unlocks the output on exit. Keep it pinned until this
            # build has read its own version, even during parallel release tests.
            fcntl.flock(lock, fcntl.LOCK_EX)
            sp.run(args, cwd=folder, env=env, check=True)
            return validate((target / "release/novpn-diagnose").read_bytes())
    except (OSError, sp.CalledProcessError) as e:
        raise ValueError(
            "Соберите установщик от обычного пользователя. Сначала выполните cargo fetch "
            "--locked --manifest-path native/diagnose/Cargo.toml. Готовому комплекту Cargo не нужен."
        ) from e


@lru_cache(maxsize=10)
def _compile(version, binary):
    if binary == DIAG_BINARY:
        return _diagnose(version)
    dest, crate, source = PROGRAMS[binary]
    compiler = shutil.which("rustc")
    if not compiler:
        raise ValueError(
            "Для сборки исходников нужен rustc. В готовый NoVPN-Linux.sh наблюдатель уже включён."
        )
    with tempfile.TemporaryDirectory(prefix="novpn-build-") as tmp:
        target = Path(tmp) / dest.name
        # The launch shell may be inside an older Steam Runtime. No dependency
        # on the host's dynamic loader, glibc or overlay libraries in this helper.
        flags = ["-C", "target-feature=+crt-static"] if binary == FIRST_BINARY else []
        sp.run(
            [
                compiler,
                "--edition=2021",
                "--crate-name",
                crate,
                source,
                *flags,
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=1",
                "-C",
                "panic=abort",
                "-C",
                "strip=symbols",
                "--remap-path-prefix",
                f"{ROOT}=novpn",
                "-o",
                target,
            ],
            cwd=ROOT / "native",
            check=True,
            env={**os.environ, "CARGO_PKG_VERSION": version.removeprefix("v")},
        )
        return validate(target.read_bytes())


def compile_observer(version):
    return _compile(version, BINARY)


def compile_first(version):
    return _compile(version, FIRST_BINARY)


def payload(version, binary=BINARY):
    if binary not in PROGRAMS:
        raise ValueError("Неизвестный компонент NoVPN.")
    if (ROOT / "native/src/main.rs").is_file():
        if os.geteuid() == 0:
            raise ValueError("Соберите локальный комплект от обычного пользователя.")
        name = PROGRAMS[binary][0].name
        if name == "novpn-steam-rs":
            name = "novpn-steam-watch"
        path = (ROOT / "native/split/target/release" if name.startswith("joy-") else
                ROOT / "native/target/release") / name
        if binary == DIAG_BINARY:
            path = ROOT / binary
        import hashlib
        hashes = {p: d for d,p in (line.split() for line in (ROOT / "results/SHA256SUMS").read_text().splitlines())}
        data = path.read_bytes()
        if path.resolve()!=path or hashes.get(path.relative_to(ROOT).as_posix())!=hashlib.sha256(data).hexdigest():
            raise ValueError("Выполните build.sh и проверьте контрольные суммы.")
        return validate(data)
    binary = ROOT / binary
    if binary.is_symlink() or not binary.is_file():
        raise ValueError("В установщике отсутствует компонент NoVPN.")
    return validate(binary.read_bytes())


def verify_installed(version):
    if sp.check_output([DIAG_DEST, "--version"], text=True, timeout=5).strip() != f"NoVPN Diagnostics {version}":
        raise ValueError("Версия диагностики отличается от версии NoVPN.")
    core = sp.check_output([CORE_DEST, "--version"], text=True, timeout=5).strip()
    if core != f"NoVPN Core {version}":
        raise ValueError("Версия системного модуля отличается от версии NoVPN.")
    report = sp.check_output([DEST, "--version"], text=True, timeout=5).strip()
    if report != f"NoVPN Steam {version} (Rust · {platform.machine()})":
        raise ValueError("Версия наблюдателя Steam отличается от версии NoVPN.")
    check = sp.check_output([FIRST_DEST, "--version"], text=True, timeout=5).strip()
    if check != f"NoVPN First {version}":
        raise ValueError("Версия проверки игровых сокетов отличается от версии NoVPN.")
    network = sp.check_output([NET_DEST, "--version"], text=True, timeout=5).strip()
    if network != f"NoVPN Network {version}":
        raise ValueError("Версия обработчика сетевых событий отличается от версии NoVPN.")
