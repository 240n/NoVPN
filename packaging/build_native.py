"""Build the Rust executables, or read the ELFs from an offline kit."""

import os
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
PROGRAMS = {
    CORE_BINARY: (CORE_DEST, "novpn_core", "src/sys/main.rs"),
    BINARY: (DEST, "novpn_steam_watch", "src/main.rs"),
    FIRST_BINARY: (FIRST_DEST, "novpn_first", "src/first.rs"),
    NET_BINARY: (NET_DEST, "novpn_net_watch", "src/net_watch.rs"),
}
ARCHES = {"x86_64": 62, "aarch64": 183}


def validate(data):
    target = ARCHES.get(platform.machine())
    if not target:
        raise ValueError("Для этой архитектуры нужна отдельная сборка NoVPN.")
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or int.from_bytes(data[18:20], "little") != target:
        raise ValueError(f"Компонент NoVPN несовместим с {platform.machine()}. Проверьте сборку.")
    return data


@lru_cache(maxsize=4)
def _compile(version, binary):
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
        return _compile(version, binary)
    binary = ROOT / binary
    if binary.is_symlink() or not binary.is_file():
        raise ValueError("В установщике отсутствует компонент NoVPN.")
    return validate(binary.read_bytes())


def verify_installed(version):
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
