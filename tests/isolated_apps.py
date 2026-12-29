#!/usr/bin/env python3
"""Exercise novpn-core apps in the project's disposable offline QEMU guest."""
import argparse
import hashlib
import os
import platform
import shutil
import subprocess as sp
import tempfile
from pathlib import Path

import isolated_kernel as lab

SUITES = ("split","split-discovery","split-session","split-pairs","split-empty","split-live","split-reuse","split-load","split-load-fast","split-native","split-tun","split-downloads","split-ports","split-first","split-repair","split-library","split-login","split-light","split-mixed","split-bench","split-quick","split-timing","split-tail","split-fault","split-stress","split-dns","split-handover","smoke", "full", "bench", "bulk", "pinned", "churn", "compat", "quick", "handover", "timing", "unsupported")
SUITES += ("desktop", "desktop-timing", "desktop-bench")
GUEST_MODULES = ("apps_migration","apps_split_checks","apps_split_bench","apps_split_client","apps_split","apps_guest", "apps_client", "apps_network", "apps_bench", "apps_bulk")


def build_entry_probes(root):
    """Compile four static startup probes. Verify the actual ELF, not just the source."""
    src = lab.ROOT / "tests/apps_early.rs"
    for family in (2, 10):
        for kind in (1, 2):
            exe = root / f"usr/bin/early-{family}-{kind}"
            command = [
                "rustc", "--edition=2021", "-C", "opt-level=s", "-C", "panic=abort",
                "-C", "relocation-model=static", "-C", "link-arg=-nostdlib", "-C", "link-arg=-static",
            ]
            if family == 10:
                command.extend(["--cfg", "ipv6"])
            if kind == 2:
                command.extend(["--cfg", "udp"])
            sp.run([*command, "-o", exe, src], check=True)
            data = exe.read_bytes()
            # Offset e_entry and PT_LOAD are from ELF64, little-endian.
            assert data[:6] == b"\x7fELF\x02\x01"
            assert b"INTERP" not in sp.check_output(["readelf", "-l", exe])
            first_bytes = bytes.fromhex(f"bf{family:02x}000000be{kind:02x}00000031d2b8290000000f05")
            code = sp.check_output(["objdump", "-d", exe], text=True)
            entry = int.from_bytes(data[24:32], "little")
            assert f"{entry:016x} <_start>:" in code
            instructions = code.split("<_start>:", 1)[1].strip().splitlines()[:5]
            assert b"".join(bytes.fromhex(s.split("\t")[1]) for s in instructions) == first_bytes
            shutil.copy(exe, exe.with_name("strict-" + exe.name))
    print("PASS four static Rust ELFs, socket() is the first syscall, no ELF interpreter", flush=True)


def native_bootstrap(root):
    # Local, system-supplied entry points only. Never copy a Steam account
    # or the real client. Never execute either launcher on the host.
    files = ("usr/bin/steam", "usr/lib/steam/bin_steam.sh")
    for item in files:
        src = Path("/") / item
        dst = root / item
        data = src.read_bytes()
        if not data.startswith(b"#!") or len(data) > 256 * 1024:
            raise ValueError("This guest requires the Linux shell bootstrap")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        dst.chmod(0o755)
    (root / "usr/lib/steam/steam").symlink_to("bin_steam.sh")
    (root / "usr/lib/steam/bootstraplinux_ubuntu12_32.tar.xz").touch()
    prog = root / "usr/bin/steam-fixture32"
    sp.run(["cc", "-m32", "-O2", "-static", "-Wall", "-Wextra", "-Werror",
            "-o", prog, lab.ROOT / "tests/apps_compat32.c"], check=True)
    data = prog.read_bytes()
    assert data[:5] == b"\x7fELF\x01" and int.from_bytes(data[18:20], "little") == 3
    assert b"INTERP" not in sp.check_output(["readelf", "-l", prog])
    print("PASS original system Steam shell launchers and static i386 fixture in guest", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", type=Path)
    parser.add_argument("--private", type=Path, help="Local tests/isolated_dot.py fixture for split-downloads")
    parser.add_argument("--protected-dns", action="store_true", help="Exercise SteamPipe with adapter DNS over TLS already on")
    parser.add_argument("--desktop-installer", type=Path,
                        help="Also test the packaged Qt manager of this exact build in split-downloads")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--reference", action="store_true", help="A/B reference from tests/build_reference.py")
    parser.add_argument("--kvm", action="store_true")
    parser.add_argument("--suite", choices=SUITES, default="smoke")
    args = parser.parse_args()
    if args.protected_dns and args.suite != "split-downloads":
        parser.error("--protected-dns requires --suite split-downloads")
    if args.desktop_installer and (args.suite not in ("split-downloads","desktop") or args.debug):
        parser.error("--desktop-installer requires the release build and --suite split-downloads or desktop")
    if args.suite == "split-downloads" and not args.private:
        parser.error("--suite split-downloads requires an isolated TLS fixture (--private)")
    if not __debug__ or os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error("Use an ordinary user and enable test assertions.")
    # TemporaryDirectory itself is private (0700). Its isolated guest image
    # needs normal directory traversal for the unprivileged user inside it.
    os.umask(0o022)
    kernel = Path("/usr/lib/modules") / platform.release() / "vmlinuz"
    binaries = lab.ROOT / "native/target/release"
    with tempfile.TemporaryDirectory(prefix="novpn-apps-") as name:
        work = Path(name)
        root = work / "root"
        if args.suite in ("split-tun", "split-downloads"):
            lab.MODULES.append("tun")
        lab.image(
            root, binaries / "novpn-steam-watch", True,
            extra_tools=("true", "/usr/lib/libnss_resolve.so.2", *(("cmp",) if args.suite == "split-native" else ()), *(("gio","/usr/lib/gio-launch-desktop","update-desktop-database","pgrep") if args.suite.startswith("split") else ())),
        )
        if args.protected_dns:
            cfg = root / "etc/novpn.conf"
            original = cfg.read_text()
            assert original.count("NOVPN_ADAPTER_DNS_TLS=0") == 1
            cfg.write_text(original.replace("NOVPN_ADAPTER_DNS_TLS=0", "NOVPN_ADAPTER_DNS_TLS=1"))
            (root / "downloads-dot").touch()
        if args.suite == "split-native":
            native_bootstrap(root)
        if args.suite == "unsupported":
            (root / "test-no-bpf-lsm").touch()
        if args.suite in ("handover","split-handover"):
            (root / "test-handover").touch()
        if args.suite == "compat" or (args.suite.startswith("split") and args.launcher):
            lab.prepare_launcher(root, args.launcher)
        if args.suite in ("timing","split-timing","desktop-timing"):
            build_entry_probes(root)
        for unit in (lab.ROOT / "lab/systemd").glob("novpn-*@.*"):
            shutil.copy(unit, root / "etc/systemd/system" / unit.name)
            target=root/"etc/systemd/system"/unit.name
            target.chmod(0o644)
            if unit.name.endswith(".service"):
                with target.open("a") as out:
                    out.write("\n[Service]\nStandardOutput=append:/run/novpn/split-test.log\nStandardError=inherit\n")
        lib = root / "usr/local/lib/novpn"
        for binary in ("novpn-core", "novpn-first", "novpn-net-watch"):
            folder = binaries.parent / "debug" if args.debug and binary == "novpn-core" else binaries
            if args.reference and binary=="novpn-core":
                assert args.suite in ("split-quick","split-bench","split-timing")
                folder=lab.ROOT/"results/reference"
            shutil.copy(folder / binary, lib / binary)
            (lib / binary).chmod(0o755)
        if args.suite.startswith("split") or args.suite=="unsupported" or args.desktop_installer:
            local = lab.ROOT / "native/split/target/release"
            for name in ("joy-boy", "joy-dns"):
                shutil.copy(local / name, lib / name)
                (lib / name).chmod(0o755)
                print("SPLIT_BUILD",name,hashlib.sha256((lib/name).read_bytes()).hexdigest(),flush=True)
        for name in ("novpn-first", "novpn-net-watch", "novpn-steam-rs"):
            print("AUX_BUILD", name, hashlib.sha256((lib / name).read_bytes()).hexdigest(), flush=True)
        digest = hashlib.sha256((lib / "novpn-core").read_bytes()).hexdigest()
        print("APP_BUILD", digest, args.suite, "kvm" if args.kvm else "tcg", flush=True)
        if args.suite in ("split-tun", "split-downloads"):
            shutil.copyfile(lab.ROOT / "tests/apps_tun.py", lib / "apps_tun.py")
        if args.suite == "split-downloads":
            import isolated_dot as dot
            fixture = args.private.resolve(strict=True)
            assert fixture.stat().st_uid == os.getuid() and fixture.stat().st_mode & 0o077 == 0
            prod = lab.ROOT / "native/novpn-diagnose"
            trial = fixture / "target/release/novpn-diagnose"
            assert dot.digest(prod) != dot.digest(trial)
            print("DIAGNOSTICS", dot.digest(prod), "TEST ONLY", dot.digest(trial), flush=True)
            for source, target in ((prod, lib / "novpn-diagnose"), (trial, root / "test-diagnose")):
                shutil.copyfile(source, target)
                target.chmod(0o755)
            for name in ("edge.key", "edge.pem", "dns.key", "dns.pem", "security.key", "security.pem",
                         "directory.key", "directory.pem"):
                shutil.copyfile(fixture / name, root / name)
                (root / name).chmod(0o600)
            dot.tls_modules(root)
            shutil.copyfile(lab.ROOT / "tests/apps_downloads.py", lib / "apps_downloads.py")
            if args.desktop_installer:
                import isolated_desktop
                isolated_desktop.install_window(root, args.desktop_installer)
        if args.suite == "desktop" and args.desktop_installer:
            import isolated_desktop
            shutil.copyfile(lab.ROOT/"native/novpn-diagnose", lib/"novpn-diagnose")
            (lib/"novpn-diagnose").chmod(0o755)
            isolated_desktop.install_window(root,args.desktop_installer)
        if args.suite == "split-session":
            shutil.copyfile(lab.ROOT / "tests/apps_session_stats.py", lib / "apps_session_stats.py")
            shutil.copyfile(lab.ROOT / "native/split/src/route.nft", lib / "route.nft")
        if args.suite=="split-pairs":
            assert not args.debug and not args.reference
            shutil.copyfile(lab.ROOT / "tests/apps_pairs.py", lib / "apps_pairs.py")
            target=lib / "control/novpn-core"
            target.parent.mkdir()
            shutil.copyfile(lab.ROOT / "results/reference/novpn-core",target)
            target.chmod(0o700)
            print("PAIR_BUILD",hashlib.sha256(target.read_bytes()).hexdigest(),flush=True)
        if args.suite=="split-live":
            shutil.copyfile(lab.ROOT / "tests/apps_live.py", lib / "apps_live.py")
        if args.suite in ("split-load","split-load-fast"):
            shutil.copyfile(lab.ROOT / "tests/apps_load.py", lib / "apps_load.py")
        for module in GUEST_MODULES:
            # The private ZIP protects source files with mode 0600. The
            # copy in the guest is also read by the test desktop user.
            shutil.copyfile(lab.ROOT / f"tests/{module}.py", lib / f"{module}.py")
        sp.run(
            [
                "rustc", "--edition=2021", "-C", "opt-level=3", "-C", "target-feature=+crt-static",
                lab.ROOT / "tests/apps_probe.rs", "-o", root / "usr/bin/app-probe",
            ],
            check=True,
        )
        (root / "apps-suite").write_text(args.suite)
        (root / "etc/novpn-apps").mkdir(mode=0o700)
        (root / "etc/nsswitch.conf").write_text(
            "passwd: files systemd\ngroup: files systemd\nhosts: resolve [!UNAVAIL=return] files dns\n"
        )
        for path in (lab.ROOT/"lab/systemd/user").glob("novpn-games.*"):
            target=root/"etc/systemd/user"/path.name
            shutil.copyfile(path,target)
            target.chmod(0o644)
        if args.suite=="split-login":
            # Real first user manager start, before any manual apps command.
            # Our small initramfs otherwise has no shutdown targets, so
            # systemd --user cannot finish the real logout transaction.
            for name in ("shutdown.target","systemd-exit.service","exit.target"):
                shutil.copyfile(Path("/usr/lib/systemd/user")/name,root/"etc/systemd/user"/name)
            with (root/"etc/systemd/system/user@.service").open("a") as out:
                out.write("\nKillMode=mixed\nTimeoutStopSec=15s\n")
            system=root/"etc/systemd/system/user@1000.service.wants"
            system.mkdir(exist_ok=True)
            (system/"novpn-split-session@1000.service").symlink_to("../novpn-split-session@.service")
            start=root/"etc/systemd/user/default.target.wants"
            start.mkdir(exist_ok=True)
            (start/"login-steam.service").symlink_to("../login-steam.service")
            (start.parent/"login-steam.service").write_text("""[Service]
Type=exec
Environment=HOME=/home/test
ExecStart=/usr/bin/steam -I /usr/local/lib/novpn/apps_split_client.py login
StandardOutput=append:/home/test/early-log
StandardError=inherit
""")
            shutil.copyfile(root/"usr/bin/python3",root/"usr/bin/steam")
            (root/"usr/bin/steam").chmod(0o755)
            shutil.copyfile(root/"usr/bin/python3",root/"usr/bin/test-strict")
            (root/"usr/bin/test-strict").chmod(0o755)
            for ext,body in {"rules":"strict\t/usr/bin/test-strict\n","steam":"on\tauto\nsteam\t/usr/bin/steam\n"}.items():
                (root/f"etc/novpn-apps/1000.{ext}").write_text(body)
        lab.boot(root, work, kernel, args.kvm, timeout=300 if args.kvm else 900)


if __name__ == "__main__":
    main()
