#!/usr/bin/env python3
"""Boot a disposable Arch guest to exercise actual cgroup BPF without host privileges.

Only the packaged kernel, a small allow-list of system utilities and a fresh
initramfs are used. No host filesystems, real adapters or external networking.
"""

import argparse
import os
import platform
import re
import shutil
import stat
import subprocess as sp
import sysconfig
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = "bash setpriv mount mkdir ls cat ip insmod grep python3 bwrap env getent sleep chmod ln nft awk sed uname readlink".split()
MODULES = "e1000 dummy nft_socket nft_ct".split()
INIT = r"""#!/usr/bin/bash
export PATH=/usr/bin:/bin NO_COLOR=1
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
exec >/dev/console 2>&1
mount -t cgroup2 none /sys/fs/cgroup
mount -t bpf bpf /sys/fs/bpf
mount -t tmpfs tmpfs /run
mkdir -p /run/novpn /run/systemd/resolve /run/dbus /run/netns
chmod 1777 /tmp
echo "NoVPN offline boot $(uname -r)"
for f in /modules/*.ko; do insmod "$f"; done
python3 -IBu /guest.py
echo "Guest exit code $?"
# Let the emulated UART flush the status line before the sysrq console message.
sleep 0.15
echo o >/proc/sysrq-trigger
echo b >/proc/sysrq-trigger
"""


def managers(root, bins, modules):
    """Minimal PID 1 and user manager. The NoVPN units are copied verbatim."""
    bins.extend(
        Path("/usr/bin") / item
        for item in "systemctl systemd-run dbus-daemon chown dirname stat rm dnsmasq ss kill id touch".split()
    )
    bins.extend(Path("/usr/lib/systemd") / name for name in ("systemd", "systemd-executor"))
    bins.extend(
        Path("/usr/lib") / name for name in ("libseccomp.so.2", "libnss_systemd.so.2", "libdl.so.2")
    )
    modules.extend(
        "veth nft_nat nft_masq nft_chain_nat nft_reject_inet nft_reject_ipv4 unix_diag inet_diag tcp_diag udp_diag".split()
    )
    for name in ("etc/systemd/system", "etc/systemd/user", "usr/local/bin", "var/tmp", "var/lib/dbus"):
        (root / name).mkdir(parents=True, exist_ok=True)
    (root / "has-systemd").touch()
    (root / "etc/nsswitch.conf").write_text(
        "passwd: files systemd\ngroup: files systemd\nhosts: resolve files dns\n"
    )
    (root / "var/tmp").chmod(0o1777)
    (root / "etc/os-release").write_text("NAME=Lab\nID=lab\n")
    (root / "etc/machine-id").write_text("1ef5033481924d7b806b36d6cf860e3b\n")
    (root / "var/lib/dbus/machine-id").symlink_to("/etc/machine-id")
    (root / "etc/protocols").write_text("tcp 6 TCP\nudp 17 UDP\nipv6-icmp 58 IPv6-ICMP\n")
    (root / "etc/systemd/system.conf").write_text(
        "[Manager]\nDefaultStandardOutput=null\nDefaultStandardError=inherit\nDefaultTimeoutStartSec=24s\n"
    )
    for kind in ("system", "user"):
        dest = root / "etc/systemd" / kind
        for path in (ROOT / "systemd" / kind).glob("novpn-*"):
            shutil.copyfile(path, dest / path.name)
        for name in (
            "basic",
            "sysinit",
            "sockets",
            "timers",
            "paths",
            "network-online",
            "local-fs",
            "default",
        ):
            (dest / f"{name}.target").write_text(
                f"[Unit]\nDescription=Test {name}\nDefaultDependencies=no\n"
            )
    (root / "etc/systemd/system/boot.service").write_text("""[Unit]
Description=Offline NoVPN integration
DefaultDependencies=no
[Service]
Type=exec
Environment=PATH=/usr/bin:/bin
ExecStart=/usr/bin/bash /boot-test
StandardOutput=tty
StandardError=inherit
""")
    for unit, name in (
        ("novpn-dns", "dns"),
        ("novpn-steam@", "steam"),
        ("novpn-traffic@", "meter"),
        ("novpn-network", "network"),
        ("novpn-maintain", "maintain"),
        ("novpn-domains", "domains"),
    ):
        logs = root / f"etc/systemd/system/{unit}.service.d"
        logs.mkdir()
        (logs / "console.conf").write_text(
            f"[Service]\nStandardOutput=append:/run/{name}.log\nStandardError=inherit\n"
        )
        if name in ("maintain", "domains"):
            (logs / "count.conf").write_text(
                f"[Service]\nExecStartPost=/usr/bin/bash -c 'echo ok >>/run/novpn/{name}.ok'\n"
            )
    (root / "etc/systemd/system/default.target").write_text("[Unit]\nWants=boot.service\n")
    (root / "etc/systemd/system/user@.service").write_text("""[Unit]
Description=Disposable manager for UID %i
[Service]
Type=notify
User=%i
Environment=HOME=/home/test XDG_RUNTIME_DIR=/run/user/%i DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%i/bus
ExecStart=/usr/lib/systemd/systemd --user
Slice=user-%i.slice
Delegate=yes
DelegateSubgroup=init.scope
""")
    (root / "etc/systemd/user/default.target").write_text(
        "[Unit]\nWants=dbus.service novpn-anchor.service\n"
    )
    (root / "etc/systemd/user/dbus.socket").write_text("""[Unit]
Description=Lab session bus
DefaultDependencies=no
[Socket]
ListenStream=%t/bus
""")
    (root / "etc/systemd/user/dbus.service").write_text("""[Unit]
Description=Private lab session bus
Requires=dbus.socket
After=dbus.socket
DefaultDependencies=no
[Service]
ExecStart=/usr/bin/dbus-daemon --nofork --nopidfile --config-file=/etc/lab-bus.conf
""")
    (root / "etc/lab-bus.conf").write_text("""<busconfig>
<type>session</type><listen>systemd:</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy>
</busconfig>
""")
    def guest_program(source, destination):
        # The ZIP or the unpacker's umask may restrict permissions to the
        # owner. Only files inside the private guest need to be executable
        # by the service user and the unprivileged client.
        shutil.copyfile(source, destination)
        destination.chmod(0o755)

    for file in (
        "novpn-route",
        "novpn-dns-rules",
        "novpn-steam-watch",
        "steam-bridge",
        "novpn-steam-shell",
    ):
        guest_program(ROOT / "bin" / file, root / "usr/local/lib/novpn" / file)
    guest_program(ROOT / "bin/novpn", root / "usr/local/bin/novpn")
    guest_program(ROOT / "bin/viavpn", root / "usr/local/bin/viavpn")
    shutil.copyfile(ROOT / "tests/route_guest.py", root / "usr/local/lib/novpn/route_guest.py")
    shutil.copyfile(ROOT / "tests/network_guest.py", root / "usr/local/lib/novpn/network_guest.py")
    shutil.copyfile(ROOT / "tests/recovery_guest.py", root / "usr/local/lib/novpn/recovery_guest.py")
    hook = root / "etc/NetworkManager/dispatcher.d/50-novpn"
    hook.parent.mkdir(parents=True, exist_ok=True)
    guest_program(ROOT / "networkmanager/50-novpn", hook)
    guest_program(ROOT / "bin/novpn-desktop", root / "usr/local/bin/novpn-desktop")
    shutil.copyfile(ROOT / "gui/rules.py", root / "usr/local/lib/novpn/rules.py")
    apps = root / "usr/share/applications"
    apps.mkdir(parents=True, exist_ok=True)
    for name, cmd in (("t", "qbittorrent"), ("vpn", "AmneziaVPN"), ("box", "pinokio")):
        (apps / f"{name}.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName={name}\nExec={cmd} %U\n"
        )
    (root / "etc/novpn-dns.conf").write_text(
        (ROOT / "novpn-dns.conf.in").read_text().replace("{{IFACE}}", "labWan")
    )
    (root / "boot-test").write_text(INIT[INIT.index("python3 -IBu") :])
    (root / "init").write_text(
        INIT[: INIT.index("python3 -IBu")]
        + """mkdir -p /run/user/1000
chown 1000:1000 /run/user/1000
chmod 700 /run/user/1000
export SYSTEMD_COLORS=0 SYSTEMD_URLIFY=0 SYSTEMD_TINT_BACKGROUND=0 SYSTEMD_OSC_CONTEXT=0
exec /usr/lib/systemd/systemd --system --log-target=console --show-status=no --crash-action=reboot
"""
    )


def image(root, observer, systemd, *, extra_tools=(), mark_only=False):
    for sub in (
        "dev",
        "proc",
        "sys",
        "run",
        "etc",
        "usr/bin",
        "usr/lib",
        "usr/local/lib/novpn",
        "tmp",
        "home/test",
        "root",
        "modules",
        "var",
    ):
        (root / sub).mkdir(parents=True, exist_ok=True)
    for link, to in (
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
        ("usr/lib64", "lib"),
        ("var/run", "/run"),
        ("bin/sh", "bash"),
        ("etc/resolv.conf", "/run/systemd/resolve/stub-resolv.conf"),
    ):
        (root / link).symlink_to(to)
    (root / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\ntest:x:1000:1000::/home/test:/bin/bash\n"
    )
    (root / "etc/group").write_text("root:x:0:\ntest:x:1000:\n")
    (root / "etc/nsswitch.conf").write_text("passwd: files\ngroup: files\nhosts: resolve files dns\n")
    (root / "etc/hosts").write_text("127.0.0.1 localhost\n")
    (root / "init").write_text(INIT)
    (root / "init").chmod(0o755)
    (root / "novpn-lab").touch()
    py = Path(sysconfig.get_path("stdlib"))
    ignore = shutil.ignore_patterns(
        "site-packages", "__pycache__", "test", "tests", "idlelib", "lib-dynload", "ensurepip"
    )
    pyt = root / py.relative_to("/")
    shutil.copytree(py, pyt, ignore=ignore)
    (pyt / "lib-dynload").mkdir()
    bins = [Path("/usr/bin") / name for name in (*TOOLS, *extra_tools)]
    selected = ["nft_socket", "nft_ct"] if mark_only else MODULES.copy()
    if systemd:
        managers(root, bins, selected)
    bindings = [] if mark_only else list((py / "site-packages").glob("libtorrent.*.so"))
    bins.extend(bindings)
    if bindings:
        (root / "has-libtorrent").touch()
    if (
        not mark_only
        and Path("/usr/bin/qbittorrent").is_file()
        and Path("/usr/lib/qt6/plugins/platforms/libqoffscreen.so").is_file()
    ):
        bins.extend([Path("/usr/bin/qbittorrent"), Path("/usr/lib/qt6/plugins/platforms/libqoffscreen.so")])

        bins.extend(Path("/usr/lib/qt6/plugins/tls").glob("libqopensslbackend.so"))
        (root / "etc/fonts").mkdir()
        (root / "etc/fonts/fonts.conf").write_text(
            "<fontconfig><dir>/usr/share/fonts</dir><cachedir>/tmp/fonts</cachedir></fontconfig>"
        )
        font = Path("/usr/share/fonts/TTF/DejaVuSans.ttf")
        if font.exists():
            (root / "usr/share/fonts").mkdir(parents=True)
            shutil.copyfile(font, root / "usr/share/fonts/DejaVuSans.ttf")
    locale = Path("/usr/lib/locale/C.utf8")
    if locale.is_dir():
        shutil.copytree(locale, root / locale.relative_to("/"))
    for name in (
        "_ctypes",
        "_socket",
        "select",
        "fcntl",
        "math",
        "zlib",
        "_struct",
        "_posixsubprocess",
        "binascii",
        "_random",
        "_hashlib",
        "_json",
        "_bisect",
        "array",
        "unicodedata",
        "_datetime",
        "_opcode",
        "termios",
        "_contextvars",
        "grp",
        "_decimal",
        "_typing",
        "_heapq",
        "resource",
        "_sha2",
        "_blake2",
        "mmap",
        "unicodedata",
        "_multiprocessing",
        "_queue",
        "_compression",
        "pyexpat",
        "readline",
        "_uuid",
    ):
        bins.extend((py / "lib-dynload").glob(name + ".*.so"))
    bins.extend([Path("/usr/lib/libidn2.so.0"), Path("/usr/lib/libjansson.so.4")])
    out = sp.check_output(["ldd", *map(str, bins)], text=True)
    libs = {Path(p) for p in re.findall(r"(/[^\s]+) \(0x[0-9a-f]+\)", out)}
    for path in [*bins, *libs]:
        if not str(path).startswith(("/lib", "/usr/lib", "/usr/bin/")):
            raise ValueError(f"unexpected system library {path}")
        dest = root / path.relative_to("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
        dest.chmod(0o755)
    # Count only full service audits. The guest's own checks call the
    # untouched executable directly, so their reads do not affect the count.
    nft = root / "usr/bin/nft"
    nft.rename(nft.with_name("nft-real"))
    nft.write_text("""#!/usr/bin/bash
# Keep the independent CLI on the real library even in the fallback test.
unset LD_LIBRARY_PATH
if [[ "$*" == "list chain inet novpn steam1000" ]]; then echo audit >>/run/nft-audits; fi
# Guest-only rendezvous. Add a process just after checking membership and
# before the first ruleset commit. Keep the wait bounded even on test failure.
if [[ "$*" == "list chain inet novpn session" && -e /run/pause-steam-commit ]]; then
    echo waiting >/run/commit-paused
    for ((i=0;i<100;i++)); do
        [[ ! -e /run/pause-steam-commit ]] && break
        /usr/bin/sleep 0.05
    done
fi
exec /usr/bin/nft-real "$@"
""")
    nft.chmod(0o755)
    modules = []
    for module in selected:
        result = sp.run(
            ["modprobe", "--show-depends", "--config=/dev/null", module], capture_output=True, text=True
        )
        for line in result.stdout.splitlines():
            if line.startswith("insmod "):
                path = Path(line.split()[1])
                if path not in modules and path.is_file():
                    modules.append(path)
    for i, path in enumerate(modules):
        dest = root / f"modules/{i:03}.ko"
        if path.suffix == ".zst":
            with dest.open("wb") as file:
                sp.run(["zstd", "-qd", "-c", str(path)], stdout=file, check=True)
        else:
            shutil.copyfile(path, dest)
    shutil.copyfile(ROOT / "tests/kernel_guest.py", root / "guest.py")
    lib = root / "usr/local/lib/novpn"
    if not systemd and not mark_only:
        # Legacy migration oracle used exclusively by native_entrypoints().
        shutil.copy(ROOT / "tests/fixtures/novpn-bpf-rc8.py", lib / "novpn-bpf")
    shutil.copyfile(observer, lib / "novpn-steam-rs")
    (lib / "novpn-steam-rs").chmod(0o755)
    shutil.copyfile(ROOT / "novpn.conf", root / "etc/novpn.conf")
    for item in root.rglob("*"):
        if not item.is_symlink() and item.is_file() and item.stat().st_mode & (stat.S_ISUID | stat.S_ISGID):
            raise ValueError("unexpected setuid executable")


def build_nft_probe(root):
    """Instrument the observer only, in the offline guest. No changes to its binary."""
    directory = root / "lab-api"
    directory.mkdir()
    sp.run(
        [
            "cc",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-shared",
            str(ROOT / "tests/nft_probe.c"),
            "-ldl",
            "-o",
            directory / "libnftables.so.1",
        ],
        check=True,
    )
    # A library missing the required symbols must select the CLI fallback.
    missing = root / "lab-noapi"
    missing.mkdir()
    (missing / "libnftables.so.1").symlink_to("../usr/lib/libc.so.6")


def build_probe(root):
    game = root / "usr/bin/game"
    sp.run(
        ["cc", "-O2", "-Wall", "-Wextra", "-Werror", str(ROOT / "tests/first_probe.c"), "-o", game],
        check=True,
    )
    for name in ("bgmod", "gamemoderun", "reaper"):
        game.with_name(name).symlink_to("game")


def prepare_launcher(root, launcher=None):
    wrapper = root / "usr/bin/steam-launch-wrapper"
    if launcher is not None:
        # This optional local binary never enters a release or runs on the host.
        if not launcher.is_file() or launcher.stat().st_size > 8 * 1024 * 1024:
            raise ValueError("invalid test launcher")
        build_probe(root)
        shutil.copyfile(launcher, wrapper)
        (root / "has-launcher").touch()
    else:
        wrapper.write_text("""#!/usr/bin/bash
set -eu
scope=$STEAM_LAUNCH_WRAPPER_SCOPE
while [[ $1 != -- ]]; do
    case $1 in
        --scope) scope=1 ;;
        --no-scope) scope=0 ;;
        --no-journal) ;;
        *) exit 2 ;;
    esac
    shift
done
shift
if [[ $scope == 1 ]]; then
    exec /usr/bin/systemd-run --user --scope --quiet --collect --slice=app.slice --unit="app-steam-app$SteamAppId-$$" -- "$@"
fi
exec "$@"
""")
    wrapper.chmod(0o755)


def run(
    folder,
    kernel,
    observer,
    systemd,
    *,
    first=None,
    launcher=None,
    kvm=False,
    net_watch=None,
    failures=False,
    handover=False,
    maintenance=False,
):
    folder = folder.resolve()
    root = folder / "root"
    root.mkdir()
    extras = ("flock", "rmdir", "systemd-stdio-bridge") if maintenance else ()
    image(root, observer, systemd, extra_tools=extras)
    if maintenance:
        shutil.copyfile(ROOT / "tests/maintenance_guest.py", root / "maintenance_guest.py")
        shutil.copyfile(ROOT / "uninstall.sh", root / "uninstall.sh")
        shutil.copyfile(ROOT / "VERSION", root / "usr/local/lib/novpn/VERSION")
        diagnose = root / "usr/local/lib/novpn/novpn-diagnose"
        shutil.copyfile(observer.with_name("novpn-diagnose"), diagnose)
        diagnose.chmod(0o755)
    if handover:
        (root / "test-handover").touch()
        (root / "etc/systemd/system/novpn-dns.service.d/pause.conf").write_text(
            "[Service]\nExecStartPre=+/usr/bin/bash -c 'if test -e /run/pause-dns; then echo ready >/run/paused-dns; sleep 1.5; fi'\n"
        )
        shutil.copyfile(ROOT / "tests/handover_guest.py", root / "usr/local/lib/novpn/handover_guest.py")
    if failures:
        (root / "test-failures").touch()
    if not systemd:
        build_nft_probe(root)
    core = observer.with_name("novpn-core")
    # Match the installer in the disposable guest. The staging directory
    # can be private (0700), but DynamicUser services also execute the core.
    guest_core = root / "usr/local/lib/novpn/novpn-core"
    shutil.copyfile(core, guest_core)
    guest_core.chmod(0o755)
    if systemd:
        check = first or observer.with_name("novpn-first")
        listener = net_watch or observer.with_name("novpn-net-watch")
        shutil.copyfile(listener, root / "usr/local/lib/novpn/novpn-net-watch")
        (root / "usr/local/lib/novpn/novpn-net-watch").chmod(0o755)
        shutil.copyfile(check, root / "usr/local/lib/novpn/novpn-first")
        (root / "usr/local/lib/novpn/novpn-first").chmod(0o755)
        prepare_launcher(root, launcher)
    boot(root, folder, kernel, kvm, timeout=220 if failures else 125)


def boot(root, folder, kernel, kvm, timeout=125):
    archive = folder / "lab.cpio.zst"
    cmd = "set -eo pipefail; find . -print0 | cpio --quiet --null --owner=0:0 -o -H newc | zstd -1 -q"
    with archive.open("wb") as output:
        sp.run(["bash", "-c", cmd], cwd=root, stdout=output, check=True)
    args = [
        "qemu-system-x86_64",
        "-no-user-config",
        "-nodefaults",
        "-display",
        "none",
        "-no-reboot",
        "-serial",
        "stdio",
        "-m",
        "1100",
        "-cpu",
        "host" if kvm else "max",
        "-accel",
        "kvm" if kvm else "tcg,thread=multi",
        "-smp",
        "2",
        "-kernel",
        str(kernel),
        "-initrd",
        str(archive),
        "-append",
        "console=ttyS0,115200 rdinit=/init quiet loglevel=3 panic=-1 novpn.lab=1",
    ]
    if (root / "test-no-bpf-lsm").is_file():
        # Negative compatibility case for a guest kernel without BPF LSM.
        args[-1] += " lsm=landlock,lockdown,yama"
    # Offline-only hub, with an optional second physical uplink.
    for i in range(3 if (root / "test-handover").exists() else 2):
        args.extend(
            [
                "-netdev",
                f"hubport,id=card{i},hubid=0",
                "-device",
                f"e1000,netdev=card{i},mac=52:54:00:ab:cd:0{i}",
            ]
        )
    result = sp.run(args, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=timeout, text=True, errors="replace")
    print(result.stdout)
    if (
        result.returncode
        or "Guest exit code 0" not in result.stdout
        or "PASS offline kernel" not in result.stdout
    ):
        raise SystemExit("VM test failed")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observer", type=Path)
    parser.add_argument(
        "--systemd", action="store_true", help="boot both service managers and actual NoVPN units"
    )
    parser.add_argument(
        "--kernel", type=Path, default=Path("/usr/lib/modules") / platform.release() / "vmlinuz"
    )
    parser.add_argument("--first", type=Path, help="novpn-first binary, defaults to sibling of observer")
    parser.add_argument("--net-watch", type=Path, help="novpn-net-watch binary (defaults to sibling)")
    parser.add_argument(
        "--steam-launcher", type=Path, help="optional local Steam launcher for guest-only testing"
    )
    parser.add_argument("--kvm", action="store_true", help="hardware acceleration for the disposable VM")
    parser.add_argument(
        "--failures",
        action="store_true",
        help="kill and freeze the guest listener, lose routes and test both paths",
    )
    parser.add_argument(
        "--handover",
        action="store_true",
        help="exercise native configuration, rollback and changing physical uplink",
    )
    parser.add_argument("--maintenance", action="store_true", help="test diagnostics and removal with real guest services")
    ns = parser.parse_args()
    if ns.maintenance and (not ns.systemd or ns.handover or ns.failures):
        parser.error("--maintenance requires --systemd in a separate guest")
    if ns.handover and (not ns.systemd or ns.failures):
        parser.error("--handover requires --systemd and a separate run from --failures")
    if (ns.steam_launcher or ns.first or ns.net_watch or ns.failures) and not ns.systemd:
        parser.error("--steam-launcher, --first and --net-watch require --systemd")
    if os.getuid() == 0 or platform.machine() != "x86_64":
        raise SystemExit("Run as a regular user on x86-64 Linux")
    with tempfile.TemporaryDirectory(prefix="novpn-lab-") as directory:
        run(
            Path(directory),
            ns.kernel.resolve(strict=True),
            ns.observer.resolve(strict=True),
            ns.systemd,
            first=ns.first,
            net_watch=ns.net_watch,
            failures=ns.failures,
            handover=ns.handover,
            maintenance=ns.maintenance,
            launcher=ns.steam_launcher,
            kvm=ns.kvm,
        )


if __name__ == "__main__":
    main()
