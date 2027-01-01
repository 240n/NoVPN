"""Measure network services and launch costs of a supported, trusted Linux kit in offline KVM.

Both builds use the same two offline NICs and an active test VPN, with the
same systemd accounting slice. No installer is executed on the host. A tiny
ExecStartPost counter is included for each successful worker invocation.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import platform
import re
import subprocess as sp
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import isolated_kernel as lab


NATIVE_CORE = ("v2.2.0-rc.1", "v2.2.0", "v2.2.1", "v2.2.2", "v2.2.3", "v2.2.4", "v2.3.0-rc.1", "v2.3.0", "v2.3.1", "v2.3.2-rc.1", "v2.3.2-rc.2", "v2.3.2-rc.3", "v2.3.2-rc.4", "v2.3.2-rc.5", "v2.3.2-rc.7", "v2.3.2-rc.8", "v2.3.2-rc.9", "v2.3.2", "v2.4.0-rc.3", "v2.4.0-rc.4", "v2.4.0-rc.5", "v2.4.0", "v2.4.1-rc.1", "v2.4.1", "v2.5.0-rc.1", "v2.5.0", "v2.5.1", "v2.6.0", "v2.6.1", "v2.6.2", "v2.6.3")


def system_bus(root, units):
    """Provide an isolated system bus so rc.8's unprivileged is-active check succeeds."""
    (units / "dbus.socket").write_text("""[Unit]
Description=Guest system bus socket
DefaultDependencies=no
[Socket]
ListenStream=/run/dbus/system_bus_socket
""")
    (units / "dbus.service").write_text("""[Unit]
Description=Guest system bus
DefaultDependencies=no
Requires=dbus.socket
After=dbus.socket
[Service]
ExecStart=/usr/bin/dbus-daemon --nofork --nopidfile --config-file=/etc/lab-system-bus.conf
StandardError=tty
""")
    (root / "etc/lab-system-bus.conf").write_text("""<busconfig>
<type>system</type><listen>systemd:</listen><auth>EXTERNAL</auth>
<policy context="default">
  <allow user="root"/><allow user="test"/>
  <allow send_destination="org.freedesktop.DBus"/>
  <allow send_destination="org.freedesktop.systemd1"/>
  <allow receive_sender="*"/>
</policy>
<policy user="root"><allow send_destination="*"/><allow own="*"/></policy>
</busconfig>
""")
    (units / "boot.service.d").mkdir()
    (units / "boot.service.d/bus.conf").write_text("[Unit]\nRequires=dbus.service\nAfter=dbus.service\n")


def measure(
    installer,
    folder,
    seconds,
    kernel,
    disable_watchdog=False,
    traffic=False,
    events=0,
    whole=False,
    meter=False,
    launches=0,
):
    raw = installer.read_bytes()
    blob = base64.b64decode(raw.split(b"<<'NOVPN_PAYLOAD'\n")[1].split(b"\nNOVPN_PAYLOAD\n")[0])
    digest = re.search(rb"(?m)^digest='([0-9a-f]{64})'$", raw[:2048])
    if not digest or hashlib.sha256(blob).hexdigest() != digest[1].decode():
        raise ValueError("invalid installer checksum")
    root = folder / "root"
    root.mkdir()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:

        def entry(name):
            item = tar.getmember(name)
            if not item.isfile() or item.size > 4 * 1024**2:
                raise ValueError(name)
            return tar.extractfile(item).read()

        version = entry("VERSION").decode().strip()
        if version not in ("v2.1.0-rc.6", "v2.1.0-rc.7", "v2.1.0-rc.8", *NATIVE_CORE):
            raise ValueError("expected a supported Linux kit starting with 2.1 rc.6")
        old = version.endswith(".6")
        observer = folder / "novpn-steam-rs"
        observer.write_bytes(entry("native/novpn-steam-rs"))
        lab.image(root, observer, True)
        lib = root / "usr/local/lib/novpn"
        units = root / "etc/systemd/system"
        worker = "native/novpn-core" if version in NATIVE_CORE else "lib/network.py"
        for name in ("bin/novpn-route", "bin/novpn-dns-rules", worker):
            dest = lib / Path(name).name
            dest.write_bytes(entry(name))
            dest.chmod(0o644 if name.endswith(".py") else 0o755)
        hook = root / "etc/NetworkManager/dispatcher.d/50-novpn"
        hook.write_bytes(entry("networkmanager/50-novpn"))
        (root / "etc/novpn.conf").write_bytes(entry("novpn.conf"))
        (root / "etc/novpn-dns.conf").write_bytes(
            entry("novpn-dns.conf.in").replace(b"{{IFACE}}", b"labWan")
        )
        target = "novpn-maintain.timer" if old else "novpn-network.service"
        common = [
            "novpn-route.service",
            "novpn-dns.service",
            "novpn-maintain.service",
            "novpn-mark@.service",
        ]
        for name in [*common, target]:
            (units / name).write_bytes(entry("systemd/system/" + name))
        if whole:
            system_bus(root, units)
            if version not in ("v2.1.0-rc.8", *NATIVE_CORE):
                raise ValueError("Whole-service bench needs a supported release starting with 2.1 rc.8")
            for name in ("novpn-steam@.service", "novpn-traffic@.service", "novpn-traffic@.socket"):
                (units / name).write_bytes(entry("systemd/system/" + name))
            for name in ("novpn-steam-watch", "steam-bridge", "novpn-steam-shell"):
                (lib / name).write_bytes(entry("bin/" + name))
            if version == "v2.1.0-rc.8":
                for name in ("traffic.py", "game_state.py"):
                    (lib / name).write_bytes(entry("lib/" + name))
        if launches:
            sp.run(
                [
                    "cc",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    str(Path(__file__).with_name("cli_probe.c")),
                    "-o",
                    str(root / "usr/bin/cli-probe"),
                ],
                check=True,
            )
        if traffic or launches:
            for name in ("novpn", "viavpn"):
                (root / "usr/local/bin" / name).write_bytes(entry("bin/" + name))
            (lib / "novpn-first").write_bytes(entry("native/novpn-first"))
            (lib / "novpn-first").chmod(0o755)
        if not old:
            (lib / "novpn-net-watch").write_bytes(entry("native/novpn-net-watch"))
            (lib / "novpn-net-watch").chmod(0o755)
            (units / "novpn-domains.service").write_bytes(entry("systemd/system/novpn-domains.service"))
    (units / "novpnbench.slice").write_text("[Unit]\nDescription=Idle network CPU measurement\n")
    measured = ["maintain", "network", "domains"]
    if whole:
        measured += ["dns", "steam@", "traffic@"]
    for unit in measured:
        (units / f"novpn-{unit}.service.d/measure.conf").write_text("[Service]\nSlice=novpnbench.slice\n")
    if disable_watchdog:
        if old:
            raise ValueError("timer-only kit has no watchdog")
        (units / "novpn-network.service.d/control.conf").write_text("[Service]\nWatchdogSec=0\n")
    params = {
        "unit": target,
        "version": version,
        "seconds": seconds,
        "disable_watchdog": disable_watchdog,
        "traffic": traffic,
        "events": events,
        "whole": whole,
        "meter": meter,
        "launches": launches,
        "installer_sha256": hashlib.sha256(raw).hexdigest(),
    }
    (root / "idle-network.json").write_text(json.dumps(params))
    log = lab.boot(root, folder, kernel, True, timeout=seconds + 100 + 4 * events + 2 * launches)
    line = next(s for s in log.splitlines() if s.startswith("NETWORK_BENCH "))
    return json.loads(line.split(" ", 1)[1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installer", type=Path)
    parser.add_argument("--seconds", type=int, default=140)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--disable-watchdog", action="store_true", help="control run inside the VM only")
    parser.add_argument("--traffic", action="store_true", help="120 UDP echoes/s on each of two paths")
    parser.add_argument(
        "--events", type=int, default=0, help="measure repair of a deleted IPv4 route, up to 100 times"
    )
    parser.add_argument("--whole", action="store_true", help="include the active Steam and DNS services")
    parser.add_argument("--meter", action="store_true", help="connect a reader to the real traffic meter")
    parser.add_argument(
        "--launches", type=int, default=0, help="cycles of direct, via and nested CLI launches"
    )
    args = parser.parse_args()
    if args.launches and (not args.whole or args.traffic or args.events or not 1 <= args.launches <= 64):
        parser.error("--launches needs --whole and 1..64 iterations, without --traffic or --events")
    if args.meter and (not args.whole or not args.traffic or args.seconds < 8):
        parser.error("--meter requires --traffic --whole and at least 8 seconds")
    if not 0 <= args.events <= 100 or (args.events and args.traffic):
        parser.error("--events requires 1..100 and a separate run from --traffic")
    if os.getuid() == 0 or platform.machine() != "x86_64" or not 1 <= args.seconds <= 1800:
        parser.error("Use an ordinary user on x86-64, 1 to 1800 seconds")
    kernel = Path("/usr/lib/modules") / platform.release() / "vmlinuz"
    with tempfile.TemporaryDirectory(prefix="novpn-idle-") as tmp:
        result = measure(
            args.installer,
            Path(tmp),
            args.seconds,
            kernel,
            args.disable_watchdog,
            args.traffic,
            args.events,
            args.whole,
            args.meter,
            args.launches,
        )
    if args.output:
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
