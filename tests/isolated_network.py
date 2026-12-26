#!/usr/bin/env python3
"""Exercise the native routing and DNS policy on three guest-only NICs.

An offline Linux VM permits testing the real systemd services, physical
adapter checks, unprivileged user, nftables and DNS sockets without patching
system paths. The actual tests live in handover_guest.py, kernel_guest.py,
network_guest.py and route_guest.py. No host routing changes or installation.
"""

import argparse
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "packaging"), str(ROOT / "tests")]
import build_native
import isolated_kernel as lab


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--observer", type=Path, help="trusted observer with optional sibling release binaries"
    )
    parser.add_argument(
        "--kernel", type=Path, default=Path("/usr/lib/modules") / platform.release() / "vmlinuz"
    )
    parser.add_argument(
        "--handover-only", action="store_true", help="skip the normal routing and DNS/Steam suite"
    )
    opts = parser.parse_args()
    if os.getuid() == 0 or platform.machine() != "x86_64":
        parser.error("Use an ordinary user on x86-64 with KVM")
    kernel = opts.kernel.resolve(strict=True)
    tag = (ROOT / "VERSION").read_text().strip()
    with tempfile.TemporaryDirectory(prefix="novpn-offline-net-") as raw:
        base = Path(raw)
        observer = base / "novpn-steam-rs"
        for binary in build_native.PROGRAMS:
            dest = base / Path(binary).name
            source = None
            if opts.observer:
                source = opts.observer.resolve(strict=True)
                if dest != observer:
                    source = source.with_name(dest.name)
            if source and source.is_file():
                shutil.copyfile(source, dest)
            else:
                dest.write_bytes(build_native.payload(tag, binary))
            dest.chmod(0o755)
        for handover in [True] if opts.handover_only else [True, False]:
            folder = base / ("handover" if handover else "systemd")
            folder.mkdir()
            lab.run(folder, kernel, observer, True, kvm=True, handover=handover)


if __name__ == "__main__":
    main()
