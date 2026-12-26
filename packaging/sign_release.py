"""Sign an already built installer with the maintainer's own OpenSSH key."""

import argparse
import re
import subprocess as sp
from pathlib import Path

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installer", type=Path)
    parser.add_argument("--key", type=Path, required=True)
    args = parser.parse_args()
    version = re.search(
        rb"(?m)^version='(v\d+\.\d+\.\d+(?:-rc\.\d+)?)'$", args.installer.read_bytes()[:4096]
    )
    if not version or args.installer.name != "NoVPN-Linux.sh":
        parser.error("Укажите собранный NoVPN-Linux.sh.")
    if Path(str(args.installer) + ".sig").exists():
        parser.error("Для этого файла уже есть подпись.")
    sp.run(
        [
            "ssh-keygen",
            "-Y",
            "sign",
            "-f",
            str(args.key.resolve()),
            "-n",
            "novpn-linux-" + version[1].decode(),
            str(args.installer.resolve()),
        ],
        check=True,
    )
