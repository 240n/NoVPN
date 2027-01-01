"""Reproducible single-file Qt client. No installed Python packages are bundled."""

import argparse
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER = b"""#!/bin/sh
exec /usr/bin/python3 -I "$0" "$@"
exit 1
"""
MAIN = """import sys
if sys.argv[1:] == ['--version']:
    import zipfile
    with zipfile.ZipFile(sys.argv[0]) as z:
        print('NoVPN Desktop', z.read('VERSION').decode().strip())
    sys.exit(0)
try:
    from manager import main
except ModuleNotFoundError as e:
    if 'PySide6' not in e.name:
        raise
    import shutil, subprocess
    import os
    code = next((os.environ[k] for k in ("LC_ALL", "LC_MESSAGES", "LANG") if os.getenv(k)), "C")
    if code.lower().split("_")[0].split(".")[0] in ("ru", "c", "posix"):
        msg = "Для NoVPN нужны Qt 6 и PySide6. В Arch Linux установите pyside6, qt6-declarative и qt6-svg."
    else:
        msg = "NoVPN requires Qt 6 and PySide6. On Arch Linux, install pyside6, qt6-declarative and qt6-svg."
    if shutil.which('kdialog'):
        subprocess.run(['kdialog','--error',msg])
    sys.exit(msg)
sys.exit(main())
"""
FILES = [
    "gui/" + name
    for name in (
        "manager.py",
        "i18n.py",
        "en.json",
        "joy.py",
        "route_meter.py",
        "diagnostics.py",
        "integrity.py",
        "maintenance.py",
        "rules.py",
        "library.py",
        "updates.py",
        "release_http.py",
        "update_exit.py",
        "monitor.py",
        "Main.qml",
        "logo.svg",
    )
]
FILES += ["LICENSE", "uninstall.sh", "bin/steam-bridge", "lib/network.py", "lib/traffic.py", "lib/game_state.py"]


def package(version, installer_digest="", diagnostic=None, extra=None):
    stream = io.BytesIO()
    stream.write(HEADER)
    with zipfile.ZipFile(stream, "w") as archive:

        def add(name, data):
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)

        add("__main__.py", MAIN)
        add("VERSION", version + "\n")
        add("installer.sha256", installer_digest)
        if diagnostic is not None:
            add("novpn-diagnose", diagnostic)
        for name, payload in (extra or {}).items():
            add(name, payload)
        for name in FILES:
            path = ROOT / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(name)
            add(path.name, path.read_bytes())
    return stream.getvalue()


def installed(version, helpers):
    manifest = {n:hashlib.sha256(helpers[n]).hexdigest()
                for n in ("joy-boy", "joy-shell", "joy-dns")}
    return package(version, extra={"joy-manifest.json": json.dumps(manifest, sort_keys=True)})


def build(dest, version=None, installer=None):
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / "NoVPN-Desktop.sh"
    version = version or (ROOT / "VERSION").read_text().strip()
    digest = hashlib.sha256(installer.read_bytes()).hexdigest() if installer else ""
    sys.path.insert(0, str(ROOT / "packaging"))
    import build_native
    target.write_bytes(package(version, digest, build_native.payload(version, build_native.DIAG_BINARY)))
    target.chmod(0o755)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument(
        "--installer", type=Path, help="Link this exact local installer to the portable preview."
    )
    args = parser.parse_args()
    print(build(args.output, installer=args.installer))
