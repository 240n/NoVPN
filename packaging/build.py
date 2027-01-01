"""Build the reproducible, self-contained Linux installer."""

import argparse
import base64
import gzip
import hashlib
import io
import re
import sys
import tarfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_gui
import build_native

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "gui"), str(ROOT / "lib")]
import integrity

FILES = """
install.py install.sh uninstall.sh novpn.conf novpn-dns.conf.in VERSION
packaging/build_gui.py packaging/build_native.py gui/novpn-manager.desktop
bin/novpn bin/viavpn bin/novpn-desktop bin/novpn-route
bin/novpn-steam-shell bin/novpn-steam-watch bin/novpn-dns-rules bin/steam-bridge
lib/network.py lib/traffic.py networkmanager/50-novpn
systemd/system/novpn-dns.service systemd/system/novpn-mark@.service
systemd/system/novpn-route.service systemd/system/novpn-steam@.service
systemd/system/novpn-torrent@.socket systemd/system/novpn-torrent@.service
systemd/system/novpn-traffic@.socket systemd/system/novpn-traffic@.service
systemd/system/novpn-network.service systemd/system/novpn-domains.service
systemd/system/novpn-maintain.service systemd/system/novpn-resume.service
systemd/user/novpn-anchor.service systemd/user/novpn.slice systemd/user/novpn-systemdns.slice
""".split()
FILES = sorted(set(FILES + build_gui.FILES + list(build_native.PROGRAMS) +
                   list(integrity.extension()) + ["packaging/addon_install.py"]))


def build_check(version, dest):
    binary = build_native.payload(version, build_native.BINARY)
    buffer = io.BytesIO()
    buffer.write(build_gui.HEADER)
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, data in {
            "__main__.py": (ROOT / "packaging/observer_check.py").read_bytes(),
            "LICENSE": (ROOT / "LICENSE").read_bytes(),
            "VERSION": version + "\n",
            "novpn-steam-rs": binary,
            "observer.sha256": hashlib.sha256(binary).hexdigest(),
        }.items():
            bundle.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    path = dest / "NoVPN-Rust-Check.sh"
    path.write_bytes(buffer.getvalue())
    path.chmod(0o755)
    return path


def build(version, dest):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?", version):
        raise ValueError("Expected vMAJOR.MINOR.PATCH")
    if version != (ROOT / "VERSION").read_text().strip():
        raise ValueError("The release tag must match the repository VERSION.")
    raw = io.BytesIO()
    contents = {}
    for name in FILES:
        path = ROOT / name
        if name in build_native.PROGRAMS:
            contents[name] = build_native.payload(version, name)
        else:
            if not path.is_file() or path.is_symlink():
                raise ValueError(name)
            contents[name] = (version + "\n").encode() if name == "VERSION" else path.read_bytes()
    # Ship the exact installed ZipApp. zlib versions on the user's machine
    # must not change its checksum relative to the signed release.
    contents[integrity.MANAGER] = build_gui.installed(
        version, {Path(n).name:contents[n] for n in build_native.PROGRAMS})
    fixed = {path: (contents[src], mode) for src, (path, mode) in integrity.layout().items()}
    contents["integrity.json"] = integrity.make_index(version, fixed)
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(contents.items()):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = (
                0o755
                if name in build_native.PROGRAMS
                or name.startswith(("bin/", "networkmanager/"))
                or name.endswith(".sh")
                else 0o644
            )
            archive.addfile(entry, io.BytesIO(data))
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    blob = buf.getvalue()
    template = (ROOT / "packaging" / "setup.sh.in").read_text()
    script = template.replace("@@VERSION@@", version).replace(
        "@@SHA256@@", hashlib.sha256(blob).hexdigest()
    )
    script = script.replace("@@PAYLOAD@@", base64.encodebytes(blob).decode("ascii").strip())
    dest.mkdir(parents=True, exist_ok=True)
    installer = dest / "NoVPN-Linux.sh"
    installer.write_bytes(script.encode("utf-8"))
    installer.chmod(0o755)
    desktop = build_gui.build(dest, version, installer)
    checker = build_check(version, dest)
    checks = [
        (hashlib.sha256(path.read_bytes()).hexdigest(), path.name)
        for path in (installer, desktop, checker)
    ]
    (dest / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for digest, name in checks))
    print(version, installer, checks[0][0])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    build(args.version, args.output)
