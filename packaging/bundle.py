"""Package the NoVPN release. Public updates use Python HTTPS and OpenSSH."""

import argparse
import hashlib
import stat
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gui"))
import updates


def bundle(build, require_signature=False):
    version = (ROOT / "VERSION").read_text().strip()
    updates.version(version)
    base = f"NoVPN-{version}-linux-x86_64"
    names = ("NoVPN-Linux.sh", "NoVPN-Desktop.sh", "NoVPN-Rust-Check.sh")
    files = {name: (build / name).read_bytes() for name in names}
    checks = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n" for name, data in files.items())
    if checks != (build / "SHA256SUMS").read_text():
        raise ValueError("Check SHA256SUMS before creating a release archive")
    if f"version='{version}'".encode() not in files[updates.ASSET][:4096]:
        raise ValueError("Rebuild the installer for the current VERSION")
    files["SHA256SUMS"] = checks.encode()
    license_path = ROOT / "LICENSE"
    if license_path.is_symlink() or not license_path.is_file():
        raise ValueError("Missing release license")
    files["LICENSE"] = license_path.read_bytes()
    signature = build / (updates.ASSET + ".sig")
    if require_signature or signature.exists() or signature.is_symlink():
        updates.verify_signature(files[updates.ASSET], signature, version)
        files[signature.name] = signature.read_bytes()
    target = build / (base + ".zip")
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in files.items():
            entry = zipfile.ZipInfo(base + "/" + name)
            mode = 0o755 if name in names else 0o644
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=7)
    if target.stat().st_size > updates.MAX_SIZE:
        raise ValueError("Release ZIP exceeds the download limit")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=ROOT / "dist")
    parser.add_argument("--require-signature", action="store_true", help="Require a verified installer signature")
    args = parser.parse_args()
    print(bundle(args.build, args.require_signature))
