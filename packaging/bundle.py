"""Package a built release and the pinned GitHub CLI from an Arch archive."""

import argparse
import hashlib
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gui"))
import updates


def bundle(build, package, require_signature=False):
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
    with tempfile.TemporaryDirectory() as work:
        for name in updates.SUPPORT:
            src = "usr/bin/gh" if name == "gh" else "usr/share/licenses/github-cli/LICENSE"
            with (Path(work) / name).open("wb") as stream:
                subprocess.run(["bsdtar", "-xOf", package, src], stdout=stream, check=True)
            files["support/" + name] = updates.support_file(Path(work), name)
    signature = build / (updates.ASSET + ".sig")
    if require_signature or signature.exists() or signature.is_symlink():
        updates.verify_signature(files[updates.ASSET], signature, version)
        files[signature.name] = signature.read_bytes()
    target = build / (base + ".zip")
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in files.items():
            entry = zipfile.ZipInfo(base + "/" + name)
            mode = 0o755 if name in names or name == "support/gh" else 0o644
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=7)
    if target.stat().st_size > updates.MAX_SIZE:
        raise ValueError("Release ZIP exceeds the download limit")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path, help="Signed github-cli 2.108.0-1 x86_64 Arch package")
    parser.add_argument("--build", type=Path, default=ROOT / "dist")
    parser.add_argument("--require-signature", action="store_true", help="Require a verified installer signature")
    args = parser.parse_args()
    print(bundle(args.build, args.package, args.require_signature))
