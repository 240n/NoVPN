import base64
import hashlib
import io
import os
import subprocess as sp
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import install

ROOT = Path(__file__).resolve().parents[1]


class ReleaseTests(unittest.TestCase):
    def test_fresh_machine(self):
        # An absent unit returns non-zero until NoVPN is installed.
        def system(*args, check=True):
            self.assertFalse(check)
            return args[-1] in ("NetworkManager.service", "systemd-resolved.service")

        def answer(*args):
            return "" if args[0] == "ss" else "[]"

        files = install.payload("demo0")
        with (
            patch.object(install, "system", system),
            patch.object(install, "output", answer),
            patch.object(install.sp, "run"),
            patch.object(Path, "exists", lambda p: p.name == "cgroup.controllers"),
            patch.object(Path, "is_symlink", return_value=False),
        ):
            install.preflight(files)

    def test_native_arch(self):
        module = install.build_native
        with patch.object(module.platform, "machine", return_value="x86_64"):
            with self.assertRaises(ValueError):
                module.validate(b"bad")
            with self.assertRaises(ValueError):
                module.validate(b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00" + bytes(100))
        with patch.object(module.platform, "machine", return_value="unknown"):
            with self.assertRaises(ValueError):
                module.validate(bytes(100))

    def test_installer(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "release test"
            script = dest / "NoVPN-Linux.sh"
            cmd = ["python3", str(ROOT / "packaging/build.py"), "v1.0.0", "--output", str(dest)]
            sp.run(cmd, check=True, capture_output=True)
            data = script.read_bytes()
            sp.run(cmd, check=True, capture_output=True)
            self.assertEqual(data, script.read_bytes())
            self.assertEqual((dest / "SHA256SUMS").read_text().split()[0], hashlib.sha256(data).hexdigest())
            self.assertEqual(
                sp.check_output(["bash", script, "--version"], text=True).strip(), "NoVPN v1.0.0"
            )
            encoded = data.split(b"<<'NOVPN_PAYLOAD'\n")[1].split(b"\nNOVPN_PAYLOAD\n")[0]
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(encoded)), mode="r:gz") as tar:
                self.assertEqual(len(tar.getmembers()), 53)
                index = tar.extractfile("integrity.json").read()
                fixed = {path: (tar.extractfile(src).read(), mode)
                         for src, (path, mode) in install.integrity.layout().items()}
                self.assertEqual(index, install.integrity.make_index("v1.0.0", fixed))
                with zipfile.ZipFile(dest / "NoVPN-Desktop.sh") as desktop:
                    self.assertEqual(desktop.read("novpn-diagnose"), tar.extractfile("native/novpn-diagnose").read())
                    self.assertEqual(desktop.read("uninstall.sh"), tar.extractfile("uninstall.sh").read())
                self.assertNotIn("systemd/system/novpn-maintain.timer", tar.getnames())
                self.assertIn("systemd/system/novpn-network.service", tar.getnames())
                self.assertIn("systemd/system/novpn-domains.service", tar.getnames())
                self.assertIn("lib/network.py", tar.getnames())
                self.assertNotIn("lib/torrent.py", tar.getnames())
                self.assertNotIn("bin/novpn-bpf", tar.getnames())
                self.assertIn("native/novpn-core", tar.getnames())
                self.assertIn("systemd/system/novpn-torrent@.socket", tar.getnames())
                self.assertIn("systemd/system/novpn-torrent@.service", tar.getnames())
                for entry in tar:
                    self.assertTrue(entry.isfile())
                    self.assertEqual((entry.uid, entry.gid, entry.mtime), (0, 0, 0))
                    if entry.name in ("integrity.json", "native/novpn-manager"):
                        continue
                    if entry.name == "native/novpn-diagnose":
                        self.assertEqual(entry.mode, 0o755)
                        probe = Path(tmp) / "novpn-diagnose"
                        probe.write_bytes(tar.extractfile(entry).read())
                        probe.chmod(0o755)
                        self.assertEqual(sp.check_output([probe, "--version"]), b"NoVPN Diagnostics v1.0.0\n")
                        continue
                    if entry.name == "native/novpn-core":
                        self.assertEqual(entry.mode, 0o755)
                        core = Path(tmp) / "core"
                        core.write_bytes(tar.extractfile(entry).read())
                        core.chmod(0o755)
                        self.assertEqual(sp.check_output([core, "--version"]), b"NoVPN Core v1.0.0\n")
                        continue
                    if entry.name == "native/novpn-net-watch":
                        self.assertEqual(entry.mode, 0o755)
                        watch = Path(tmp) / "network"
                        watch.write_bytes(tar.extractfile(entry).read())
                        watch.chmod(0o755)
                        self.assertEqual(sp.check_output([watch, "--version"]), b"NoVPN Network v1.0.0\n")
                        continue
                    if entry.name == "native/novpn-first":
                        self.assertEqual(entry.mode, 0o755)
                        first = Path(tmp) / "novpn-first"
                        first.write_bytes(tar.extractfile(entry).read())
                        first.chmod(0o755)
                        self.assertEqual(sp.check_output([first, "--version"]), b"NoVPN First v1.0.0\n")
                        self.assertNotIn("INTERP", sp.check_output(["readelf", "-l", first], text=True))
                        continue
                    if entry.name == "native/novpn-steam-rs":
                        self.assertEqual(entry.mode, 0o755)
                        binary = tar.extractfile(entry).read()
                        self.assertEqual(binary[:4], b"\x7fELF")
                        with zipfile.ZipFile(dest / "NoVPN-Rust-Check.sh") as check:
                            self.assertEqual(binary, check.read("novpn-steam-rs"))
                            self.assertEqual(
                                hashlib.sha256(binary).hexdigest(), check.read("observer.sha256").decode()
                            )
                        continue
                    self.assertEqual(
                        tar.extractfile(entry).read(),
                        b"v1.0.0\n" if entry.name == "VERSION" else (ROOT / entry.name).read_bytes(),
                    )
            script.write_bytes(data.replace(encoded, b"A" + encoded[1:], 1))
            res = sp.run(
                ["bash", script, "--check"],
                text=True,
                capture_output=True,
                env={**os.environ, "DISPLAY": "", "WAYLAND_DISPLAY": ""},
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("повреждён", res.stderr)
