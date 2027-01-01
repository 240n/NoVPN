import base64
import hashlib
import io
import json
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
VERSION = (ROOT / "VERSION").read_text().strip()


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
            patch.object(install.addon_install, "check_parents") as trusted,
            patch.object(install, "output", answer),
            patch.object(install.sp, "run"),
            patch.object(Path, "exists", lambda p: p.name == "cgroup.controllers"),
            patch.object(Path, "is_symlink", return_value=False),
        ):
            install.preflight(files)
            trusted.assert_called_once_with(files)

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
            cmd = ["python3", str(ROOT / "packaging/build.py"), VERSION, "--output", str(dest)]
            sp.run(cmd, check=True, capture_output=True)
            data = script.read_bytes()
            sp.run(cmd, check=True, capture_output=True)
            self.assertEqual(data, script.read_bytes())
            expected = "".join(
                f"{hashlib.sha256((dest / name).read_bytes()).hexdigest()}  {name}\n"
                for name in ("NoVPN-Linux.sh", "NoVPN-Desktop.sh", "NoVPN-Rust-Check.sh")
            )
            self.assertEqual((dest / "SHA256SUMS").read_text(), expected)
            self.assertEqual(
                sp.check_output(["bash", script, "--version"], text=True).strip(), "NoVPN " + VERSION
            )
            # The public kit must work with no package cache, account or separate gh binary.
            bundle = ["python3", str(ROOT / "packaging/bundle.py"), "--build", str(dest)]
            self.assertNotEqual(sp.run(bundle + ["--require-signature"], capture_output=True).returncode, 0)
            sp.run(bundle, check=True, capture_output=True)
            name = f"NoVPN-{VERSION}-linux-x86_64"
            license_text = (ROOT / "LICENSE").read_bytes()
            for script_name in ("NoVPN-Desktop.sh", "NoVPN-Rust-Check.sh"):
                with zipfile.ZipFile(dest / script_name) as program:
                    self.assertEqual(program.read("LICENSE"), license_text)
            with zipfile.ZipFile(dest / (name + ".zip")) as archive:
                self.assertEqual(sorted(archive.namelist()), sorted(f"{name}/{file}" for file in
                    ("NoVPN-Linux.sh", "NoVPN-Desktop.sh", "NoVPN-Rust-Check.sh", "SHA256SUMS", "LICENSE")))
                self.assertEqual(archive.read(f"{name}/LICENSE"), license_text)
                self.assertEqual(data, archive.read(f"{name}/NoVPN-Linux.sh"))
            encoded = data.split(b"<<'NOVPN_PAYLOAD'\n")[1].split(b"\nNOVPN_PAYLOAD\n")[0]
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(encoded)), mode="r:gz") as tar:
                self.assertEqual(len(tar.getmembers()), 70)
                self.assertEqual(tar.extractfile("LICENSE").read(), license_text)
                self.assertIn("gui/release_http.py", tar.getnames())
                index = tar.extractfile("integrity.json").read()
                fixed = {path: (tar.extractfile(src).read(), mode)
                         for src, (path, mode) in install.integrity.layout().items()}
                self.assertEqual(index, install.integrity.make_index(VERSION, fixed))
                assembled=install.payload("demo0")
                self.assertEqual(index,assembled[install.integrity.INDEX][0])
                with zipfile.ZipFile(io.BytesIO(tar.extractfile("native/novpn-manager").read())) as desktop:
                    self.assertEqual(desktop.read("LICENSE"), license_text)
                    with zipfile.ZipFile(dest / "NoVPN-Desktop.sh") as portable:
                        for resource in ("i18n.py", "en.json"):
                            original = (ROOT / "gui" / resource).read_bytes()
                            self.assertEqual(tar.extractfile("gui/" + resource).read(), original)
                            self.assertEqual(desktop.read(resource), original)
                            self.assertEqual(portable.read(resource), original)
                    self.assertEqual(desktop.read("release_http.py"), tar.extractfile("gui/release_http.py").read())
                    manifest=json.loads(desktop.read("joy-manifest.json"))
                    self.assertEqual(set(manifest),{"joy-boy","joy-shell","joy-dns"})
                    for name,digest in manifest.items():
                        self.assertEqual(digest,hashlib.sha256(tar.extractfile("native/"+name).read()).hexdigest())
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
                        self.assertEqual(sp.check_output([probe, "--version"]), f"NoVPN Diagnostics {VERSION}\n".encode())
                        continue
                    if entry.name == "native/novpn-core":
                        self.assertEqual(entry.mode, 0o755)
                        core = Path(tmp) / "core"
                        core.write_bytes(tar.extractfile(entry).read())
                        core.chmod(0o755)
                        self.assertEqual(sp.check_output([core, "--version"]), f"NoVPN Core {VERSION}\n".encode())
                        continue
                    if entry.name == "native/novpn-net-watch":
                        self.assertEqual(entry.mode, 0o755)
                        watch = Path(tmp) / "network"
                        watch.write_bytes(tar.extractfile(entry).read())
                        watch.chmod(0o755)
                        self.assertEqual(sp.check_output([watch, "--version"]), f"NoVPN Network {VERSION}\n".encode())
                        continue
                    if entry.name == "native/novpn-first":
                        self.assertEqual(entry.mode, 0o755)
                        first = Path(tmp) / "novpn-first"
                        first.write_bytes(tar.extractfile(entry).read())
                        first.chmod(0o755)
                        self.assertEqual(sp.check_output([first, "--version"]), f"NoVPN First {VERSION}\n".encode())
                        self.assertNotIn("INTERP", sp.check_output(["readelf", "-l", first], text=True))
                        continue
                    if entry.name in install.build_native.PROGRAMS:
                        self.assertEqual(entry.mode, 0o755)
                        binary = tar.extractfile(entry).read()
                        self.assertEqual(binary[:4], b"\x7fELF")
                        self.assertEqual(binary,install.build_native.payload(VERSION,entry.name))
                        continue
                    self.assertEqual(
                        tar.extractfile(entry).read(),
                        (VERSION + "\n").encode() if entry.name == "VERSION" else (ROOT / entry.name).read_bytes(),
                    )
            script.write_bytes(data.replace(encoded, b"A" + encoded[1:], 1))
            for language, damage, help_text in (("ru", "повреждён", "Проверка без установки"),
                                                ("en", "damaged", "without installing")):
                env = {**os.environ, "DISPLAY": "", "WAYLAND_DISPLAY": "", "NOVPN_UI_LANGUAGE": language}
                res = sp.run(["bash", script, "--check"], text=True, capture_output=True, env=env)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(damage, res.stderr)
                self.assertIn(help_text, sp.check_output(["bash", script, "--help"], text=True, env=env))
