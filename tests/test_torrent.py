"""Black-box negative tests. The systemd and kernel paths are exercised in
kernel_guest.py. These tests run with an ordinary UID and never request an
actual scope, contact a tracker, or change the machine's network.
"""

import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import build_native


@unittest.skipIf(os.getuid() == 0, "ordinary user required")
class NativeEntryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = Path(temp.name)
        cls.core = cls.folder / "novpn-core"
        cls.core.write_bytes(
            build_native.payload((ROOT / "VERSION").read_text().strip(), build_native.CORE_BINARY)
        )
        cls.core.chmod(0o755)
        cls.client = cls.folder / "client"
        cls.client.write_text('#!/bin/sh\ntouch "$0.executed"\n')
        cls.client.chmod(0o755)

    def rejected(self, *args, env=None):
        proc = sp.run([self.core, *args], env=env, capture_output=True, timeout=4)
        self.assertNotEqual(proc.returncode, 0, (args, proc.stdout))
        self.assertGreater(proc.returncode, 0)
        self.assertFalse(self.client.with_suffix(".executed").exists())

    def test_preflight_validates_input_in_rust(self):
        valid = (ROOT / "novpn.conf").read_bytes()
        for data, expected in [
            (valid, True),
            (valid + b"\nNOVPN_WAIT=22", False),
            (b"NOVPN_IFACE=eth0\nNOVPN_STEAM_FIRST_SOCKET=2", False),
            (b"NOVPN_IFACE=$(true)", False),
            (b"NOVPN_IFACE=eth0\n#" + b"x" * 262144, False),
        ]:
            proc = sp.run([self.core, "--check-config"], input=data, capture_output=True, timeout=4)
            self.assertEqual(proc.returncode == 0, expected)
            self.assertFalse(proc.stdout)

    def test_unprotected_application_never_started(self):
        for command in [
            ("torrent", "checked", "lan", "4", "0x2024", self.client),
            ("torrent", "checked", "tun0", "7", "0", self.client),
            ("torrent", "enter", self.client),
            ("torrent", "browser-enter", self.client),
            ("torrent", "browser-scope", "../unsafe", self.client),
            ("torrent", "browser-scope", "org.example.Browser", self.client),
            ("torrent", "launch", "--check", self.client),
            ("torrent", "launch", "--bad"),
            ("@cli", "/usr/local/bin/novpn", "--torrent", "--unit=example", self.client),
        ]:
            with self.subTest(command=command):
                self.rejected(*command)

    def test_protected_entrypoints_need_system_context(self):
        for command in [
            ("torrent", "serve", "1000"),
            ("traffic", "1000"),
            ("watch", "1000"),
            ("network", "sync"),
            ("network", "configure", "--auto", "0", "--iface", "lab", "--domains", ""),
            ("route", "restore-user", "1000"),
            ("dns",),
            ("dispatcher", "test", "resume"),
        ]:
            with self.subTest(command=command):
                self.rejected(*command, env={"LISTEN_PID": "1", "LISTEN_FDS": "1", "MAINPID": "1"})

    def test_cannot_pass_arbitrary_pid_or_device(self):
        for arg in ("0", "+1", "001", "4294967296", "../10", "1 2", "lan"):
            self.rejected("torrent", "serve", arg)
            self.rejected("traffic", arg)
        self.rejected("torrent", "serve", "1000", "42", "lan")
        self.rejected("torrent", "--check", self.client)

    def test_system_units_and_launchers_have_no_interpreter_dependency(self):
        for path in (ROOT / "systemd/system").glob("novpn-*.service"):
            for command in path.read_text().splitlines():
                if command.startswith("Exec"):
                    self.assertNotIn("python", command)
        for name in ["novpn", "novpn-route", "novpn-dns-rules", "novpn-steam-watch", "viavpn"]:
            data = (ROOT / "bin" / name).read_text().splitlines()
            self.assertFalse(any("python" in line for line in data))
            self.assertTrue(data[0].startswith("#!/usr/local/lib/novpn/novpn-"), name)
