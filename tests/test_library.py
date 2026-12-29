"""Backup format, preset behavior and minimal local application event log."""

import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "gui")]
import library as lib


class ProfileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.library = lib.Library(self.root)
        self.entries = {"steam.desktop": {"mode": 1}, "web.desktop": {"mode": 2}, "570": {"mode": 2}}
        self.data = self.root / "copy.json"
        mock = patch.object(
            lib, "config", return_value=dict(IFACE="lan", AUTO_IFACE="1", VIA_VPN_DOMAINS="a.example")
        )
        mock.start()
        self.addCleanup(mock.stop)

    def test_roundtrip(self):
        self.library.save("Дом", self.entries, {"web.desktop": 0})
        self.library.backup(self.entries, self.data)
        self.assertEqual(stat.S_IMODE(self.data.stat().st_mode), 0o600)
        content = lib.load_backup(self.data)
        self.assertEqual(content["network"], dict(auto=True, iface="lan", domains="a.example", dnsTls=False, adapterDnsTls=False))
        self.assertEqual(content["rules"], {"steam.desktop": 1, "web.desktop": 2, "570": 2})
        self.assertEqual(content["profiles"], {"Дом": {"steam.desktop": 1, "570": 2}})
        self.assertNotIn("Exec=", self.data.read_text())

    def test_dns_tls_roundtrip_legacy_and_invalid(self):
        with patch.object(lib, "config", return_value={"IFACE":"lan", "DNS_TLS":"1"}):
            self.library.backup(self.entries, self.data)
        obj = lib.load_backup(self.data)
        self.assertIs(obj["network"].pop("dnsTls"), True)
        self.data.write_bytes(lib.pack(obj)[0])
        self.assertNotIn("dnsTls", lib.load_backup(self.data)["network"])
        for value in (0, 1, None, "true", [], {}):
            obj["network"]["dnsTls"] = value
            self.data.write_bytes(lib.pack(obj)[0])
            with self.assertRaises(ValueError):
                lib.load_backup(self.data)

    def test_adapter_dns_choice_is_separate_and_optional(self):
        with patch.object(lib, "config", return_value={"IFACE":"lan", "DNS_TLS":"0", "ADAPTER_DNS_TLS":"1"}):
            self.library.backup(self.entries, self.data)
        obj = lib.load_backup(self.data)
        self.assertIs(obj["network"]["dnsTls"], False)
        self.assertIs(obj["network"].pop("adapterDnsTls"), True)
        self.data.write_bytes(lib.pack(obj)[0])
        self.assertNotIn("adapterDnsTls", lib.load_backup(self.data)["network"])
        for value in (0, 1, None, "true", [], {}):
            obj["network"]["adapterDnsTls"] = value
            self.data.write_bytes(lib.pack(obj)[0])
            with self.assertRaises(ValueError):
                lib.load_backup(self.data)

    def test_restore_delta_includes_unavailable(self):
        delta, skipped = lib.difference(self.entries, {"web.desktop": 2, "42": 1})
        self.assertEqual(delta, {"steam.desktop": 0, "570": 0})
        self.assertEqual(skipped, ["42"])

    def test_profiles_are_not_overwritten(self):
        self.library.save("Дом", self.entries, {})
        for name in ["Дом", "   Дом  ", "Рабочий", "Игровой", "test\nnext", "", "a" * 49]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.library.save(name, self.entries, {})
        self.library.remove("Дом", self.entries)
        self.assertFalse(self.library.custom())
        self.assertIn("Дом", lib.load_backup(self.library.files()[0])["profiles"])

    def test_invalid_backup(self):
        self.library.backup(self.entries, self.data)
        content = lib.load_backup(self.data)
        for key, value in [
            ("format", "unknown"),
            ("rules", {"../../id.desktop": 1}),
            ("rules", {"1": True}),
            ("rules", {"a.desktop": 4}),
            ("rules", {"730": 3}),
            ("rules", {"foo": "shell"}),
            ("profiles", {"Рабочий": {}}),
            ("profiles", {"X": {}, " X ": {}}),
            ("network", {}),
            ("network", dict(auto=True, iface="lan", domains="*.example.org")),
            ("network", dict(auto=False, iface="tun0", domains="")),
        ]:
            self.data.write_text(json.dumps({**content, key: value}))
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                lib.load_backup(self.data)
        self.data.write_bytes(b"{" * (lib.LIMIT + 1))
        with self.assertRaises(ValueError):
            lib.load_backup(self.data)

    def test_protected_torrent_survives_builtin_presets_and_export(self):
        self.entries["qbit.desktop"] = {"mode": 3}
        for preset in self.library.presets(self.entries).values():
            self.assertEqual(preset["qbit.desktop"], 3)
        self.library.backup(self.entries, self.data)
        self.assertEqual(lib.load_backup(self.data)["rules"]["qbit.desktop"], 3)

    def test_automatic_history_bound(self):
        for _ in range(24):
            self.library.backup(self.entries)
        special = self.library.backups / "rules-personal.json"
        special.write_text("leave me alone")
        self.library.backup(self.entries)
        self.assertEqual(len(self.library.files()), 20)
        self.assertEqual(len(self.library.listing(self.entries)[1]), 20)
        self.assertTrue(special.exists())

    def test_symbolic_link(self):
        original = self.root / "do-not-edit"
        original.write_text("ok")
        self.data.symlink_to(original)
        with self.assertRaises(ValueError):
            self.library.backup(self.entries, self.data)
        with self.assertRaises(ValueError):
            lib.load_backup(self.data)
        self.assertEqual(original.read_text(), "ok")

    def test_presets(self):
        presets = self.library.presets(self.entries)
        self.assertEqual(presets["Игровой"], {"steam.desktop": 1, "570": 2})
        self.assertEqual(presets["Рабочий"], {})

    def test_preferences_and_journal(self):
        self.assertFalse(self.library.preferences().get("updates", False))
        self.library.preferences_set("updates", True)
        self.library.preferences_set("notifications", False)
        self.assertEqual(self.library.preferences(), dict(updates=True, notifications=False))
        self.library.preferences_set("browserAlerts", False)
        self.assertEqual(
            self.library.preferences(), dict(updates=True, notifications=False, browserAlerts=False)
        )
        with self.assertRaises(ValueError):
            self.library.preferences_set("unknown", True)
        self.library.log.write_text("[1,{}]")
        for i in range(151):
            self.library.event(f"test {i}")
        self.assertEqual(len(self.library.events()), 150)
        self.assertEqual(self.library.events()[0]["title"], "test 150")

    def test_damaged_preferences_never_enable_updates(self):
        self.library.prefs.write_text(json.dumps({"updates": "yes", "notifications": 1234}))
        self.assertEqual(self.library.preferences(), {})

    def test_recover_even_with_broken_profile_store(self):
        self.library.save("Дом", self.entries, {})
        self.library.backup(self.entries)
        self.library.profiles.write_bytes(b"broken {")
        self.assertEqual(len(self.library.available_backups()), 1)
        with self.assertRaises(ValueError):
            self.library.backup(self.entries)
        self.library.backup(self.entries, recover=True)
        broken = list(self.library.backups.glob("profiles-broken-*.json"))
        self.assertEqual(len(broken), 1)
        self.assertEqual(broken[0].read_bytes(), b"broken {")
        self.assertIn("Дом", lib.load_backup(self.library.files()[-1])["profiles"])
