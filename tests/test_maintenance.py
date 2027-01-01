"""No root access. All write paths and system callbacks are isolated per test."""
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "gui"), str(ROOT / "lib")]
import diagnostics
import integrity
import library
import maintenance
import rules
import updates


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.version = "v2.3.2"
        self.files = {path: (path.name.encode(), mode) for path, mode in integrity.layout().values()}

    def test_inventory_is_fixed_and_excludes_settings(self):
        raw = integrity.make_index(self.version, self.files)
        self.assertEqual(raw, integrity.make_index(self.version, dict(reversed(self.files.items()))))
        result = integrity.parse_index(raw)
        self.assertNotIn(str(integrity.CONFIG), result["files"])
        self.assertNotIn(str(integrity.DNS), result["files"])
        self.assertIn(integrity.USER_MANAGER, result["files"])
        for name in ("../../other", "/etc/shadow", "missing"):
            data = json.loads(raw)
            item = data["files"].pop(integrity.USER_MANAGER)
            data["files"][name] = item
            with self.assertRaises(ValueError):
                integrity.parse_index(json.dumps(data))
        for value in (["bad", 0o755, 10], ["a"*64, 0o777, 10], ["a"*64, 0o755, -1]):
            data = json.loads(raw)
            data["files"][integrity.USER_MANAGER] = value
            with self.assertRaises(ValueError):
                integrity.parse_index(json.dumps(data))

    def test_read_refuses_untrusted_inputs_and_limits(self):
        source = self.directory / "file"
        source.write_bytes(b"012345")
        self.assertEqual(integrity.regular(source, 6), b"012345")
        with self.assertRaises(ValueError):
            integrity.regular(source, 5)
        for obj in ("fifo", "link", "folder"):
            path = self.directory / obj
            if obj=="fifo":
                os.mkfifo(path)
            elif obj=="folder":
                path.mkdir()
            else:
                path.symlink_to(source)
            with self.assertRaises((ValueError, OSError)):
                integrity.regular(path, 1024)

    def test_integrity_never_uses_an_unsigned_payload_for_repair(self):
        with patch.object(integrity, "installed_tag", return_value=self.version), \
                patch.object(integrity, "kit_for", side_effect=updates.SignatureError("bad proof")), \
                patch.object(integrity, "regular", return_value=integrity.make_index(self.version,self.files)), \
                patch.object(integrity, "fixed_issue",return_value="Отсутствует"), \
                patch.object(integrity, "settings_issues", return_value=[]), \
                patch.object(maintenance, "_admin") as admin:
            status = integrity.check()
            self.assertGreater(status["changed"],0)
            self.assertFalse(status["signed"] or status["repairable"])
            with self.assertRaises(ValueError):
                maintenance.repair(self.version)
            admin.assert_not_called()

    def test_missing_legacy_support_and_unverified_kit_keep_read_only_inventory(self):
        tag = "v2.5.1"
        (self.directory / "support.installed").write_bytes(b"1\n")
        with patch.object(integrity, "LIB", self.directory), \
                patch.object(integrity, "installed_tag", return_value=tag), \
                patch.object(integrity, "kit_for", side_effect=updates.SignatureError("bad proof")), \
                patch.object(integrity, "settings_issues", return_value=[]), \
                patch.object(maintenance, "_admin") as admin:
            files = {path: (path.name.encode(), mode) for path, mode in integrity.layout().values()}
            index = integrity.make_index(tag, files)
            for name in integrity.LEGACY_SUPPORT:
                missing = self.directory / name
                with self.subTest(name=name), \
                        patch.object(integrity, "regular", return_value=index) as read, \
                        patch.object(integrity, "fixed_issue",
                                     side_effect=lambda path, _: "Отсутствует" if path == missing else ""):
                    status = integrity.check()
                    read.assert_called_once_with(integrity.INDEX, 65536, owner=0)
                    self.assertEqual([row["title"] for row in status["rows"]], [str(missing)])
                    self.assertTrue(status["needsSupport"])
                    self.assertFalse(status["signed"] or status["repairable"])
                    self.assertIn("bad proof", status["warning"])
                    self.assertIn("ZIP", status["warning"])
                    with self.assertRaises(ValueError):
                        maintenance.repair(tag)
            admin.assert_not_called()

    def test_damaged_user_configuration_is_distinct(self):
        values = {integrity.CONFIG: b"NOVPN_IFACE=lan0\n",
                  integrity.DNS: b"no-resolv\nlisten-address=127.0.0.55\nserver=1.1.1.1@lan0\n"}
        with patch.object(integrity, "regular", side_effect=lambda p,*a,**kw: values[p]):
            self.assertEqual(integrity.settings_issues(),[])
            values[integrity.DNS] += b"port=0\n"
            errors = integrity.settings_issues()
            self.assertEqual([e["title"] for e in errors], [str(integrity.DNS)])
            values[integrity.CONFIG] += b"NOVPN_MARK=0\n"
            self.assertEqual(len(integrity.settings_issues()),2)

    def test_v224_explained_without_any_network_or_installer_call(self):
        with patch.object(integrity, "installed_tag", return_value="v2.2.4"), \
                patch.object(integrity, "kit_for") as kit:
            with self.assertRaisesRegex(ValueError,"2.3"):
                integrity.check()
            kit.assert_not_called()


class RemovalTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.enterContext(patch.dict(os.environ, dict(
            HOME=str(self.root), XDG_CONFIG_HOME=str(self.root/"config"), XDG_DATA_HOME=str(self.root/"data"),
            XDG_STATE_HOME=str(self.root/"state"), XDG_DATA_DIRS=str(self.root/"system"))))
        self.client = rules.Rules(b"test bridge")
        self.client.local.mkdir(parents=True)
        self.client.auto.mkdir(parents=True)
        self.client.games.mkdir(parents=True)
        self.client.state.mkdir(parents=True)
        self.client.helper.parent.mkdir(parents=True)
        self.client.helper.write_bytes(self.client.bridge)
        self.enterContext(patch.object(maintenance, "_records", return_value=self.root/"records"))
        self.enterContext(patch.object(rules, "refresh_menus"))
        self.enterContext(patch.object(library, "network_values",return_value=dict(auto=True,iface="lan0",domains="")))
        self.enterContext(patch.object(integrity, "installed_tag", return_value="v2.3.0"))
        self.enterContext(patch.object(integrity, "layout", return_value={}))
        for key in ("INDEX","CACHE","SIGNATURE"):
            self.enterContext(patch.object(integrity, key, self.root/key))
        self.admin = self.enterContext(patch.object(maintenance,"_admin",return_value="NOVPN_REMOVED\n"))
        self.original = b"[Desktop Entry]\nType=Application\nName=Test\nExec=/usr/bin/true\n"
        self.name = "demo.desktop"
        self.app = self.client.local / self.name
        self.auto = self.client.auto / self.name
        self.archive = library.Library(self.client.state)

    def wrap(self):
        tx = rules.Changes()
        self.client.shortcut(tx,self.name,1)
        tx.commit()

    def remove(self,purge=False):
        review = maintenance.preview(self.client,purge)
        return maintenance.remove(self.client,b"# fixture",review,"УДАЛИТЬ" if purge else "keep")

    def test_keep_includes_hidden_entries_and_missing_games(self):
        self.app.write_bytes(self.original + b"NoDisplay=true\n")
        self.auto.write_bytes(self.original)
        self.wrap()
        (self.client.games / "42").write_bytes(b"vpn\n")
        self.archive.profiles.write_text("invalid")
        result=self.remove()
        self.assertFalse(result["remaining"])
        self.assertEqual(self.app.read_bytes(), self.original+b"NoDisplay=true\n")
        self.assertEqual(self.auto.read_bytes(),self.original)
        self.assertEqual(self.archive.profiles.read_text(),"invalid")
        self.assertEqual(library.load_backup(Path(result["backup"]))["rules"],{self.name:1,"42":2})
        self.assertFalse(self.client.helper.exists())
        self.admin.assert_called_once()

    def test_autostart_only(self):
        self.auto.write_bytes(rules.patched(self.original, 1))
        self.auto.with_name(self.name+".novpn-bak").write_bytes(self.original)
        result=self.remove()
        self.assertFalse(self.app.exists())
        self.assertEqual(self.auto.read_bytes(),self.original)
        self.assertTrue(result["backup"])

    def test_user_edited_launcher_is_not_rewritten(self):
        self.app.write_bytes(self.original)
        self.wrap()
        edited=self.app.read_bytes()+b"# edited\n"
        self.app.write_bytes(edited)
        with self.assertRaisesRegex(ValueError, "изменён"):
            self.remove(True)
        self.assertEqual(self.app.read_bytes(),edited)
        self.admin.assert_not_called()

    def test_denial_rolls_back_shortcuts_and_snapshot(self):
        self.app.write_bytes(self.original)
        self.auto.write_bytes(self.original)
        self.wrap()
        before=[p.read_bytes() for p in (self.app,self.auto,self.client.helper)]
        self.admin.side_effect=ValueError("отмена")
        with self.assertRaisesRegex(ValueError,"отмена"):
            self.remove()
        self.assertEqual([p.read_bytes() for p in (self.app,self.auto,self.client.helper)],before)
        self.assertFalse(self.archive.files())

    def test_confirmation_required_and_plan_cannot_be_reused_after_edits(self):
        review=maintenance.preview(self.client,True)
        for word in ("keep","ДА","удалить",""):
            with self.assertRaises(ValueError):
                maintenance.remove(self.client,b"",review,word)
        self.archive.prefs.write_text("{}")
        with self.assertRaises(ValueError):
            maintenance.remove(self.client,b"",review,"УДАЛИТЬ")
        self.admin.assert_not_called()

    def test_purge_only_known_files_and_report_unsafe_entries(self):
        self.client.helper.write_bytes(b"custom bridge")
        (self.client.games/"123").write_bytes(b"direct\n")
        (self.client.games/"456").write_bytes(b"custom")
        self.archive.prefs.write_text("{}")
        self.archive.backups.mkdir()
        (self.archive.backups/"rules-20261227-000000-999999-a12bcd.json").write_text("{}")
        foreign=self.root/"private"
        foreign.write_bytes(b"keep")
        (self.archive.backups/"not-novpn.txt").write_bytes(b"notes")
        self.archive.profiles.symlink_to(foreign)
        self.admin.return_value="LEFT /var/backups/novpn\nNOVPN_REMOVED\n"
        report=self.remove(True)
        self.assertTrue(report["removed"])
        self.assertIn("/var/backups/novpn",report["remaining"])
        self.assertIn(str(self.client.games),report["remaining"])
        self.assertIn(str(self.archive.backups),report["remaining"])
        self.assertFalse((self.client.games/"123").exists())
        self.assertFalse(self.archive.files() or self.archive.prefs.exists())
        self.assertTrue(self.archive.profiles.is_symlink())
        self.assertEqual(foreign.read_bytes(), b"keep")
        self.assertEqual(self.client.helper.read_bytes(), b"custom bridge")

    def test_purge_preserves_changes_during_admin_prompt(self):
        self.archive.prefs.write_text("{}")
        def prompt(*args):
            self.archive.prefs.write_text("new settings")
            return "NOVPN_REMOVED\n"
        self.admin.side_effect=prompt
        result=self.remove(True)
        self.assertIn(str(self.archive.prefs),result["remaining"])
        self.assertEqual(self.archive.prefs.read_text(),"new settings")

    def test_only_own_steam_files_in_purge(self):
        prefs = self.client.auto.parent / "novpn-joy"
        prefs.mkdir(mode=0o700)
        for name in ("steam.conf", ".steam-12-123456", "other.txt"):
            (prefs / name).write_bytes(b"v1 1 on\n")
            (prefs / name).chmod(0o600)
        (prefs/".steam-13-222").symlink_to(prefs/"other.txt")
        self.remove(True)
        self.assertEqual(sorted(x.name for x in prefs.iterdir()), [".steam-13-222", "other.txt"])
        self.assertEqual((prefs / "other.txt").read_bytes(), b"v1 1 on\n")

    def test_symlink_folder_rejected(self):
        foreign=self.root/"documents"
        foreign.mkdir()
        self.archive.backups.symlink_to(foreign)
        with self.assertRaises(ValueError):
            self.remove(True)
        self.admin.assert_not_called()


class ConnectionTests(unittest.TestCase):
    def test_adapter_dns_needs_both_local_protocols_and_exact_address(self):
        def pair(addr):
            return f"udp UNCONN 0 0 {addr} *:*\ntcp LISTEN 0 4096 {addr} *:*\n"

        expected = {"127.0.0.56:53", "127.0.0.58:535", "[::1]:535"}
        sockets = "".join(map(pair, expected))
        self.assertEqual(diagnostics.dns_listeners(sockets), expected)
        self.assertFalse(diagnostics.dns_listeners(pair("*:535") + pair("127.0.0.58:5353")))
        for addr in expected:
            incomplete = sockets.replace(f"4096 {addr} ", "4096 *:535 ")
            self.assertEqual(diagnostics.dns_listeners(incomplete), expected-{addr})
            self.assertNotIn(addr, diagnostics.dns_listeners(sockets.replace("udp UNCONN", "udp ESTAB")))

    def test_privacy_transport_is_bound_to_the_confirmed_test(self):
        req=dict(key="",mode=1,profile="host",host="example.com")
        for enabled,flag in ((True,"--expect-dot"),(False,"--expect-plain")):
            self.assertEqual(diagnostics.connection_args({},{**req,"expectedDnsTls":enabled}),
                             ["direct","host","example.com",flag])
        for bad in (dict(mode=4),dict(profile="steam"),dict(host="other.test"),
                    dict(expectedDnsTls=1),dict(expectedDnsTls=None),dict(expectedDnsTls="false")):
            with self.assertRaises(ValueError):
                diagnostics.connection_args({},{**req,"expectedDnsTls":True,**bad})

    def test_explicit_comparison_only_for_custom_host_without_privacy_flags(self):
        req = dict(key="", mode=0, profile="host", host="vk.ru")
        self.assertEqual(diagnostics.connection_args({}, req), ["system", "host", "vk.ru"])
        for index, name in enumerate(diagnostics.PATHS):
            self.assertEqual(diagnostics.connection_args({}, {**req, "mode":index, "compareGet":True}),
                             [name, "host", "vk.ru", "--compare-get"])
        for bad in (dict(profile="steam"),dict(profile="models"),dict(compareGet=1),
                    dict(compareGet=False),dict(compareGet="true"),dict(compareGet=None),
                    dict(mode=1,host="example.com",expectedDnsTls=True),
                    dict(host="vk.ru?secret"),dict(host="vk.ru\n"),dict(host="vk.ru/")):
            with self.assertRaises(ValueError):
                diagnostics.connection_args({}, {**req, "compareGet":True, **bad})

    def test_only_saved_app_rule_can_be_used(self):
        apps={"steam.desktop":dict(mode=1,category="games"),"vpn.desktop":dict(mode=0,category="vpn")}
        req=dict(key="steam.desktop",mode=1,profile="steam")
        self.assertEqual(diagnostics.connection_args(apps,req),["direct","steam"])
        for args in (dict(mode=True),dict(mode=0),dict(key="vpn.desktop",mode=0),
                     dict(key="missing.desktop"), dict(profile="path"),dict(key="",mode=8),
                     dict(key="",profile="host",host="https://invalid")):
            with self.assertRaises(ValueError):
                diagnostics.connection_args(apps,{**req,**args})

    def test_user_can_stop_before_any_launch(self):
        stop=threading.Event()
        stop.set()
        with patch.object(diagnostics.sp, "Popen") as start:
            self.assertEqual(diagnostics.connection(["direct","steam"],stop,b"test"),{"cancelled":True})
            start.assert_not_called()

    def test_invalid_or_incompatible_reply_is_rejected(self):
        with self.assertRaises(ValueError):
            diagnostics.connection(["direct","steam"],threading.Event(),b"#!/bin/sh\necho '{}'\n")
