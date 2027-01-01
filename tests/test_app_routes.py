"""Real Rust planner and restore proofs, a disposable XDG tree, no live control socket."""
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "gui"), str(ROOT / "lib")]
import library
import rules

CORE = ROOT / "native/target/release/novpn-core"


@unittest.skipUnless(os.getuid() and CORE.is_file(), "build.sh and an ordinary user required")
class DesktopRoutes(unittest.TestCase):
    def setUp(self):
        self.home = home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(home / "user"),
                                    XDG_DATA_DIRS=str(home / "system"), XDG_CONFIG_HOME=str(home / "cfg"),
                                    XDG_STATE_HOME=str(home / "state")))
        self.enterContext(patch.object(rules, "refresh_menus"))
        version_file = self.home / "VERSION"
        version_file.write_text("v2.5.0-rc.1\n")
        self.enterContext(patch.object(rules, "INSTALLED_VERSION", version_file))
        self.guard = self.enterContext(patch.object(rules, "check_torrent"))
        self.cfg = {}
        self.enterContext(patch.object(rules, "config", return_value=self.cfg))
        self.enterContext(patch.object(rules, "route_call", self.call))
        self.client = c = rules.Rules(b"test bridge")
        c.native = True
        self.desktop = home / "Рабочий стол"
        self.key = "steam.desktop"
        self.source = c.system[0] / self.key
        self.user = c.local / self.key
        self.copy = self.desktop / self.key
        self.backup = c.local / (self.key + ".novpn-bak")
        self.bindings = c.state / "executable-bindings.tsv"
        self.intent = c.state / "executable-change.json"
        for folder in (c.local, c.auto, c.system[0], self.desktop, c.games, c.state):
            folder.mkdir(parents=True, exist_ok=True)
        (c.auto.parent / "user-dirs.dirs").write_text('XDG_DESKTOP_DIR="$HOME/Рабочий стол"\n')
        self.original = (b"[Desktop Entry]\r\nType=Application\r\nName=Steam\r\n"
                         b"DBusActivatable=true\r\nExec=/usr/bin/true %U\r\n"
                         b"[Desktop Action Store]\r\nExec=/usr/bin/true steam://store\r\n")
        self.source.write_bytes(self.original)
        self.live = {}
        self.batches = 0
        self.failure = ""

    def call(self, cmd, data=b""):
        if cmd in ("restore-match", "desktop-plan"):
            p = sp.run([CORE, "cli", "--apps", cmd], input=data, capture_output=True, timeout=5)
            if p.returncode:
                raise ValueError(p.stderr.decode())
            return p.stdout.decode()
        if self.failure == "offline":
            raise ValueError("Offline")
        if cmd == "batch":
            self.batches += 1
            if self.failure == "reject":
                raise ValueError("No BPF")
            copy = self.live.copy()
            for row in data.decode().splitlines():
                old, new, path = row.split("\t")
                self.assertEqual(copy.get(path, "-"), old)
                if new == "-":
                    copy.pop(path)
                else:
                    copy[path] = new
            self.live = copy
            if self.failure == "lost":
                self.failure = ""
                raise ValueError("Reply lost")
            if self.failure == "power":
                self.failure = ""
                raise KeyboardInterrupt
        else:
            self.assertIn(cmd, ("list", "verify"))
        return "".join(f"{mode}\t{name}\n" for name, mode in sorted(self.live.items()))

    def legacy(self, mode=1):
        self.user.write_bytes(rules.patched(self.original, mode))
        return self.user.read_bytes()

    def test_exact_restore_and_reapply(self):
        for command in (b"novpn", b"/usr/local/bin/novpn", b"novpn /usr/bin/true %U"):
            self.legacy()
            self.backup.write_bytes(self.original)
            self.copy.write_bytes(self.original.replace(b"/usr/bin/true %U", command))
            self.copy.chmod(0o711)
            self.assertEqual(self.client.migrate()["migrated"], 1)
            self.assertEqual(self.live, {"/usr/bin/true": "routed"})
            self.assertEqual(self.copy.read_bytes(), self.original)
            self.assertEqual(self.copy.stat().st_mode & 0o777, 0o711)
            self.assertEqual(self.user.read_bytes(), self.original)
            self.assertFalse(self.backup.exists())
            self.assertEqual(self.client.migrate()["migrated"], 0)
            self.client.scan()
            self.client.apply({self.key: 0})
            self.assertFalse(self.live or self.bindings.exists())
            self.assertEqual(self.copy.read_bytes(), self.original)

    def test_unmarked_menu_or_only_desktop(self):
        for path in (self.user, self.copy):
            path.write_bytes(self.original.replace(b"/usr/bin/true %U", b"novpn"))
            self.assertEqual(self.client.migrate()["migrated"], 1)
            self.assertEqual(path.read_bytes(), self.original)
            self.client.scan()
            self.client.apply({self.key: 0})
            self.assertFalse(self.live)

    def test_autostart_only(self):
        auto = self.client.auto / self.key
        auto.write_bytes(rules.patched(self.original))
        self.client.scan()
        self.assertIn(b"X-Novpn=true", auto.read_bytes())
        self.client.answer_shortcuts(self.client.review_shortcuts(), True)
        self.assertEqual(auto.read_bytes(), self.original)
        self.assertEqual(self.live, {"/usr/bin/true": "routed"})
        self.assertFalse(self.user.exists())

    def test_no_guessing_edit_or_symlink(self):
        broken = self.original.replace(b"/usr/bin/true %U", b"novpn")
        for changed in (broken + b"Comment=custom\n", broken.replace(b"Name=Steam", b"Name=Other"),
                        broken.replace(b"steam://store", b"steam://edited")):
            self.copy.write_bytes(changed)
            self.assertEqual(self.client.migrate()["migrated"], 0)
            self.assertEqual(self.copy.read_bytes(), changed)
        self.copy.unlink()
        self.copy.symlink_to(self.source)
        self.client.migrate()
        self.assertTrue(self.copy.is_symlink())
        self.user.write_bytes(broken)
        self.source.unlink()
        self.assertEqual(self.client.migrate()["migrated"], 0)
        self.assertEqual(self.user.read_bytes(), broken)
        self.assertFalse(self.live)

    def test_failures_preserve_files(self):
        wrapped = self.legacy()
        for failure in ("offline", "reject", "lost"):
            self.failure = failure
            with self.assertRaises(ValueError):
                self.client.migrate()
            self.assertEqual(wrapped, self.user.read_bytes())
            self.assertFalse(self.live or self.bindings.exists() or self.intent.exists())

    def test_crash_after_map_swap_resumes_without_duplicate(self):
        wrapped = self.legacy()
        self.failure = "power"
        with self.assertRaises(KeyboardInterrupt):
            self.client.migrate()
        self.assertEqual(self.user.read_bytes(), wrapped)
        self.assertTrue(self.intent.is_file())
        self.assertEqual(self.live, {"/usr/bin/true": "routed"})
        intent = self.intent.read_bytes()
        self.client.scan()
        report = self.client.review_shortcuts(True)
        self.client.answer_shortcuts(report, False)
        self.assertEqual(self.intent.read_bytes(), intent)
        self.assertFalse(self.bindings.exists())
        self.assertEqual(self.user.read_bytes(), wrapped)
        self.assertEqual(self.batches, 1)
        self.client.answer_shortcuts(self.client.review_shortcuts(), True)
        self.assertFalse(self.intent.exists() or self.user.exists())
        self.assertEqual(len(self.bindings.read_text().splitlines()), 1)
        self.assertEqual(self.client.migrate()["migrated"], 0)

    def test_restart_after_conflicting_change_does_not_claim_foreign_rule(self):
        old = self.legacy()
        self.failure = "power"
        with self.assertRaises(KeyboardInterrupt):
            self.client.migrate()
        self.live["/usr/bin/true"] = "via"
        with self.assertRaises(ValueError):
            self.client.migrate()
        self.assertTrue(self.intent.exists())
        self.assertEqual(self.user.read_bytes(), old)
        self.assertFalse(self.bindings.exists())

    def test_edited_during_transfer(self):
        old = self.legacy()
        s = rules.RouteSession(self.client)
        tx = rules.Changes()
        s.plan({r["key"]: r for r in self.client.applications()}, {}, tx, automatic=True)
        self.user.write_bytes(old + b"Comment=changed\n")
        with self.assertRaises(ValueError):
            s.commit(tx)
        self.assertFalse(self.batches or self.live)
        self.assertTrue(self.user.read_bytes().endswith(b"Comment=changed\n"))

    def test_unwrapped_application_changed_during_apply(self):
        for path in (self.source, self.user):
            with self.subTest(path=path):
                session = rules.RouteSession(self.client)
                tx = rules.Changes()
                apps = {r["key"]: r for r in self.client.applications()}
                session.plan(apps, {self.key: 1}, tx)
                path.write_bytes(self.original.replace(b"/usr/bin/true", b"/usr/bin/false"))
                with self.assertRaises(ValueError):
                    session.commit(tx)
                self.assertFalse(self.batches or self.live or self.intent.exists())
                self.source.write_bytes(self.original)
                self.user.unlink(missing_ok=True)

    def test_manual_via_is_never_replaced(self):
        self.live["/usr/bin/true"] = "via"
        c = self.client
        c.scan()
        row = c.entries[self.key]
        self.assertEqual((row["backend"], row["routeReason"]), ("manual", "via"))
        self.assertEqual(library.snapshot(c.entries), {})
        self.assertEqual(library.difference(c.entries, {self.key: 1}), ({}, [self.key]))
        self.assertEqual(rules.category_choices(c.entries, row["category"], 1), ({}, [self.key]))
        with self.assertRaises(ValueError):
            c.apply({self.key:1})
        original = self.legacy()
        c.migrate()
        self.assertEqual(self.user.read_bytes(), original)
        self.assertEqual(self.live["/usr/bin/true"], "via")

    def test_portable_and_read_only_preview(self):
        wrapped = self.legacy()
        self.client.native = False
        self.client.scan()
        self.client.native = True
        self.client.scan()
        self.assertEqual(self.user.read_bytes(), wrapped)
        self.assertFalse(self.batches)
        self.client.scan()
        self.assertEqual(self.batches, 0)
        self.assertEqual(self.user.read_bytes(), wrapped)

    def test_preview_cancel_and_manual_retry(self):
        c = self.client
        self.assertFalse(c.review_shortcuts(True).get("token"))
        wrapped = self.legacy()
        report = c.review_shortcuts(True)
        self.assertEqual((report["migrated"], report["files"], report["names"]), (1, 1, ["Steam"]))
        self.failure = "offline"
        self.assertEqual(c.answer_shortcuts(report, False), dict(declined=True))
        self.assertFalse(self.batches)
        self.assertEqual(self.user.read_bytes(), wrapped)
        self.failure = ""
        self.assertFalse(c.review_shortcuts(True))
        c.scan()
        self.assertEqual(c.entries[self.key]["backend"], "shortcut")
        self.assertEqual(c.answer_shortcuts(c.review_shortcuts(), True)["migrated"], 1)
        self.assertFalse(self.user.exists())
        self.assertEqual(self.live, {"/usr/bin/true": "routed"})

    def test_review_cannot_transfer_extra_copy_or_different_release(self):
        c = self.client
        wrapped = self.legacy()
        report = c.review_shortcuts(True)
        self.copy.write_bytes(wrapped)
        with self.assertRaisesRegex(ValueError, "изменился"):
            c.answer_shortcuts(report, True)
        self.assertEqual(self.user.read_bytes(), wrapped)
        self.assertEqual(self.copy.read_bytes(), wrapped)
        report = c.review_shortcuts(True)
        rules.INSTALLED_VERSION.write_text("v2.5.0-rc.2\n")
        with self.assertRaisesRegex(ValueError, "изменился"):
            c.answer_shortcuts(report, True)
        self.assertFalse(c.offered.exists() or self.batches)

    def test_review_failure_is_retryable(self):
        c = self.client
        original = self.legacy()
        report = c.review_shortcuts(True)
        self.failure = "reject"
        with self.assertRaisesRegex(ValueError, "No BPF"):
            c.answer_shortcuts(report, True)
        self.assertFalse(c.offered.exists() or self.live)
        self.assertEqual(original, self.user.read_bytes())
        self.assertEqual(c.review_shortcuts(True), report)

    def test_installer_prompt_no_repeat_and_no_root(self):
        self.enterContext(patch.object(rules, "installed_editor", return_value=True))
        self.enterContext(patch.dict(os.environ, DISPLAY=":test", NOVPN_UI_LANGUAGE="ru"))
        wrapped = self.legacy()
        tag = rules.INSTALLED_VERSION.read_text().strip()
        run = sp.run
        questions = []
        choice = 1
        def fake_dialog(cmd, **kw):
            if cmd[0] != "/usr/bin/kdialog":
                return run(cmd, **kw)
            if "--yesno" in cmd:
                self.assertEqual(self.user.read_bytes(), wrapped)
                self.assertFalse(self.live or self.batches)
                questions.append(cmd[-1])
            return sp.CompletedProcess(cmd, choice)
        with (patch.object(rules.os, "access", return_value=True),
              patch.object(rules.sp, "run", side_effect=fake_dialog)):
            with patch.object(rules.os, "getuid", return_value=0):
                rules.after_install(tag)
            rules.after_install("wrong-version")
            self.assertFalse(questions)
            rules.after_install(tag)
            self.assertEqual(len(questions), 1)
            self.assertIn("Steam", questions[0])
            self.assertIn("Восстановить исходные ярлыки?", questions[0])
            rules.after_install(tag)
            self.assertEqual(len(questions), 1)
            self.assertFalse(self.live or self.batches)
            self.assertEqual(self.user.read_bytes(), wrapped)
            choice = 0
            rules.INSTALLED_VERSION.write_text("v2.5.0-rc.2\n")
            with patch.dict(os.environ, NOVPN_UI_LANGUAGE="en"):
                rules.after_install("v2.5.0-rc.2")
            self.assertEqual(len(questions), 2)
            self.assertIn("Restore original shortcuts?", questions[1])
            self.assertIn("Steam", questions[1])
            self.assertEqual(self.live, {"/usr/bin/true": "routed"})
            self.assertFalse(self.user.exists())

    def test_per_game_via_keeps_bridge_until_removed(self):
        c = self.client
        (c.games / "42").write_text("vpn\n")
        wrapped = self.legacy()
        c.scan()
        self.assertEqual(c.entries[self.key]["backend"], "shortcut")
        self.assertEqual(self.user.read_bytes(), wrapped)
        (c.games / "42").unlink()
        group = self.home / ".local/share/Steam/steamapps"
        group.mkdir(parents=True)
        (group / "appmanifest_42.acf").write_text('"appid" "42"\n"name" "Offline"')
        c.migrate()
        c.scan()
        self.assertEqual(c.entries[self.key]["backend"], "file")
        c.apply({"42": 2})
        self.assertEqual(self.user.read_bytes(), wrapped)
        self.assertEqual((c.games / "42").read_text(), "vpn\n")
        self.assertFalse(self.live)
        c.scan()
        c.apply({"42": 0})
        self.assertFalse(self.user.exists() or (c.games / "42").exists())
        self.assertEqual(self.live, {"/usr/bin/true": "routed"})

    def test_system_dns_and_missing_program_remain_legacy(self):
        original = self.legacy(2)
        c = self.client
        c.scan()
        self.assertEqual(c.entries[self.key]["backend"], "shortcut")
        self.assertEqual(self.user.read_bytes(), original)
        self.assertFalse(self.live)
        self.user.unlink()
        self.source.write_bytes(self.original.replace(b"/usr/bin/true", b"/unknown-file-9999"))
        c.scan()
        c.apply({self.key: 1})
        self.assertIn(b"Exec=/usr/local/bin/novpn /unknown-file-9999", self.user.read_bytes())
        self.assertFalse(self.live)

    def test_fallback_only_for_legacy_torrent(self):
        client = self.client
        binary = self.home / "qbittorrent"
        shutil.copy("/usr/bin/true", binary)
        self.source.write_bytes(self.original.replace(b"/usr/bin/true", os.fsencode(binary)))
        client.scan()
        client.apply({self.key: 3})
        self.guard.assert_not_called()
        self.assertEqual(self.live, {str(binary): "strict"})
        client.scan()
        self.assertIn("файлу — 1", client.check_torrent_bindings()["message"])
        self.guard.assert_not_called()
        self.assertEqual(self.batches, 1)
        self.live.clear()
        with self.assertRaisesRegex(ValueError, "правило торрент-клиента изменилось"):
            client.check_torrent_bindings()
        self.guard.assert_not_called()
        self.live[str(binary)] = "strict"
        client.apply({self.key: 0})
        self.failure = "offline"
        client.scan()
        self.guard.side_effect = ValueError("No torrent socket")
        with self.assertRaisesRegex(ValueError, "No torrent socket"):
            client.apply({self.key: 3})
        self.assertFalse(self.user.exists())

    def test_managed_alias_cannot_be_edited_in_isolation(self):
        self.legacy()
        c = self.client
        c.migrate()
        c.scan()
        with self.assertRaises(ValueError):
            c.file_rules("remove", "/bin/true", lambda *a: self.fail("edit should be blocked"))
        self.assertEqual(self.live, {"/usr/bin/true": "routed"})
        self.failure = "offline"
        c.scan()
        self.assertEqual(c.entries[self.key]["backend"], "offline")
        with self.assertRaises(ValueError):
            c.apply({self.key: 0})

    def test_corrupt_state_keeps_original(self):
        old = self.legacy()
        self.bindings.write_bytes(b"B\tapp.desktop\t42\t/bin/true\n")
        with self.assertRaises(ValueError):
            self.client.migrate()
        self.assertEqual(self.user.read_bytes(), old)
        self.assertFalse(self.batches)
