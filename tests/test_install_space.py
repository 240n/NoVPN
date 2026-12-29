"""Temporary-filesystem tests for installation and rollback. Never call host service tools."""
import errno
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import install


class InstallSpaceTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.backups = self.root / "backups"
        stack.enter_context(patch.object(install, "BACKUPS", self.backups))
        stack.enter_context(patch.object(install, "other_sessions", return_value=[]))
        self.addon = stack.enter_context(patch.object(install.addon_install, "Addon")).return_value
        self.ctl = stack.enter_context(patch.object(install, "system", return_value=False))
        self.cmd = stack.enter_context(patch.object(install.sp, "run"))
        self.app = self.root / "bin" / "app"
        self.app.parent.mkdir()
        self.app.write_bytes(b"old")
        self.app.chmod(0o751)
        self.config = self.root / "etc" / "conf"
        self.files = {self.app: (b"new", 0o755), self.config: (b"settings", 0o640)}
        self.user = SimpleNamespace(pw_name="test", pw_uid=1000)

    def untouched(self):
        self.assertEqual(self.app.read_bytes(), b"old")
        self.assertEqual(self.app.stat().st_mode & 0o777, 0o751)
        self.assertFalse(self.config.exists())
        self.assertFalse(list(self.root.rglob(".novpn-stage-*")))
        self.assertFalse(list(self.root.rglob(".pending-*")))

    def test_out_of_space_before_stop(self):
        for number, code in ((1, errno.ENOSPC), (2, errno.EDQUOT), (3, errno.ENOSPC)):
            with self.subTest(sync=number), patch.object(
                install.os, "fsync", side_effect=[None] * (number - 1) + [OSError(code, "full")]
            ):
                with self.assertRaisesRegex(ValueError, "Не хватает места"):
                    install.apply(self.files, self.user)
                self.untouched()
                self.assertFalse(list(self.backups.iterdir()))
                self.assertTrue(all("stop" not in call.args and "disable" not in call.args
                                    for call in self.ctl.call_args_list))
                self.cmd.assert_not_called()
                self.addon.prepare.assert_not_called()

    def test_no_hardlinks_falls_back_to_private_copy(self):
        with patch.object(install.os, "link", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")):
            install.apply(self.files, self.user)
        self.assertEqual(self.app.read_bytes(), b"new")
        self.assertEqual(self.config.read_bytes(), b"settings")
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        backup, = self.backups.iterdir()
        self.assertRegex(backup.name, r"^before-[0-9a-z_]{8}$")
        self.assertEqual((backup / self.app.relative_to("/")).read_bytes(), b"old")
        self.assertFalse(list(self.root.rglob(".novpn-stage-*")))

    def test_commit_failure_undoes_only_already_changed_files(self):
        replace = os.replace

        def inject(source, destination):
            if destination == self.config and source.name.endswith(".new"):
                raise OSError(errno.ENOSPC, "full")
            return replace(source, destination)

        with patch.object(install.os, "replace", side_effect=inject):
            with self.assertRaises(OSError):
                install.apply(self.files, self.user)
        self.untouched()
        self.assertTrue(any("daemon-reload" in call.args for call in self.ctl.call_args_list))

    def test_rollback_after_new_files_written_does_not_recopy(self):
        def late(*args, **kwargs):
            self.assertEqual(self.app.read_bytes(), b"new")
            self.assertEqual(self.config.read_bytes(), b"settings")
            raise OSError(errno.ENOSPC, "late failure")

        self.cmd.side_effect = late
        with patch.object(install.os, "fsync", side_effect=[None, None, None]):
            with self.assertRaisesRegex(OSError, "late failure"):
                install.apply(self.files, self.user)
        self.untouched()

    def test_changed_process_list_cancels_before_stop(self):
        with patch.object(install.addon_install, "ensure_idle", side_effect=ValueError("in use")):
            with self.assertRaisesRegex(ValueError, "in use"):
                install.apply(self.files, self.user, require_idle=True)
        self.untouched()
        self.addon.prepare.assert_not_called()
        self.assertFalse(any("stop" in call.args for call in self.ctl.call_args_list))

    def test_repair_uses_the_staged_copy_and_rolls_it_back(self):
        stamp = self.root / "VERSION"
        stamp.write_bytes(b"bad")
        route = self.root / "novpn-route"
        files = {**self.files, stamp: (b"new version", 0o644), route: (b"route", 0o755)}
        def fail_start():
            self.assertEqual(stamp.read_bytes(), b"new version")
            self.assertEqual(route.read_bytes(), b"route")
            self.assertEqual(self.app.read_bytes(), b"new")
            raise RuntimeError("start refused")
        self.addon.start.side_effect = fail_start
        with patch.object(install.integrity, "STAMP", stamp), \
             patch.object(install.integrity, "LIB", self.root), \
             patch.object(install.build_native, "CORE_DEST", self.app), \
             patch.object(install, "RETIRED", ()), \
             patch.object(install.integrity, "CACHE", self.root / "cache"), \
             patch.object(install.integrity, "SIGNATURE", self.root / "sig"):
            with self.assertRaisesRegex(RuntimeError, "start refused"):
                install.apply(files, self.user, repair=True)
        self.assertEqual(stamp.read_bytes(), b"bad")
        self.assertFalse(route.exists())
        self.untouched()
        self.addon.resume_previous.assert_called_once()

    def test_unsafe_target_or_backup_is_refused(self):
        self.config.parent.mkdir()
        self.config.symlink_to(self.app)
        with self.assertRaises(ValueError):
            install.apply(self.files, self.user)
        self.assertTrue(self.config.is_symlink())
        self.config.unlink()
        self.untouched()
        self.assertFalse(list(self.backups.iterdir()))
        self.backups.chmod(0o755)
        with self.assertRaises(ValueError):
            install.apply(self.files, self.user)
        self.untouched()


if __name__ == "__main__":
    unittest.main()
