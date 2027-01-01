"""Replay observer snapshots without starting any process or setting Steam variables."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "gui"), str(ROOT / "lib")]
import manager


def row(appid="42", ino=11, status="unconfirmed", mode="?", wanted="direct"):
    return dict(appid=appid, ino=ino, status=status, mode=mode, wanted=wanted, reason="rule")


class LaunchNotifications(unittest.TestCase):
    def setUp(self):
        self.seen, self.pending, self.recent = set(), {}, {}

    def sample(self, now, *rows, limited=False):
        with patch.object(manager.game_state, "snapshot", return_value=dict(rows=list(rows), limited=limited)), \
                patch.object(manager.time, "monotonic", return_value=now):
            self.seen, result = manager.game_alerts({}, self.seen, self.pending, self.recent)
        return result

    def test_short_launches_do_not_notify(self):
        for i in range(100):
            self.assertFalse(self.sample(i * 5, row(str(1 + i % 5), i)))
            self.assertFalse(self.sample(i * 5 + 2, row(str(1 + i % 5), i)))
            self.assertFalse(self.sample(i * 5 + 4))
        self.assertFalse(self.pending or self.recent)

    def test_success_before_grace(self):
        self.assertFalse(self.sample(1, row()))
        self.assertFalse(self.sample(20.9, row()))
        self.assertFalse(self.sample(21, row(status="marked", mode="direct")))
        self.assertFalse(self.sample(60, row()))
        self.assertFalse(self.sample(79.9, row()))
        self.assertEqual(len(self.sample(80, row())), 1)

    def test_launcher_group_changes_and_temporarily_disappears(self):
        self.assertFalse(self.sample(0, row()))
        self.assertFalse(self.sample(10, row(ino=2)))
        self.assertEqual(len(self.sample(20, row(ino=3), row(ino=4))), 1)
        self.assertFalse(self.sample(45, row(ino=5, wanted="vpn")))
        self.assertFalse(self.sample(50))
        self.assertFalse(self.sample(60, row(ino=6)))
        self.assertFalse(self.sample(80, row(ino=7)))
        self.assertFalse(self.sample(321, row(ino=8)))  # ongoing, not a periodic reminder
        self.assertFalse(self.sample(330))
        self.assertFalse(self.sample(331, row(ino=9)))
        self.assertEqual(len(self.sample(351, row(ino=10))), 1)

    def test_other_titles_and_unknown_instances_are_independent(self):
        rows = [row("1"), row("2"), row("", 71), row("", 72)]
        self.assertFalse(self.sample(0, *rows))
        self.assertEqual(len(self.sample(20, *rows)), 3)  # two and a summary
        self.assertEqual(len(self.seen), 4)
        self.assertFalse(self.sample(22, *rows))
        self.assertFalse(self.sample(23, row("3")))
        self.assertEqual(len(self.sample(43, row("3"))), 1)

    def test_confirmed_issues_are_immediate_and_rearm_on_recovery(self):
        self.assertFalse(self.sample(0, row()))
        self.assertEqual(len(self.sample(21, row())), 1)
        for t, status in enumerate(("conflict", "error", "shared", "unsupported", "limited"), 22):
            self.assertEqual(len(self.sample(t, row(status=status))), 1)
            self.assertFalse(self.sample(t + .2, row(status=status, ino=22)))
        bad = row(status="marked", mode="direct", wanted="vpn")
        self.assertEqual(len(self.sample(31, bad)), 1)
        self.assertEqual(len(self.sample(32, row(status="marked", mode="vpn"))), 1)
        self.assertFalse(self.sample(33, row(status="marked", mode="direct")))
        self.assertEqual(len(self.sample(34, bad)), 1)
        self.assertEqual(len(self.sample(35, limited=True)), 1)

    def test_memory_bound(self):
        self.recent.update((str(i), 0) for i in range(1, manager.MAX_RECENT + 1))
        self.assertFalse(self.sample(0, row("9999")))
        self.assertEqual(len(self.sample(20, row("9999"))), 1)
        self.assertEqual(len(self.recent), manager.MAX_RECENT)
        self.assertFalse(self.sample(320))
        self.assertFalse(self.recent)

    def test_no_wrapper_warning_for_confirmed_game_but_real_problems_still_notify(self):
        chain = [("40", "100", "steam"), ("42", "110", "process")]
        helper = dict(row(status="shared"), chain=chain, path="app.slice/steam.service",
                      evidence="steam-log")
        game = dict(row(ino=12, status="marked", mode="direct"), evidence="scope",
                    path="app.slice/app-steam-app42-50.scope", chain=chain + [("50", "112", "wine")])
        self.assertFalse(self.sample(1, helper, game))
        self.assertEqual(len(self.sample(2, helper)), 1)
        self.assertFalse(self.sample(3, game, helper))
        self.assertEqual(len(self.sample(4, dict(helper, status="conflict"), game)), 1)
        self.assertEqual(len(self.sample(5, helper, dict(game, status="error", mode="?"))), 2)


class RestartSafety(unittest.TestCase):
    def test_resume_only_for_matching_tag_and_bounded_page(self):
        restore, tag = manager.restored_view, manager.VERSION
        for n in range(11):  # include the game preferences and Advanced pages
            args = ["--after-update", tag, str(n), "tray"]
            self.assertEqual(restore(args, True), (n, "tray"))
            self.assertEqual(restore(args, False), (n, "window"))
        for args in ([], ["--after-update", tag, "-1", "tray"], ["--after-update", tag, "11", "window"],
                     ["--after-update", tag, "09", "window"], ["--after-update", tag, "10.0", "tray"],
                     ["--after-update", tag, "7", "exec"], ["--after-update", "v1.0.0", "7", "tray"],
                     ["--after-update", tag, "7", "window", "--install"]):
            self.assertIsNone(restore(args, True))

    def test_reject_incomplete_or_mismatched_installation(self):
        tag = manager.VERSION
        with patch.object(manager.updates, "installed", return_value=tag) as installed, \
                patch.object(manager.integrity, "fixed_issue", return_value="") as check, \
                patch.object(manager.os, "access", return_value=True):
            for proof, page, view in [(None, 0, "window"), (["wrong"], -1, "window"),
                                      (["wrong"], True, "tray"), (["wrong"], 0, "../")]:
                with self.assertRaises(ValueError):
                    manager.restart_arguments(tag, proof, page, view)
            check.assert_not_called()
            for page in [9, 10]:
                for view in ("window", "tray", "minimized"):
                    cmd = manager.restart_arguments(tag, ["ok"], page, view)
                    self.assertEqual(manager.restored_view(cmd[1:], True), (page, view))
            self.assertEqual(manager.restart_arguments(tag, ["ok"], 4, "tray"),
                             ["/usr/local/bin/novpn-manager", "--after-update", tag, "4", "tray"])
            check.return_value = "Изменён"
            with self.assertRaises(ValueError):
                manager.restart_arguments(tag, ["bad"], 4, "tray")
            check.return_value = ""
            installed.return_value = "v2.2.4"
            with self.assertRaises(ValueError):
                manager.restart_arguments(tag, ["bad"], 4, "tray")
