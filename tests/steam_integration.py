#!/usr/bin/env python3
"""Exercise the actual Rust event loop against disposable cgroup/proc trees."""

import os
import subprocess as sp
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from steam_fixture import Fixture, read, wait_for  # noqa: E402

BIN = Path(sys.argv.pop(1)).resolve()
NEW = "games.slice/vendor.slice/future-779.scope"


def tags(app=570, **extra):
    return {"SteamAppId": app, "STEAM_COMPAT_APP_ID": app, **extra}


class Observer(unittest.TestCase):
    def setUp(self):
        self.f = self.enterContext(Fixture()) if hasattr(self, "enterContext") else Fixture()
        if not hasattr(self, "enterContext"):
            self.addCleanup(self.f.__exit__, None, None, None)
        self.client = self.f.steam()

    def test_launch_exec_incomplete_environment_uses_short_recheck(self):
        f = self.f
        f.start(BIN)
        rel = f.legacy(570, 77)
        proc = f.process(rel, 77, "steam-launch-wr", 40, tags(), join=False)
        path = proc / "environ"
        path.unlink()
        f.assign(rel, [77])
        f.expect(rel, status="shared")
        self.assertNotIn(rel, read(f.nft))
        # Recover without creating or touching a cgroup directory.
        path.write_bytes(b"SteamAppId=570\0NOVPN_ROUTE=direct\0")
        wait_for(lambda: f.rows().get(rel, {}).get("status") == "marked", timeout=0.28)
        self.assertIn(rel, read(f.nft))

    def test_viavpn_after_direct_parent_preserves_only_parent_mark(self):
        f = self.f
        inherited = tags(
            570,
            NOVPN_ROUTE="direct",
            NOVPN_GAME_ID=570,
            NOVPN_GAME_MODE="direct",
            NOVPN_GAME_SOURCE="explicit",
        )
        f.process(NEW, 70, "parent", 40, inherited)
        f.start(BIN)
        f.expect(NEW, status="marked")
        via = "app.slice/viavpn-71.scope"
        # Even a child preserving stale env in the new scope must not be remarked.
        f.process(via, 71, "child", 70, inherited)
        f.expect(via, status="system", mode="vpn")
        f.process("other.slice/game.scope", 72, "reaper", 71, tags(570))
        f.expect("other.slice/game.scope", status="system", mode="vpn")
        f.process("app.slice/new-vendor.scope", 73, "child", 70, tags(570, NOVPN_ROUTE="vpn"))
        f.expect("app.slice/new-vendor.scope", status="system", mode="vpn")
        for group in (via, "other.slice/game.scope", "app.slice/new-vendor.scope"):
            self.assertNotIn(group, read(f.nft))
        self.assertIn(NEW, read(f.nft))

    def test_steam_log_after_rename_and_reparent(self):
        f = self.f
        f.process(NEW, 77, "not-a-known-title", 1)
        added = "[2026-03-12 11:15:12] AppID 730 adding PID 77 as a tracked process"
        f.log.write_text(added + "\n")
        f.start(BIN)
        wait_for(lambda: "подключён журнал" in read(f.root / "log"))
        time.sleep(0.08)
        self.assertNotIn(NEW, f.rows(), "an old event must not be replayed")
        with f.log.open("a") as out:
            out.write("unrelated line with sensitive details\n" + added[:28])
            out.flush()
            time.sleep(0.035)
            self.assertNotIn(NEW, f.rows())
            out.write(added[28:] + "\n")
        f.expect(NEW, app=730, status="marked", evidence="steam-log")
        self.assertNotIn("sensitive", read(f.detail) + read(f.root / "log"))
        with f.log.open("a") as out:
            out.write("[2026-03-12 11:15:13] AppID 730 no longer tracking PID 77, exit code 0\n")
        wait_for(lambda: NEW not in f.rows() and not f.nft.exists())

    def test_log_cannot_override_disagreement_or_recycled_pid(self):
        f = self.f
        f.process(NEW, 77, "renamed", 1, tags(570))
        f.start(BIN)
        wait_for(lambda: "подключён журнал" in read(f.root / "log"))
        f.expect(NEW, app=570, status="marked")
        with f.log.open("a") as out:
            out.write("[2026-03-12 11:15:12] AppID 730 adding PID 77 as a tracked process\n")
        f.expect(NEW, status="conflict")
        self.assertFalse(f.nft.exists())
        f.process(NEW, 77, "new-browser", 1)
        wait_for(lambda: NEW not in f.rows() and not f.nft.exists())

    def test_missing_log_does_not_break_primary_methods(self):
        f = self.f
        f.log.unlink()
        f.start(BIN)
        f.process(NEW, 79, "renamed", 40, tags(999))
        f.expect(NEW, app=999, status="marked")

    def test_renamed_steam_client_after_reparent(self):
        f = self.f
        f.process(
            self.client, 40, "client-of-tomorrow", 1, {"NOVPN_STEAM_CLIENT": 1, "NOVPN_ROUTE": "direct"}
        )
        f.process(NEW, 77, "not-a-known-title", 1, tags(570))
        f.start(BIN)
        f.expect(NEW, app=570, mode="direct", reason="client")
        self.assertIn(NEW, read(f.nft))

    def test_rescoped_system_dns_and_default_dns(self):
        f = self.f
        f.process(NEW, 77, "new-game", 40, tags(570, NOVPN_DNS="system"))
        f.start(BIN)
        f.expect(NEW, mode="direct", system_dns=True)
        self.assertIn("127.0.0.53", read(f.nft))
        self.assertLess(read(f.nft).index("novpn-dns-"), read(f.nft).index("novpn-cg-"))
        f.process(NEW, 77, "new-game", 40, tags(570))
        f.expect(NEW, mode="direct", system_dns=False)
        self.assertNotIn("127.0.0.53", read(f.nft))

    def test_daemon_without_steam_parent(self):
        f = self.f
        f.drop(self.client)
        rel = "app.slice/run-p923-i125.service"
        f.process(rel, 91, "unknown", 1, tags(777, NOVPN_ROUTE="direct"))
        f.start(BIN)
        f.expect(rel, app=777, status="marked", mode="direct", reason="environment")
        f.process(rel, 100, "unrelated", 1)
        f.wake()
        f.expect(rel, status="shared", mode="?")
        self.assertFalse(f.nft.exists())

    def test_new_service_late_same_pid_exec(self):
        f = self.f
        f.drop(self.client)
        f.start(BIN)
        rel = "app.slice/vendor-next.service"
        f.process(rel, 91, "outside", 1, start=120)
        time.sleep(0.18)
        self.assertNotIn(rel, f.rows())
        # Only the exec identity changes, with no membership or directory event.
        f.process(rel, 91, "outside", 1, tags(777, NOVPN_ROUTE="direct"), start=120, join=False)
        f.expect(rel, app=777, status="marked", mode="direct", reason="environment")

    def test_service_child_and_untrusted_single_tag_without_steam(self):
        f = self.f
        f.drop(self.client)
        for rel, pid in (("app.slice/next.service/runtime", 93), ("top.service", 94)):
            f.process(rel, pid, "unknown", 1, tags(888, NOVPN_ROUTE="direct"))
        f.process("other.service", 95, "unknown", 1, {"SteamAppId": 123})
        f.start(BIN)
        f.expect("top.service", app=888, status="marked")
        f.expect("app.slice/next.service/runtime", app=888, status="marked")
        f.expect("other.service", app=123, status="unconfirmed", mode="?")
        self.assertNotIn("other.service", read(f.nft))

    def test_existing_legacy_and_late_pid(self):
        f = self.f
        path = f.game(570, 91)
        f.start(BIN)
        f.expect(path, app=570, status="marked", evidence="scope", mode="direct")
        self.assertIn("level 5", read(f.nft))
        self.assertIn("app-steam-app570-91.scope direct", read(f.raw))
        delayed = f.legacy(730, 92)
        f.group(delayed)
        time.sleep(0.06)
        f.process(delayed, 92, parent=40)
        f.expect(delayed, app=730, status="marked", reason="parent")
        f.drop(path)
        wait_for(lambda: path not in read(f.nft))
        self.assertIn(delayed, read(f.nft))
        f.stop()
        self.assertFalse(any(path.exists() for path in (f.raw, f.detail, f.nft)))

    def test_new_names_and_intermediate_launcher(self):
        f = self.f
        f.start(BIN)
        launcher = "app.slice/vendor-launch.service"
        f.process(launcher, 51, "new-launcher", 40, {"SteamGameId": "730"})
        f.process(launcher, 52, "Proton-X", 51)
        f.process(NEW, 53, "other.exe", 52, {"SECRET": "never show me"})
        row = f.expect(NEW, app=730, status="marked", mode="direct", evidence="parent")
        self.assertEqual(
            [x.split(":")[-1] for x in row["chain"].split(",")], ["steam", "launcher", "proton", "wine"]
        )
        self.assertIn("level 6", read(f.nft))
        self.assertNotIn("never show me", read(f.detail) + read(f.root / "log"))
        self.assertNotIn("other.exe", read(f.detail))
        # Losing the launcher doesn't erase a confirmed live process.
        f.process(NEW, 53, "other.exe", 1, start=f.starts[53])
        f.drop(launcher)
        f.expect(NEW, app=730, status="marked", evidence="continuity")
        # A new owner of the PID must never inherit the old route.
        f.process(NEW, 53, "other.exe", 1)
        wait_for(lambda: NEW not in f.rows() and not f.nft.exists())

    def test_same_pid_exec_and_new_pid_within_scope(self):
        f = self.f
        f.process(NEW, 55, "stage-A", 40, tags())
        f.start(BIN)
        f.expect(NEW, app=570, mode="direct")
        f.process(NEW, 55, "stage-B", 40, tags(570, NOVPN_ROUTE="vpn"), start=f.starts[55])
        f.expect(NEW, app=570, mode="vpn", status="system")
        self.assertFalse(f.nft.exists())
        f.process(NEW, 56, "future", 40, tags(730), join=False)
        f.assign(NEW, [56])
        f.expect(NEW, app=730, mode="direct", status="marked")
        f.assign(NEW, [])
        wait_for(lambda: not f.nft.exists())

    def test_migration_and_recreation_with_same_name(self):
        f = self.f
        f.process(NEW, 57, "runner", 40, tags())
        f.start(BIN)
        first = f.expect(NEW, app=570, status="marked")
        new = "other.scope"
        # Moving the same task between cgroups must not attach two rules.
        f.assign(NEW, [])
        f.process(new, 57, "runner", 1, start=f.starts[57])
        f.expect(new, app=570, status="marked")
        self.assertNotIn(NEW, read(f.nft))
        (f.base / NEW).rename(f.root / "retired")
        f.members.pop(NEW)
        f.game(100, 58)
        f.process(NEW, 59, "launcher2", 40, tags(101, NOVPN_ROUTE="vpn"))
        other = f.expect(NEW, app=101, status="system")
        self.assertNotEqual(other["ino"], first["ino"])
        self.assertNotIn(NEW, read(f.nft))

    def test_migration_with_a_gap_and_pid_reuse(self):
        f = self.f
        f.process(NEW, 57, "future", 40, tags(570, NOVPN_DNS="system"))
        f.start(BIN)
        f.expect(NEW, status="marked")
        f.drop(NEW)
        wait_for(lambda: not f.nft.exists() and NEW not in f.rows())
        # The old rule must disappear during migration. The same live task
        # can then return with its previous parent and environment gone.
        path = "other.slice/moved.scope"
        f.process(path, 57, "game.exe", 1, start=f.starts[57])
        f.expect(path, app=570, status="marked", evidence="continuity", system_dns=True)
        self.assertNotIn(NEW, read(f.nft))
        f.drop(path)
        wait_for(lambda: not f.nft.exists() and path not in f.rows())
        f.process(NEW, 57, "other-application", 1)
        f.wake()
        time.sleep(0.08)
        self.assertFalse(f.nft.exists())
        self.assertNotIn(NEW, f.rows())

    def test_expired_migration_does_not_inherit_the_route(self):
        f = self.f
        f.process(NEW, 73, "launcher", 40, tags())
        f.start(BIN)
        f.expect(NEW, status="marked")
        f.drop(NEW)
        wait_for(lambda: not f.nft.exists() and NEW not in f.rows())
        time.sleep(2.15)
        f.process("old.scope", 73, "unidentified", 1, start=f.starts[73])
        f.wake()
        time.sleep(0.1)
        self.assertNotIn("old.scope", f.rows())
        self.assertFalse(f.nft.exists())

    def test_launcher_group_empties_with_nested_game(self):
        f = self.f
        child = NEW + "/game"
        f.process(NEW, 61, "launcher", 40, tags(570))
        f.process(child, 62, "game.exe", 61)
        f.start(BIN)
        f.expect(NEW, app=570, status="marked")
        self.assertEqual(1, read(f.nft).count("socket cgroupv2"))
        f.assign(NEW, [])
        f.process(child, 62, "game.exe", 1, start=f.starts[62])
        f.wake()
        f.expect(child, app=570, status="marked", evidence="continuity")
        self.assertEqual(1, read(f.nft).count("socket cgroupv2"))

    def test_single_tag_with_no_lineage_is_not_enough(self):
        f = self.f
        f.process(NEW, 51, "app", 1, {"SteamAppId": 570})
        f.start(BIN)
        f.expect(NEW, app=570, status="unconfirmed", mode="?")
        self.assertFalse(f.nft.exists())
        f.process(NEW, 51, "app", 40, {"SteamAppId": 570})
        f.expect(NEW, app=570, status="marked")

    def test_future_launch_without_appid_warns(self):
        f = self.f
        f.process(NEW, 61, "unknown", 40, {"SteamGameId": 2**40})
        f.start(BIN)
        f.expect(NEW, app=0, status="unconfirmed", mode="?")
        self.assertFalse(f.nft.exists())

    def test_policy_and_explicit_override(self):
        f = self.f
        (f.root / "via").write_text("570 730 872\n")
        (f.prefs / "730").write_text("direct\n")
        (f.prefs / "872").write_text("vpn\n")
        f.process(NEW, 61, "unknown", 40, tags())
        f.start(BIN)
        f.expect(NEW, app=570, mode="vpn", reason="global")
        f.process(NEW, 61, "unknown", 40, tags(730))
        f.expect(NEW, app=730, mode="direct", reason="rule")
        f.process(
            NEW,
            61,
            "unknown",
            40,
            tags(872, NOVPN_GAME_ID=872, NOVPN_GAME_MODE="direct", NOVPN_GAME_SOURCE="explicit"),
        )
        f.expect(NEW, app=872, mode="direct", reason="explicit", evidence="hook")
        f.process(NEW, 61, "unknown", 40, tags(872, NOVPN_ROUTE="direct"))
        f.expect(NEW, app=872, mode="vpn", reason="rule")

    def test_same_appid_first_uses_hook_then_needs_a_rule(self):
        f = self.f
        explicit = tags(570, NOVPN_GAME_ID=570, NOVPN_GAME_MODE="direct", NOVPN_GAME_SOURCE="explicit")
        f.process(NEW, 61, "launcher", 40, explicit)
        f.start(BIN)
        f.expect(NEW, app=570, status="marked", reason="explicit")
        (f.prefs / "570").write_text("vpn\n")
        other = "app.slice/vendor-launch.service"
        f.process(other, 72, "launcher", 1, tags(570, NOVPN_ROUTE="direct"))
        f.expect(other, app=570, status="system", mode="vpn", reason="rule")
        f.expect(NEW, status="marked", reason="explicit")
        self.assertIn(NEW, read(f.nft))
        self.assertNotIn(other, read(f.nft))

    def test_untagged_member_cannot_hide_behind_explicit_choice(self):
        f = self.f
        f.process(NEW, 61, "launcher", 40, tags(570, NOVPN_GAME_ID=570, NOVPN_GAME_MODE="direct"))
        f.start(BIN)
        f.expect(NEW, app=570, status="marked")
        (f.prefs / "570").write_text("vpn\n")
        f.process(NEW, 62, "sibling", 40, tags(570, NOVPN_ROUTE="direct"))
        f.expect(NEW, status="conflict")
        self.assertFalse(f.nft.exists())

    def test_preferences_reread_for_new_appid_and_reload(self):
        f = self.f
        f.process(NEW, 61, "launcher", 1, tags(570, NOVPN_ROUTE="direct"))
        f.start(BIN)
        f.expect(NEW, app=570, status="marked")
        (f.prefs / "570").write_text("vpn\n")
        other = "app.slice/vendor-launch.service"
        f.process(other, 72, "launcher", 1, tags(730, NOVPN_ROUTE="direct"))
        f.expect(other, app=730, status="marked")
        f.expect(NEW, app=570, mode="vpn", reason="rule")
        f.wake()
        f.expect(NEW, mode="vpn", status="system")
        (f.prefs / "570").unlink()
        f.wake()
        f.expect(NEW, reason="environment", status="marked")

    def test_unknown_service_ancestry_is_bounded(self):
        f = self.f
        rel = "app.slice/no-known-prefix.service"
        f.process(rel, 100, "launcher", 1, tags(570, NOVPN_ROUTE="direct"))
        for pid in range(101, 125):
            f.process(rel, pid, "helper", pid - 1)
        f.start(BIN)
        # 25 unlabelled/labelled members exceed the ancestry limit.
        # Neither the name of the unit nor another process may relax it.
        f.expect(rel, status="shared", count=25)
        self.assertFalse(f.nft.exists())
        f.assign(rel, list(range(100, 124)))
        f.wake()
        row = f.expect(rel, app=570, evidence="parent", status="marked", count=24)
        self.assertEqual([int(x.split(":")[0]) for x in row["chain"].split(",")], list(range(100, 124)))

    def test_mixed_foreign_and_unsafe(self):
        f = self.f
        f.process(NEW, 70, "game", 40, tags())
        f.process(NEW, 71, "desktop", 1)
        f.start(BIN)
        f.expect(NEW, status="shared", mode="?")
        f.process(NEW, 71, "second", 40, tags(730))
        f.expect(NEW, status="conflict", mode="?")
        f.process(NEW, 71, "other", 40, tags(), uid=5555)
        f.expect(NEW, status="shared")
        unsafe = 'app.slice/bad";add table.scope'
        f.process(unsafe, 72, "other", 40, tags(1001))
        wait_for(lambda: any(r["status"] == "unsupported" for r in f.rows().values()))
        self.assertFalse(f.nft.exists())
        self.assertNotIn("bad", read(f.detail))

    def test_protects_unrelated_descendant(self):
        f = self.f
        f.process(NEW, 81, "launcher", 40, tags())
        f.process(NEW + "/foreign", 82, "browser", 1)
        f.start(BIN)
        f.expect(NEW, status="shared")
        self.assertFalse(f.nft.exists())
        f.process(NEW + "/foreign", 82, "game", 81, tags())
        f.expect(NEW, status="marked")
        self.assertEqual(1, read(f.nft).count("socket cgroupv2"))

    def test_two_games_inside_direct_steam(self):
        f = self.f
        for pid, appid in ((91, 570), (92, 730)):
            f.process(self.client, pid, "game", 40, tags(appid))
        f.start(BIN)
        data = read(f.detail)
        self.assertEqual(2, data.count("\tinherited\t"))
        self.assertIn("\t570\tdirect\tdirect", data)
        self.assertIn("\t730\tdirect\tdirect", data)
        self.assertFalse(f.nft.exists())

    def test_system_client_and_disagreement(self):
        f = self.f
        f.drop(self.client)
        f.steam(False)
        f.process(NEW, 51, "example", 40, tags(111))
        f.start(BIN)
        f.expect(NEW, status="system", mode="vpn")
        f.process(NEW, 51, "example", 40, tags(111, SteamGameId="222"))
        f.expect(NEW, status="conflict", mode="?")
        self.assertFalse(f.nft.exists())

    def test_repair_and_retry(self):
        f = self.f
        rel = f.game()
        f.start(BIN)
        f.expect(rel, status="marked")
        f.nft.unlink()
        (f.run / "nft.created").touch()
        wait_for(f.nft.exists)
        original = read(f.nft)
        f.nft.write_text(original.replace("0x2024", "0x9090"))
        f.wake()
        wait_for(lambda: read(f.nft) == original)
        f.nft.unlink()
        (f.run / "fail-nft").touch()
        f.wake()
        f.expect(rel, status="error", mode="?")
        (f.run / "fail-nft").unlink()
        f.wake()
        f.expect(rel, status="marked", mode="direct")
        self.assertIn(rel, read(f.nft))

    def test_child_during_commit_rechecks_group_without_rewriting_nft(self):
        f = self.f
        f.process(NEW, 77, "launcher", 40, tags())
        race = f.run / "changed-before-bpf"
        race.touch()
        f.start(BIN)
        f.expect(NEW, mode="direct", status="nft-only")
        rules = f.nft.stat()
        # Adding a PID to an existing cgroup does not generate a directory
        # event. The observer has to schedule its own fresh sample.
        f.process(NEW, 78, "renamed", 77)
        race.unlink()
        wait_for(lambda: f.rows().get(NEW, {}).get("status") == "marked", timeout=1.6)
        f.expect(NEW, app=570, count=2, evidence="parent", mode="direct")
        self.assertEqual(f.nft.stat().st_mtime_ns, rules.st_mtime_ns)
        self.assertEqual(f.nft.stat().st_ino, rules.st_ino)

    def test_unrelated_child_during_commit_cancels_pending_mark(self):
        f = self.f
        f.process(NEW, 77, "launcher", 40, tags())
        race = f.run / "changed-before-bpf"
        race.touch()
        f.start(BIN)
        f.expect(NEW, mode="direct", status="nft-only")
        f.process(NEW, 79, "unrelated", 1)
        race.unlink()
        f.expect(NEW, mode="?", status="shared")
        self.assertFalse(f.nft.exists())
        f.assign(NEW, [77])
        f.expect(NEW, status="marked", count=1)

    def test_bpf_error_does_not_trigger_continuous_retries(self):
        f = self.f
        f.process(NEW, 77, "launcher", 40, tags())
        fail = f.run / "fail-bpf"
        fail.touch()
        f.start(BIN)
        f.expect(NEW, mode="direct", status="nft-only")
        fail.unlink()
        time.sleep(0.65)
        self.assertEqual(f.rows()[NEW]["status"], "nft-only")
        f.wake()
        f.expect(NEW, mode="direct", status="marked")

    def test_bpf_fallback_and_repair(self):
        f = self.f
        path = f.game(101, 107)
        (f.run / "fail-bpf").touch()
        f.start(BIN)
        f.expect(path, mode="direct", status="nft-only")
        self.assertIn(path, read(f.nft))
        (f.run / "fail-bpf").unlink()
        f.wake()
        f.expect(path, mode="direct", status="marked")
        (f.run / "fail-bpf").touch()
        f.wake()
        f.expect(path, mode="direct", status="nft-only")

    def test_does_not_read_another_user_group(self):
        f = self.f
        other = f.root / "sys/fs/cgroup/user.slice/user-9999.slice/user@9999.service" / NEW
        other.mkdir(parents=True)
        (other / "cgroup.procs").write_text("55\\n")
        f.process(NEW, 55, "remote", 40, tags(), uid=9999, join=False)
        f.start(BIN)
        self.assertFalse(f.rows())
        self.assertFalse(f.nft.exists())

    def test_stale_parent_and_changed_group_credentials(self):
        f = self.f
        f.process("app.slice/download.service", 62, "old-launcher", 40, tags(), start=800)
        f.process(NEW, 63, "renamed", 62, start=700)
        f.start(BIN)
        self.assertNotIn(NEW, f.rows())
        self.assertNotIn(NEW, read(f.nft))
        f.process(NEW, 63, "new", 40, tags(), uid=9999)
        f.wake()
        wait_for(lambda: NEW not in read(f.nft))
        f.process(NEW, 63, "new", 40, tags())
        f.expect(NEW, status="marked")

    def test_timer_mode_and_inactive_session(self):
        f = self.f
        f.drop(self.client)
        f.desktop(5)
        f.start(BIN, poll=True)
        self.assertIn("v21\tpoll\tok", read(f.detail))
        self.assertEqual(f.rows(), {})
        f.process(NEW, 60, "unfamiliar", 1, tags(313, NOVPN_ROUTE="direct"))
        f.expect(NEW, app=313, status="marked")
        original = f.detail.stat().st_mtime_ns
        time.sleep(0.6)
        self.assertEqual(original, f.detail.stat().st_mtime_ns)

    def test_unprivileged_protocol(self):
        f = self.f
        for args in (
            ["--service", "4242", "0x2024", "1", ""],
            ["--mark-slice", "4242", "42", "attach", "0x2024"],
            ["--mark-torrent", "4242", "42", "novpn-torrent-abcdef0123456789.scope", "0x2024", "2"],
            ["--simulate", str(f.run), "4242"],
            ["--simulate", str(f.root), "../0"],
            ["--simulate", str(f.root), "0"],
        ):
            self.assertNotEqual(sp.run([BIN, *args], capture_output=True, timeout=1).returncode, 0)
        self.assertFalse(f.detail.exists())


if __name__ == "__main__":
    if os.getuid() == 0:
        raise SystemExit("use a regular user")
    unittest.main(verbosity=2)
