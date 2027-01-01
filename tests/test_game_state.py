"""Observer <-> command line, activity page and on-demand meter contract."""

import os
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "gui"), str(ROOT / "tests")]
import game_state as gs
import monitor
import traffic
import reference_meter
from steam_fixture import Fixture


class GameState(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.uid = os.getuid() or 4242
        self.f = f = stack.enter_context(Fixture(self.uid))
        self.rel = "games.slice/vendor.scope"
        self.key = gs.scope_key(self.rel)
        f.process(self.rel, 100, "launcher )")
        self.base = f.root / "sys/fs/cgroup"
        self.ino = (f.base / self.rel).stat().st_ino
        for obj, key, value in [
            (traffic, "CGROUP", self.base),
            (traffic, "RUNTIME", f.run),
            (gs, "CGROUP", self.base),
            (gs, "RUNTIME", f.run),
            (gs, "PROC", f.proc),
        ]:
            stack.enter_context(patch.object(obj, key, value))
        self.write()

    def write(self, **changes):
        item = dict(
            path=self.rel,
            ino=self.ino,
            appid=700,
            desired="direct",
            mode="direct",
            reason="rule",
            evidence="steam-log",
            status="marked",
            count=1,
            chain="100:101:launcher",
        )
        item.update(changes)
        self.f.detail.write_text("v21\tevents\tok\n" + "\t".join(map(str, item.values())) + "\n")

    def snapshot(self):
        return gs.snapshot(self.uid)

    def test_device_and_diagnostic_chain(self):
        row = self.snapshot()["rows"][0]
        self.assertEqual(row["appid"], "700")
        self.assertEqual(row["key"], self.key)
        summary = gs.describe(row, self.uid)
        self.assertIn("журнал", summary["evidence"])
        self.assertIn("launcher ) (100)", summary["chain"])
        self.assertEqual(summary["reason"], "Правило для игры")
        self.f.process(self.rel, 100, "new-owner", start=555)
        self.assertEqual(gs.describe(row, self.uid)["chain"], "Лаунчер (100)")

    def test_cli_and_diagnostics(self):
        from diagnostics import processes

        self.write(mode="vpn", desired="vpn", status="system")
        report = "\n".join(gs.listing(self.snapshot(), self.uid))
        self.assertIn("Steam 700", report)
        with patch("diagnostics.output", return_value=report):
            result = processes()
        self.assertEqual(result[0]["detail"], self.rel)
        self.assertEqual(result[0]["value"], "Система")
        self.write(status="inherited")
        self.assertEqual(list(gs.listing(self.snapshot(), self.uid)), [])

    def test_system_dns_field(self):
        self.f.detail.write_text(self.f.detail.read_text().rstrip("\n") + "\tsystem-dns\n")
        row = self.snapshot()["rows"][0]
        self.assertTrue(gs.describe(row, self.uid)["systemDns"])
        rows, _ = monitor.session_rows(self.uid, self.snapshot())
        self.assertTrue(rows[self.key]["systemDns"])

    def test_stale_inode_and_symlink_are_ignored(self):
        self.write(ino=self.ino + 1)
        self.assertEqual(self.snapshot()["rows"], [])
        self.assertFalse(traffic.scopes(self.uid))
        (self.f.base / "shortcut.scope").symlink_to(self.f.base / self.rel)
        for path in [
            "shortcut.scope",
            "../games.slice/vendor.scope",
            "/etc/passwd",
            "foo/../group.scope",
            'foo";drop.scope',
            "x//a.scope",
            "device\\",
        ]:
            self.write(path=path)
            self.assertEqual(self.snapshot()["rows"], [])
            self.assertNotIn(gs.scope_key(path), traffic.scopes(self.uid))

    def test_corruption_and_unsupported_group(self):
        for invalid in [
            dict(chain="11:1:pwd"),
            dict(evidence="fake"),
            dict(mode="DIRECT"),
            dict(appid="9.5"),
            dict(reason=""),
            dict(ino="-1"),
            dict(chain="11:5:steam\njunk"),
        ]:
            self.write(**invalid)
            self.assertEqual(self.snapshot()["source"], "invalid")
            self.assertFalse(traffic.scopes(self.uid))
        self.write(path=f"unsupported-{self.ino}", status="unsupported", mode="?")
        self.assertTrue(gs.describe(self.snapshot()["rows"][0], self.uid)["issue"])
        self.assertFalse(traffic.scopes(self.uid))
        self.f.detail.write_text("v21\tpoll\tok\n" + "a" * gs.MAX_BYTES)
        self.assertEqual(self.snapshot()["source"], "invalid")
        self.f.detail.unlink()
        self.assertIsNone(self.snapshot())

    def test_new_and_existing_scopes(self):
        f = self.f
        names = traffic.scopes(self.uid)
        self.assertEqual(names, {self.key: (f.prefix + "/" + self.rel, self.ino)})
        rows, owners = monitor.session_rows(self.uid, self.snapshot())
        self.assertEqual(owners, {"100": self.key})
        self.assertEqual(rows[self.key]["appid"], "700")
        self.assertEqual(rows[self.key]["mode"], "direct")
        old = f.game(570, 101)
        self.write(path=old, ino=(f.base / old).stat().st_ino, appid="570")
        self.assertEqual(set(traffic.scopes(self.uid)), {Path(old).name})
        f.drop(old)
        self.assertFalse(traffic.scopes(self.uid))

    def test_nested_counters_and_independent_validation(self):
        child = "games.slice/vendor.scope/runtime"
        paths = {"inner": (child, 1), "outer": ("games.slice/vendor.scope", 3)}
        rules = reference_meter.program("novpn_meter_123", paths, "lan", devices=["tun0"])
        self.assertLess(rules.index('"' + child + '"'), rules.index('"games.slice/vendor.scope"'))
        self.assertIn("hook postrouting", rules)
        self.assertIn("timeout 4s", rules)
        self.assertNotIn("mark set", rules)
        for unsafe in ['bad"; #', "a/../b", "/tmp/file"]:
            with self.assertRaises(ValueError):
                reference_meter.program("novpn_meter_123", {"fake": (unsafe, 1)}, "lan")
        with self.assertRaises(ValueError):
            reference_meter.program("novpn_meter_123", paths, "lan", devices=['foo"'])

    def test_meter_never_guesses_or_carries_a_device_to_a_replacement(self):
        meter = monitor.LiveMeter()
        self.addCleanup(meter.close)
        meter.uid = self.uid

        def data(t, rx, tx, wan, via, gen="1"):
            return dict(
                generation=gen,
                iface="eth0",
                devices=["tun0"],
                time=t,
                values={self.key: dict(rx=rx, tx=tx, wan=wan, dev0_=via)},
            )

        with patch.object(meter, "full", return_value=data(1, 0, 0, 0, 0)):
            first = meter.poll()
        self.assertEqual(first["launches"][0]["device"], "")
        self.assertEqual(first["observer"], "events")
        self.assertEqual(meter.update(data(2, 0, 100, 0, 100))["launches"][0]["device"], "tun0")
        mixed = meter.update(data(3, 0, 300, 100, 200))["launches"][0]
        self.assertEqual(mixed["device"], "eth0 + tun0")
        self.assertEqual(meter.update(data(4, 0, 300, 100, 200))["launches"][0]["age"], 1)
        self.assertEqual(meter.update(data(5, 0, 0, 0, 0, "2"))["launches"][0]["device"], "")
        no_device = meter.update(data(6, 0, 100, 0, 0, "2"))["launches"][0]
        self.assertEqual(no_device["device"], "")
        self.assertEqual(no_device["age"], -1)
        self.assertEqual(meter.update(data(7, 0, 200, 100, 0, "2"))["launches"][0]["device"], "eth0")
        for t in range(8, 40):
            result = meter.update(data(t, 0, 200, 100, 0, "2"))
        self.assertFalse(result["launches"][0]["device"])

    def test_inherited_group_is_counted_once(self):
        path = self.f.steam()
        self.f.process(path, 200, "game", 40)
        self.write(
            path=path, ino=(self.f.base / path).stat().st_ino, status="inherited", chain="200:103:process"
        )
        self.assertEqual(set(traffic.scopes(self.uid)), {"novpn-1.scope"})
        row = self.snapshot()["rows"][0]
        self.assertTrue(gs.describe(row, self.uid)["shared"])
        rows, _ = monitor.session_rows(self.uid, self.snapshot())
        self.assertFalse(rows["novpn-1.scope"]["appid"])

    def test_steam_wrapper_and_game_use_one_card_and_one_meter(self):
        f = self.f
        client = "app.slice/app-steam@example.service"
        game = "app.slice/app-app381210.slice/app-steam-app381210-50.scope"
        f.process(client, 40, "steam", start=100)
        f.process(client, 41, "steamwebhelper", parent=40, start=101)
        f.process(client, 42, "bgmod", parent=40, start=102)
        f.process(game, 50, "reaper", parent=42, start=110)
        f.process(game, 51, "game.exe", parent=50, start=111)
        chain = "40:100:steam,42:102:process"
        helper = (f"{client}\t{(f.base / client).stat().st_ino}\t381210\tvpn\t?\tparent\t"
                  f"steam-log\tshared\t23\t{chain}\n")
        title = (f"{game}\t{(f.base / game).stat().st_ino}\t381210\tvpn\tvpn\tparent\t"
                 f"scope\tsystem\t16\t{chain},50:110:process,51:111:wine\n")
        key = gs.scope_key(game)

        def sample(t):
            return dict(time=t, generation="nft", iface="lan", devices=["tun0"],
                        values={key: dict(rx=t * 2048, tx=t * 1024, wan=t * 1024)})

        for records in (title + helper, helper + title):
            with self.subTest(helper_first=records.startswith(helper)):
                f.detail.write_text("v21\tevents\tok\n" + records)
                self.assertEqual(len(self.snapshot()["rows"]), 2)
                meter = monitor.LiveMeter()
                self.addCleanup(meter.close)
                meter.uid = self.uid
                with patch.object(meter, "full", return_value=sample(1)):
                    first = meter.poll()
                self.assertEqual(len(first["launches"]), 1)
                self.assertEqual(first["launches"][0]["device"], "")
                result = meter.update(sample(2))
                self.assertEqual(list(meter.rows), [key])
                self.assertEqual(result["history"][-1], [2048, 1024])
                card, = result["launches"]
                self.assertEqual((card["key"], card["count"], card["device"]), (key, 16, "lan"))
                self.assertTrue(card["graph"])
                self.assertFalse(card["issue"])
                self.assertIn("bgmod (42)", card["chain"])
                self.assertIn("game.exe (51)", card["chain"])
                self.assertEqual(set(traffic.scopes(self.uid)), {key})

                # The shared group must be visible again if it is the only evidence.
                f.detail.write_text("v21\tevents\tok\n" + helper)
                meter.last_scan = 0
                with patch.object(meter, "full", return_value=sample(3)):
                    alone, = meter.poll()["launches"]
                self.assertEqual(alone["group"], client)
                self.assertTrue(alone["issue"])
                self.assertFalse(alone["graph"])
                self.assertEqual(alone["device"], "")


class SteamCards(unittest.TestCase):
    def setUp(self):
        chain = [("40", "100", "steam"), ("42", "110", "process")]
        self.helper = dict(appid="42", ino=1, path="app.slice/steam.service", status="shared",
                           evidence="steam-log", wanted="vpn", mode="?", chain=chain)
        self.game = dict(self.helper, ino=2, path="app.slice/app-steam-app42-50.scope",
                         status="system", mode="vpn", evidence="scope",
                         chain=chain + [("50", "120", "wine")])

    def test_independent_launches_and_real_warnings_survive(self):
        for change in (
            dict(appid="99"), dict(appid=""), dict(chain=[]),
            dict(chain=[("40", "100", "steam")]),
            dict(chain=[("40", "100", "steam"), ("42", "900", "process")]),
            dict(chain=[("20", "90", "steam"), ("42", "110", "process")]),
            dict(chain=self.game["chain"]), dict(ino=2), dict(wanted="direct"),
            dict(status="inherited", mode="direct"), dict(status="conflict"),
            dict(status="error"), dict(status="unconfirmed"), dict(status="limited"),
            dict(mode="direct"), dict(evidence="scope"),
        ):
            with self.subTest(change=change):
                rows = [dict(self.helper, **change), self.game]
                self.assertEqual(monitor.launch_rows(rows), rows)
        for change in (dict(status="error"), dict(status="limited"), dict(status="shared"),
                       dict(mode="direct"), dict(chain=[]), dict(appid="")):
            with self.subTest(change=change):
                rows = [self.helper, dict(self.game, **change)]
                self.assertEqual(monitor.launch_rows(rows), rows)

    def test_two_instances_of_the_same_game_keep_independent_cards(self):
        second = dict(self.game, ino=3, path="app.slice/app-steam-app42-51.scope",
                      chain=self.helper["chain"] + [("51", "140", "wine")])
        rows = [self.game, self.helper, second]
        self.assertEqual(monitor.launch_rows(rows), [self.game, second])
        self.assertEqual(len(rows), 3)
        self.assertEqual(self.helper["status"], "shared")

    def test_direct_game_and_other_launchers(self):
        parent = dict(self.helper, evidence="appid", wanted="direct")
        for status in ("marked", "nft-only"):
            child = dict(self.game, mode="direct", wanted="direct", status=status)
            self.assertEqual(monitor.launch_rows([parent, child]), [child])
