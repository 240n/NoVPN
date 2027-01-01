"""Private per-mode display and host observer regressions."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"lib"),str(ROOT/"gui")]
import monitor as ui
import route_meter as rm
from game_state import scope_key

UNIT="joyboy-123456.service"
def group(mode):
    return "app.slice/"+UNIT+"/"+mode

PAYLOAD=b"""v1 labWan vpn0
client 1 4 5 6 7
auto 2 123 90 44 31
direct 3 2 1 0 0
vpn 4 0 0 4 9
"""

class TestRoutes(unittest.TestCase):
    def setUp(self):
        self.m=ui.LiveMeter()
        self.addCleanup(self.m.close)
        self.m.split={scope_key(group(role)):dict(scope=scope_key(group(role)),unit=UNIT,role=role,
                        inode=str(i+1),appid="",title=role) for i,role in enumerate(rm.LABEL)}
        self.m.launches=[dict(group=group(role),key=scope_key(group(role)),appid="12210",mode="vpn",
                         route="Как в системе",issue=True) for role in ["client","direct"]]
        self.n=0

    def feed(self,data=PAYLOAD):
        self.n+=1
        with patch.object(rm,"query",side_effect=OSError() if data is None else None,
                          return_value=rm.parse(data) if data else None),patch.object(ui.time,"monotonic",return_value=self.n):
            return self.m.update(dict(time=self.n,generation="nft",devices=["vpn0"],iface="labWan",
                values={scope_key(group("direct")):dict(rx=self.n*99999,tx=10,wan=0)}))

    def test_discovery_legacy_and_missing_session(self):
        first = self.feed()
        self.assertTrue(all(i["protection"] is None for i in first["items"]))
        data = PAYLOAD.replace(b'v1 labWan vpn0',b'v2 labWan vpn0 18 3528 24 4704 0 0')
        second = self.feed(data)
        values = [i["protection"] for i in second["items"] if i["protection"]]
        self.assertEqual(values, [rm.protection([[18,3528],[24,4704],[0,0]])])
        self.assertEqual(second["history"][-1], [0,0])
        self.assertTrue(all(i["protection"] is None for i in self.feed(None)["items"]))
        self.assertTrue(all(i["protection"] is None for i in self.feed(data.replace(b"3528",b"0"))["items"]))
        for invalid in [data.replace(b"v2",b"v1"),data.replace(b"4704",b"-1"),data.replace(b"24 4704",b"9")]:
            with self.assertRaises(ValueError):
                rm.parse(invalid)

    def test_isolated_steam(self):
        first=self.feed()
        self.assertFalse(first["measured"])
        nxt=self.feed(PAYLOAD.replace(b'2 1 0 0',b'22 41 0 0').replace(b'123 90 44 31',b'130 95 50 32'))
        self.assertEqual(len(nxt["launches"]),1)
        game=nxt["launches"][0]
        self.assertEqual((game["route"],game["device"],game["issue"]),("Напрямую","labWan",False))
        self.assertEqual(nxt["history"][-1],[33,46])
        self.assertEqual(nxt["items"][1]["path"],"labWan + vpn0")
        self.assertEqual(nxt["items"][2]["tx"],"40 Б/с")
        self.assertEqual(nxt["items"][3]["routeLabel"],"Через VPN")
        self.assertEqual(nxt["items"][3]["observed"],"")

    def test_per_app_groups(self):
        leaf=group("direct")+"/app-12210"
        g=dict(self.m.launches[1],group=leaf,key=scope_key(leaf))
        self.assertEqual(rm.aggregate_game(g),self.m.launches[1])
        self.assertEqual(rm.aggregate_game(dict(g,appid="987"))["group"],leaf)
        for bad in ["/app-0","/app--23","/app-1/extra","/app-1/.."]:
            self.assertFalse(rm.SESSION.fullmatch(group("direct")+bad))
        with patch.object(ui.traffic,"scopes",return_value={scope_key(leaf):(leaf,33)}):
            self.assertEqual(ui.session_rows(1000), ({},{}))
        self.m.launches[1]=rm.aggregate_game(g)
        self.feed()
        out=self.feed(PAYLOAD.replace(b'2 1 0 0',b'22 41 0 0'))
        self.assertEqual(out["history"][-1],[20,40])
        self.assertEqual(len(out["launches"]),1)
        self.assertEqual(out["launches"][0]["device"],"labWan")

    def test_host_helper_matching_does_not_cross_a_session_boundary(self):
        chain = [("40", "100", "steam"), ("42", "110", "process")]
        helper = dict(appid="42", ino=1, path="app.slice/steam.service", status="shared",
                      evidence="steam-log", wanted="vpn", mode="?", chain=chain)
        game = dict(helper, ino=2, path="app.slice/app-steam-app42-50.scope", status="system",
                    mode="vpn", evidence="scope", chain=chain + [("50", "120", "wine")])
        for rows in ([dict(helper, path=group("client")), game],
                     [helper, dict(game, path=group("direct") + "/app-42")]):
            self.assertEqual(ui.launch_rows(rows), rows)

    def test_loss_and_recovery(self):
        self.feed()
        self.feed(PAYLOAD.replace(b"2 1 0 0",b"33 8 0 0"))
        lost=self.feed(None)
        self.assertFalse(lost["measured"])
        self.assertEqual((lost["rx"],lost["tx"]), ("—","—"))
        self.assertEqual(lost["launches"][0]["device"],"")
        self.assertEqual(lost["launches"][0]["route"],"Нет данных")
        self.assertFalse(self.feed()["measured"])
        self.assertTrue(self.feed()["measured"])
        self.assertFalse(self.feed(PAYLOAD.replace(b"direct 3",b"direct 93"))["items"][2]["measured"])
        self.assertFalse(self.feed()["items"][2]["measured"])
        self.assertFalse(self.feed(PAYLOAD.replace(b"labWan",b"other0"))["measured"])

    def test_independent_host_restart(self):
        self.feed()
        self.m.close_host()
        current=self.feed(PAYLOAD.replace(b"2 1 0 0",b"33 8 0 0"))
        self.assertEqual(current["history"][-1], [31,7])
        self.assertTrue(current["measured"])

    def test_reset(self):
        self.feed()
        self.assertFalse(self.feed(PAYLOAD.replace(b"2 1 0 0",b"0 0 0 0"))["items"][2]["measured"])
        self.m.close()
        self.assertFalse(self.m.split_previous or self.m.split or self.m.history)

    def test_invalid(self):
        for bad in [b"",PAYLOAD[:-15],PAYLOAD*2,PAYLOAD.replace(b"direct",b"auto"),
                    PAYLOAD.replace(b"vpn0",b"labWan"),PAYLOAD.replace(b"vpn0",b"../bad"),
                    PAYLOAD.replace(b"2 1 0 0",b"2 1 1 0"),PAYLOAD.replace(b"123",b"-1"),
                    PAYLOAD.replace(b"123",b"18446744073709551616")]:
            with self.assertRaises(ValueError):
                rm.parse(bad)

    def test_legacy_and_host(self):
        with patch.object(ui.traffic,"scopes",return_value={scope_key(group("direct")):(group("direct"),3)}):
            self.assertEqual(ui.session_rows(1000), ({},{}))
        self.m.split.clear()
        report=self.feed()
        self.assertTrue(all(g["mode"]=="?" and not g["graph"] for g in report["launches"]))
        self.assertFalse(rm.SESSION.fullmatch("app.slice/other.service/direct"))
        self.assertFalse(rm.SESSION.fullmatch("app.slice/joyboy-123456.service/direct/other"))
