"""No external calls. Assert the exact desktop/Rust contract and failure modes."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
import os

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "gui"), str(ROOT / "lib")]
import joy
import route_meter


def env(**fields):
    data = dict(schema=1, version=joy.VERSION, active=False, recorded=False, running=False,
                canStart=True, canTest=True, vpn="tun0", wan="net0", message="", generation=["1", "3"])
    data.update(fields)
    return data


def rule(mode="auto", source="default", **fields):
    result = dict(mode=mode, source=source, automatic=mode=="auto", locked=source=="novpn-vpn",
                  requested="", why=source)
    result.update(fields)
    return result


class Bridge(unittest.TestCase):
    def setUp(self):
        self.current = env()
        self.locks = set()
        self.starts = []
        self.preflights = []
        self.otherwise = {}
        self.ids = ("42", "570")
        self.opts = {"42": "direct"}
        self.enterContext(patch.object(joy, "call", self.call))

    def call(self, cmd, args=()):
        if cmd == "start":
            self.starts.append(args)
            return {"accepted": True}
        if cmd == "preflight":
            self.preflights.append(args)
            return {"online": False, "attempts": [], "paths": {}}
        self.assertEqual(cmd, "plan")
        rows = {}
        for arg in args:
            k, _, pick = arg.partition("=")
            rows[k] = (rule("vpn", "novpn-vpn", requested=pick) if k in self.locks else
                       rule(pick, "session", requested=pick) if pick else rule())
        rows.update(self.otherwise)
        return dict(self.current, games=rows)

    def test_stats_do_not_change_launch_confirmation_or_accept_bad_data(self):
        self.current.update(automatic="on", canStart=False, canTest=False)
        def plan(counts):
            self.current["protection"] = counts
            return joy.plan(self.ids, self.opts)
        a = plan([[18,3528],[24,4704],[0,0]])
        self.assertEqual(a["protection"]["blocked"], "18 пакетов  ·  3\u202f528 Б")
        for bad in [None, [], {}, [[True,3],[2,4],[1,1]], [[0,1]]*3, [[1,-1]]*3, [[1,2**64]]*3]:
            invalid = plan(bad)
            self.assertIsNone(invalid["protection"])
            self.assertEqual(a["stamp"], invalid["stamp"])
        b = plan([[0,0],[1,80],[2,320]])
        self.assertEqual(a["stamp"], b["stamp"])
        self.assertIn("1 пакет ", b["protection"]["vpn"])
        self.assertIn("2 пакета ", b["protection"]["other"])
        self.assertNotEqual(a["protection"], b["protection"])
        self.current.update(automatic="off")
        self.assertNotIn("protection", plan([[0,0]]*3))

    def test_all_filter_denial_categories_have_unique_display_labels(self):
        lines = (ROOT / "native/src/apps/split.nft").read_text().splitlines()
        names = {line.strip().split()[1].removeprefix("deny_")
                 for line in lines if line.strip().startswith("counter deny_")}
        self.assertEqual(names, set(joy.DENIAL_LABELS))
        self.assertEqual(len(names),len(set(joy.DENIAL_LABELS.values())))
        full = joy.protection([[0,0],[0,0],[len(names),len(names)*196]],
                              {key:[1,196] for key in names})
        self.assertEqual(len(full["reasons"]),len(names))
        self.assertTrue(full["hasIpv6"])
        self.assertTrue(full["hasOther"])

    def test_denial_labels_are_complete_consistent_and_transient(self):
        self.current.update(automatic="on", canStart=False, canTest=False,
                            protection=[[1,196],[2,392],[2,320]])
        original = joy.plan(self.ids, self.opts)
        for malformed in [None, [], {}, {"unknown":[2,320]}, {"dns_stub":[2,319]},
                          {"mdns":[True,200]}, {"tcp":[0,0],"web":[2,320]},
                          {"mdns":[2,2**64]}, {"udp":[2]}, {"mdns":"2,320"}]:
            self.current["protectionReasons"] = malformed
            self.assertEqual(original,joy.plan(self.ids,self.opts))
        self.current["protectionReasons"] = {"tcp":[1,80],"mdns":[1,240]}
        valid = joy.plan(self.ids, self.opts)
        self.assertEqual(original["stamp"], valid["stamp"])
        self.assertNotIn("protectionReasons",valid)
        self.assertEqual(len(valid["protection"]["reasons"]),2)
        self.assertIn("mDNS",valid["protection"]["reasons"][0]["text"])
        self.assertIn("80 Б",valid["protection"]["reasons"][1]["value"])
        self.current.update(automatic="off")
        self.assertNotIn("protection",joy.plan(self.ids,self.opts))

    def test_temporary_download_preference_is_not_a_route_or_a_new_approval(self):
        original = joy.plan(self.ids, self.opts)
        for seconds in (0, 1, 597, 600):
            self.current["downloadTtl"] = seconds
            current = joy.plan(self.ids, self.opts)
            self.assertEqual(current["downloadTtl"], seconds)
            self.assertEqual(current["stamp"], original["stamp"])
        for bad in (True, 601, -1, "100", []):
            self.current["downloadTtl"] = bad
            with self.assertRaises(ValueError):
                joy.plan(self.ids, self.opts)

    def test_tokens(self):
        self.assertEqual(joy.tokens(self.ids, self.opts), ["42=direct", "570"])
        for bad in ["0","-3"," 5","+4","5 ","42=auto","3\n","88;id","--help","1/1","012",
                    "4294967296", "４２", None, 1, "7"*60]:
            self.assertFalse(joy.valid_id(bad), bad)
        for values in ({"42":"direct 570=vpn"}, {"42":"direct\n"}, {"42":"unknown"},
                       {"45":"direct"}, {"42":False}, {"42":[]}, []):
            self.assertRaises(ValueError, joy.tokens, self.ids, values)
        self.assertRaises(ValueError, joy.tokens, ("42","42"), {})
        self.assertRaises(ValueError, joy.tokens, tuple(map(str, range(1,2050))), {})
        self.assertTrue(joy.valid_id("4294967295"))
        self.assertEqual(joy.games_for({"42":{"available": False}, "570":{"available": True},
                                         "1.desktop":{"available": True}}), ("570",))

    def test_plan_never_probes(self):
        data = joy.perform("joyPlan", self.ids, self.opts)
        self.assertFalse(self.starts or self.preflights)
        self.assertEqual(data["games"]["42"]["requested"], "direct")
        job = joy.perform("joyStart", self.ids, self.opts, data["stamp"])
        self.assertTrue(job["accepted"])
        self.assertEqual(self.starts, [["42=direct"]])
        self.assertFalse(self.preflights)

    def test_changed_approval(self):
        stamp = joy.perform("joyPlan", self.ids, self.opts)["stamp"]
        for diff in [dict(wan="other"), dict(generation=["1","5"]), dict(running=True, canStart=False),
                     dict(active=True, canStart=False, canTest=False), dict(message="changed")]:
            self.current = env(**diff)
            for op in ("joyStart", "joyCheck"):
                self.assertRaises(ValueError, joy.perform, op, self.ids, self.opts, stamp)
        self.current = env()
        self.assertRaises(ValueError, joy.perform, "joyStart", self.ids, {})
        self.assertRaises(ValueError, joy.perform, "joyStart", self.ids, {}, stamp)
        self.locks.add("42")
        self.assertRaises(ValueError, joy.perform, "joyStart", self.ids, self.opts, stamp)
        new_stamp = joy.perform("joyPlan",self.ids,self.opts)["stamp"]
        self.assertRaises(ValueError, joy.perform, "joyStart", self.ids, self.opts, new_stamp)
        self.assertFalse(self.starts or self.preflights)

    def test_running_client_and_tunnel(self):
        self.current.update(running=True,canStart=False)
        data = joy.perform("joyPlan", self.ids, {})
        joy.perform("joyCheck", self.ids, {}, data["stamp"])
        self.assertEqual(self.preflights, [()])
        self.assertRaises(ValueError, joy.perform, "joyStart", self.ids, {}, data["stamp"])
        self.current.update(running=False,canTest=False,vpn="",wan="",generation=["",""])
        data = joy.perform("joyPlan", self.ids, {})
        self.assertRaises(ValueError, joy.perform, "joyCheck", self.ids, {}, data["stamp"])
        self.assertEqual(self.preflights, [()])
        self.assertFalse(self.starts)

    def test_disagree_or_bad_record(self):
        for diff in [dict(active=True), dict(wan="a/7"), dict(vpn="net0"),
                     dict(generation="test"), dict(running=1), dict(active=None), dict(running=True)]:
            self.current = env(**diff)
            self.assertRaises(ValueError, joy.plan, self.ids, {})
        self.current = env()
        for bad in [rule("bad"), rule("vpn", why="<b>"), rule("direct", locked=True),
                    rule("direct", requested="auto"), rule("vpn",automatic=3)]:
            self.otherwise = {"42": bad}
            self.assertRaises(ValueError, joy.plan, self.ids, {})
        self.assertFalse(self.starts or self.preflights)

    def test_route_group_snapshot(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            for k, live in [("42", True), ("11", True), ("12", False), ("0", True),
                            ("14x", True), ("4294967296", True)]:
                leaf = directory / ("app-" + k)
                leaf.mkdir()
                (leaf/"cgroup.events").write_text("populated %d\nfrozen 0\n" % int(live))
            (directory/"app-13").symlink_to(directory/"app-42")
            self.assertEqual(route_meter.game_ids(directory), ["11","42"])


    def test_decision_is_private_and_bound_to_live_leaf(self):
        uid = os.getuid()
        with tempfile.TemporaryDirectory() as root, patch.object(route_meter, "RUNTIME", Path(root)):
            directory = Path(root) / str(uid) / joy.UNIT
            directory.mkdir(parents=True, mode=0o700)
            unit = joy.UNIT + ".service"
            leaf = directory / "app-42"
            leaf.mkdir()
            path = directory / "game-42"
            ino = leaf.stat().st_ino
            def check(role="vpn"):
                return route_meter.verdict(uid, unit, directory, role, "42")
            for reason in ("via", "fixed", "vpn-preflight"):
                path.write_text(f"v1 {ino} vpn {reason}")
                path.chmod(0o600)
                self.assertEqual(check(), reason)
                self.assertEqual(check("direct"), "")
            for value in (f"v1 {ino} vpn bad", f"v1 {ino+1} vpn via",
                          f"v2 {ino} vpn via", f"v1 {ino} vpn unconfirmed", "x"*512):
                path.write_text(value)
                self.assertEqual(check(), "")
            path.write_text(f"v1 {ino} auto unconfirmed")
            self.assertEqual(check("auto"), "unconfirmed")
            path.chmod(0o644)
            self.assertEqual(check("auto"), "")
            path.rename(directory/"other")
            path.symlink_to(directory/"other")
            self.assertEqual(check("auto"), "")
            path.unlink()
            os.mkfifo(path)
            self.assertEqual(check("auto"), "")

    def test_session_meter_skips_the_host(self):
        import monitor
        m=monitor.LiveMeter()
        self.addCleanup(m.close)
        with (patch.object(m,"poll",side_effect=AssertionError),
              patch.object(m,"full",side_effect=AssertionError),
              patch.object(m,"fallback",side_effect=AssertionError),
              patch.object(route_meter,"groups",return_value={}) as groups):
            result=m.poll_session(joy.UNIT+".service")
            groups.assert_called_once_with(m.uid,[],only=joy.UNIT+".service")
            self.assertFalse(result["measured"] or result["items"])
        self.assertEqual(route_meter.groups(m.uid,[],only="../unsafe.service"),{})


class Protocol(unittest.TestCase):
    def test_proof(self):
        one=dict(key="cm2",path="vpn",ms=454,code="101")
        paths=dict(vpn=dict(rx=200,tx=100),direct=dict(rx=134,tx=72),dns=dict(rx=120,tx=83))
        self.assertTrue(joy.report(dict(online=True,paths=paths,attempts=[one]))["online"])
        self.assertRaises(ValueError,joy.report,dict(online=True,limited=True,paths=paths,attempts=[one]))
        for invalid in [[],[one,one],[dict(one,path="direct")],[dict(one,code="http-401")],
                        [dict(one,code="200")],[dict(one,code="101",raw="private")],
                        [dict(one,ms=-1)],[dict(one,ms=True)],[dict(one,key="admin")]]:
            self.assertRaises(ValueError, joy.report,dict(online=True,paths=paths,attempts=invalid))
        for bad in [dict(vpn={"tx":0,"rx":1}),dict(vpn={"tx":1,"rx":-1}),dict(vpn={"tx":1}),
                    {}, dict(dns=None), dict(direct={"tx":2**68,"rx":3}),dict(extra={"tx":2,"rx":1})]:
            self.assertRaises(ValueError,joy.report,dict(online=True,paths=bad,attempts=[one]))
        timeout = joy.report(dict(online=False, paths={}, attempts=[dict(one,code="timeout")]))
        self.assertFalse(timeout["online"])

    def test_manifest(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(joy,"ROOT",Path(tmp)), patch.object(joy,"PACKED",False):
            root=Path(tmp)
            (root/"target/release").mkdir(parents=True)
            data=b"not a program"
            for name in joy.ARTIFACTS:
                (root/name).write_bytes(data)
                (root/name).chmod(0o700)
            digest=hashlib.sha256(data).hexdigest()
            (root/"SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name in joy.ARTIFACTS))
            self.assertEqual(joy.verified(),root/joy.ARTIFACTS[0])
            helper=root/joy.ARTIFACTS[1]
            helper.write_bytes(b"damaged")
            self.assertRaises(ValueError,joy.verified)
            helper.write_bytes(data)
            helper.chmod(0o666)
            self.assertRaises(ValueError,joy.verified)
            helper.chmod(0o600)
            self.assertRaises(ValueError,joy.verified)
            helper.unlink()
            self.assertRaises(ValueError,joy.verified)
            helper.symlink_to(root/joy.ARTIFACTS[2])
            self.assertRaises(ValueError,joy.verified)

    def test_failures_hide_stderr(self):
        from types import SimpleNamespace
        with patch.object(joy,"verified",return_value="/nonexistent"):
            for rc, payload in [(1,b"secret"), (0,b"not JSON"),(0,b'{"version":"older","schema":1}')]:
                with patch.object(joy.sp, "run", return_value=SimpleNamespace(
                        returncode=rc,stdout=payload,stderr=b"secret")):
                    with self.assertRaises(ValueError) as err:
                        joy.call("plan")
                    self.assertNotIn("secret",str(err.exception))
            with patch.object(joy.sp,"run", side_effect=joy.sp.TimeoutExpired("secret",1)):
                with self.assertRaises(ValueError) as err:
                    joy.call("start")
                self.assertNotIn("secret",str(err.exception))

if __name__ == "__main__":
    unittest.main()
