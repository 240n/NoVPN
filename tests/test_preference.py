"""The saved desktop mode must never fall back to another path."""
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"gui")]
import joy


class DesktopPreference(unittest.TestCase):
    def setUp(self):
        if os.path.lexists("/run/novpn") or os.path.lexists("/usr/local/bin/novpn"):
            self.fail("Use sh tests/offline_desktop.sh -m unittest discover -s tests")
        tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp+"/config"))
        self.ids=("381210", "570")
        self.action=[]
        self.real=joy.call
        self.enterContext(patch.object(joy,"call",side_effect=self.local))

    def local(self,operation,args=()):
        if operation=="preference":
            return self.real(operation,args)
        if operation=="plan":
            games={}
            for item in args:
                key,sep,requested=item.partition("=")
                games[key]=dict(mode=requested or "auto",requested=requested,source="session",
                               why="session",locked=False,automatic=not requested)
            return dict(running=False,active=False,recorded=False,canTest=True,canStart=True,
                        vpn="tun1",wan="eth0",generation=["1","2"],message="",games=games)
        self.action.append((operation,args))
        return dict(accepted=True)

    def test_disabled_never_launches(self):
        report=joy.perform("joyPlan",self.ids,None)
        self.assertFalse(report["preferences"]["enabled"])
        self.assertRaises(ValueError,joy.perform,"joyStart",self.ids,None,report["stamp"])
        self.assertEqual(self.action,[])

    def test_enable_does_not_launch_and_revokes_old_confirmation(self):
        on=joy.change(self.ids,dict(target="enabled",revision="0",value=True))
        self.assertEqual(on["preferences"]["revision"],"1")
        old=joy.perform("joyPlan",self.ids,None)
        joy.change(self.ids,dict(target="enabled",revision="1",value=False))
        joy.change(self.ids,dict(target="enabled",revision="2",value=True))
        self.assertRaises(ValueError,joy.perform,"joyStart",self.ids,None,old["stamp"])
        self.assertEqual(self.action,[])
        current=joy.perform("joyPlan",self.ids,None)
        self.assertTrue(joy.perform("joyStart",self.ids,None,current["stamp"])["accepted"])
        self.assertEqual(self.action,[("start-saved",["3"])])

    def test_unknown_game_and_forged_target(self):
        joy.change(self.ids,dict(target="enabled",revision="0",value=True))
        for fields in [dict(target="enabled",value=1),dict(target="game",key="999",value="vpn"),
                       dict(target="reset"),dict(target="game",key="570",value="system"),dict(target="run")]:
            self.assertRaises(ValueError,joy.change,self.ids,dict(revision="1",**fields))
        self.assertEqual(joy.preference()["revision"],"1")
        self.assertEqual(self.action,[])

    def test_saved_game_removed_and_returned(self):
        joy.change(self.ids,dict(target="enabled",revision="0",value=True))
        joy.change(self.ids,dict(target="game",key="381210",value="vpn",revision="1"))
        self.assertNotIn("381210",joy.perform("joyPlan",("570",),None)["games"])
        self.assertEqual(joy.perform("joyPlan",self.ids,None)["games"]["381210"]["mode"],"vpn")
        self.assertEqual(self.action,[])

    def test_can_turn_off_if_no_network_plan(self):
        joy.change(self.ids,dict(target="enabled",revision="0",value=True))
        with patch.object(joy,"plan",side_effect=ValueError("not ready")):
            state=joy.perform("joyPlan",self.ids,None)
            self.assertTrue(state["preferences"]["enabled"])
            self.assertIn("error",state)
            joy.change(self.ids,dict(target="enabled",revision="1",value=False))
            self.assertFalse(joy.preference()["enabled"])
            self.assertEqual(self.action,[])


if __name__=="__main__":
    unittest.main()
