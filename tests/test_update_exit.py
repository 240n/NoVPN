"""The unit suite never asks the real application service to close anything."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch,call

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"gui"))
import update_exit as ue


class Consent(unittest.TestCase):
    target=("v2.3.3",101,"v2.3.2")
    row=dict(pid=1018,id="122:21:7:32",name="Тест",role=1,manual=False,child=False)

    def plan(self,rows):
        raw=json.dumps(rows).encode()+b"\n"
        command=self.enterContext(patch.object(ue,"command",return_value=raw))
        plan=ue.Review(self.target)
        command.assert_called_once_with("review-update")
        return plan,command,raw

    def test_preview_has_no_private_identity_or_control_data(self):
        plan,cmd,_=self.plan([self.row])
        visible=plan.display()
        self.assertNotIn("id",visible["rows"][0])
        self.assertNotIn("raw",visible)
        with self.assertRaises(ValueError):
            plan.close()
        self.assertEqual(cmd.call_count,1)

    def test_one_shot(self):
        plan,cmd,raw=self.plan([self.row])
        approved=plan.approved(self.target,plan.token)
        approved.close()
        for f in (approved.close,lambda:plan.approved(self.target,plan.token)):
            with self.assertRaises(ValueError):f()
        self.assertEqual(cmd.call_args_list,[call("review-update"),call("confirm-update",raw)])

    def test_empty_still_rechecks_before_install(self):
        plan,cmd,raw=self.plan([])
        plan.approved(self.target,plan.token).close()
        cmd.assert_called_with("confirm-update",raw)

    def test_cannot_reuse_for_a_different_release_user_or_installed_version(self):
        plan,cmd,_=self.plan([self.row])
        for part in range(3):
            other=list(self.target)
            other[part]="changed"
            with self.assertRaises(ValueError):
                plan.approved(tuple(other),plan.token)
        for key in ("","извне",None,True,{"pid":1018}):
            with self.assertRaises(ValueError):plan.approved(self.target,key)
        self.assertEqual(cmd.call_count,1)

    def test_expired_before_review_and_after_fetch(self):
        for approved in (False,True):
            plan,cmd,_=self.plan([])
            if approved:plan.approved(self.target,plan.token)
            plan.deadline=0
            with self.assertRaises(ValueError):
                if approved:plan.close()
                else:plan.approved(self.target,plan.token)
            self.assertEqual(cmd.call_count,1)

    def test_protected_root_requires_manual_exit(self):
        plan,cmd,_=self.plan([dict(self.row,manual=True)])
        self.assertTrue(plan.display()["manual"])
        with self.assertRaises(ValueError):
            plan.approved(self.target,plan.token)
        self.assertEqual(cmd.call_count,1)

    def test_reject_ambiguous_names_and_types(self):
        for rows in ([self.row,self.row], [dict(self.row,id="../12")],[dict(self.row,pid=True)],
                    [dict(self.row,name="path/a")],[dict(self.row,name="a\nb")],
                    [dict(self.row,child=1)],[dict(self.row,role=11)],[dict(self.row,extra=True)]):
            with self.assertRaises(ValueError):self.plan(rows)
