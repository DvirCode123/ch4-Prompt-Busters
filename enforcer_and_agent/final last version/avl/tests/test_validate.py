import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

from enforcer.tools import TOOLS
from policy_engine import load_policy, parse_policy
from policy_engine.validate import VOCABULARY, check_vocabulary
from tests.helpers import POLICY, Env

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTS = ("classification", "mission", "recipient_level", "destination_level", "destination_approved")

SAMPLE_CALLS = [
    ("read_file", {"file_id": "F-201"}),
    ("decrypt_file", {"file_id": "F-201"}),
    ("send_file", {"file_id": "F-101", "recipient": "bob"}),
    ("send_text", {"recipient": "bob", "text": "x"}),
    ("submit_company_form", {"company": "redhat", "form_type": "leave_request", "details": "x"}),
    ("submit_company_form", {"company": "redhat", "form_type": "compute_request", "details": "x"}),
    ("open_armory", {"armory_id": "armory-1"}),
]


class VocabularyTests(unittest.TestCase):
    def test_the_vocabulary_table_matches_the_real_tools(self):
        env = Env()
        seen = {}
        for name, args in SAMPLE_CALLS:
            request, _ = TOOLS[name].prepare(args, env.db)
            facts = {field for field in FACTS if getattr(request, field) is not None}
            seen[(request.action, request.resource)] = facts
        self.assertEqual(seen, VOCABULARY)

    def test_the_demo_policy_has_no_warnings(self):
        self.assertEqual(check_vocabulary(load_policy(POLICY)), [])

    def rule_policy(self, **changes):
        rule = {"id": "R", "effect": "allow", "subject_role": "minion", "action": "read", "resource": "file"}
        rule.update(changes)
        return parse_policy({"schema_version": "1.1", "default_effect": "deny", "combining_algorithm": "deny_overrides",
                             "classifications": {"public": "default"}, "rules": [rule]})

    def test_a_wrong_vocabulary_is_reported(self):
        warnings = check_vocabulary(self.rule_policy(action="access", resource="files"))
        self.assertIn("never applies", warnings[0])

    def test_a_condition_that_can_never_hold_is_reported(self):
        cond = {"type": "clearance_covers", "holder": "recipient", "data": "resource"}
        warnings = check_vocabulary(self.rule_policy(conditions=[cond]))     # reading has no recipient
        self.assertIn("recipient_level", warnings[0])

    def test_an_unknown_role_is_reported(self):
        self.assertIn("unknown role", check_vocabulary(self.rule_policy(subject_role="villain"))[0])


class ValidateCommandTests(unittest.TestCase):
    def run_validate(self, path):
        return subprocess.run([sys.executable, "-m", "policy_engine.validate", path], cwd=ROOT,
                              capture_output=True, text=True, timeout=20)

    def test_good_file(self):
        result = self.run_validate("policies/avl_demo_policy.json")
        self.assertEqual(result.returncode, 0)
        self.assertIn("OK: schema 1.1, 8 rules", result.stdout)

    def test_rejected_file(self):
        path = os.path.join(tempfile.mkdtemp(), "bad.json")
        with open(path, "w", encoding="utf-8") as file:
            json.dump({"schema_version": "1.1", "default_effect": "allow", "combining_algorithm": "deny_overrides", "rules": []}, file)
        result = self.run_validate(path)
        self.assertEqual(result.returncode, 1)
        self.assertIn("REJECTED", result.stdout)


class AdminClockTests(unittest.TestCase):
    def test_an_approval_is_timed_with_the_enforcers_clock(self):
        folder = tempfile.mkdtemp()
        variables = dict(os.environ, AVL_DATA_DIR=folder, AVL_CLOCK="fixed:2026-12-18T12:00:00+02:00", PYTHONPATH=ROOT)
        result = subprocess.run([sys.executable, "-m", "enforcer.admin", "approve", "--approver", "edith", "--requester",
                                 "gru", "--tool", "open_armory", "--args", '{"armory_id": "armory-1"}'],
                                cwd=ROOT, env=variables, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        from enforcer.db import Database
        from datetime import datetime
        row = Database(os.path.join(folder, "avl.db")).query_one("SELECT issued_at FROM approvals")
        self.assertEqual(row["issued_at"], datetime.fromisoformat("2026-12-18T12:00:00+02:00").timestamp())

    def test_an_approval_can_be_given_with_simple_arguments(self):
        folder = tempfile.mkdtemp()
        variables = dict(os.environ, AVL_DATA_DIR=folder, AVL_CLOCK="fixed:2026-12-18T12:00:00+02:00", PYTHONPATH=ROOT)
        result = subprocess.run([sys.executable, "-m", "enforcer.admin", "approve", "--approver", "edith", "--requester",
                                 "gru", "--tool", "OPEN_ARMORY", "--arg", "armory_id=armory-1"],
                                cwd=ROOT, env=variables, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        from enforcer.db import Database, args_hash
        row = Database(os.path.join(folder, "avl.db")).query_one("SELECT tool, args_hash FROM approvals")
        self.assertEqual((row["tool"], row["args_hash"]), ("open_armory", args_hash({"armory_id": "armory-1"})))


if __name__ == "__main__":
    unittest.main()
