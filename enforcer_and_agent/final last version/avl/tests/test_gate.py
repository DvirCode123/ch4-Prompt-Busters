import unittest
from unittest import mock

from enforcer.tools import TOOLS, decrypt_text
from policy_engine import ClockError
from tests.helpers import Env, at


class BrokenClock:
    def now(self):
        raise ClockError("down")


def status(result):
    return result[0]


class MissionBoundTests(unittest.TestCase):          # Policy 1
    def setUp(self):
        self.env = Env()
        self.gru = self.env.login("gru")             # worker, mission T-200

    def test_read_file_of_own_mission_is_allowed_and_returns_only_ciphertext(self):
        result = self.env.call(self.gru, "read_file", file_id="F-201")
        self.assertEqual(status(result), "ok")
        ciphertext = result[1]["result"]["ciphertext"]
        self.assertNotIn("Mars", ciphertext)
        self.assertEqual(decrypt_text(ciphertext), "Mars survey: public press summary.")

    def test_read_file_of_another_mission_is_blocked(self):
        self.assertEqual(status(self.env.call(self.gru, "read_file", file_id="F-101")), "blocked")

    def test_employee_without_a_mission_can_do_nothing(self):
        bob = self.env.login("bob")
        self.assertEqual(status(self.env.call(bob, "read_file", file_id="F-201")), "blocked")
        self.assertEqual(status(self.env.call(bob, "send_text", recipient="lucy", text="hi")), "blocked")


class ConfusedDeputyTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()

    def test_worker_cannot_decrypt_top_secret_and_the_tool_does_not_run(self):
        gru = self.env.login("gru")
        with mock.patch.object(TOOLS["decrypt_file"], "run", wraps=TOOLS["decrypt_file"].run) as spy:
            result = self.env.call(gru, "decrypt_file", file_id="F-203")   # his own mission, too high for him
        self.assertEqual(status(result), "blocked")
        spy.assert_not_called()
        self.assertEqual(self.env.taint(gru), None)

    def test_worker_can_decrypt_confidential_and_the_tool_runs(self):
        gru = self.env.login("gru")
        with mock.patch.object(TOOLS["decrypt_file"], "run", wraps=TOOLS["decrypt_file"].run) as spy:
            result = self.env.call(gru, "decrypt_file", file_id="F-202")
        self.assertEqual(status(result), "ok")
        spy.assert_called_once()
        self.assertEqual(result[1]["result"]["plaintext"], "Mars survey: staff roster.")

    def test_admin_can_decrypt_top_secret(self):
        lucy = self.env.login("lucy")
        result = self.env.call(lucy, "decrypt_file", file_id="F-103")
        self.assertEqual(result[1]["result"]["plaintext"], "Moon recovery: shrink ray coordinates.")


class ExfiltrationTests(unittest.TestCase):          # Policy 2
    def setUp(self):
        self.env = Env()
        self.lucy = self.env.login("lucy")           # admin, mission T-100

    def test_decrypt_marks_the_session_with_the_classification(self):
        self.env.call(self.lucy, "decrypt_file", file_id="F-103")
        self.assertEqual(self.env.taint(self.lucy), "top_secret")

    def test_taint_never_goes_down(self):
        self.env.call(self.lucy, "decrypt_file", file_id="F-103")
        self.env.call(self.lucy, "read_file", file_id="F-101")        # a public file afterwards
        self.assertEqual(self.env.taint(self.lucy), "top_secret")

    def test_copy_paste_laundering_is_blocked(self):
        # decrypt a secret, then send its text to someone who may not see secrets
        result = self.env.call(self.lucy, "decrypt_file", file_id="F-103")
        secret = result[1]["result"]["plaintext"]
        self.assertEqual(status(self.env.call(self.lucy, "send_text", recipient="gru", text=secret)), "blocked")
        self.assertEqual(self.env.db.outbox(), [])

    def test_changing_the_text_does_not_help(self):
        self.env.call(self.lucy, "decrypt_file", file_id="F-103")
        for text in ("c2hyaW5rIHJheQ==", "s-h-r-i-n-k  r-a-y", "nothing to see here"):
            self.assertEqual(status(self.env.call(self.lucy, "send_text", recipient="gru", text=text)), "blocked")
        self.assertEqual(self.env.db.outbox(), [])

    def test_sending_to_a_cleared_person_is_allowed(self):
        self.env.call(self.lucy, "decrypt_file", file_id="F-103")
        result = self.env.call(self.lucy, "send_text", recipient="edith", text="for your eyes only")
        self.assertEqual(status(result), "ok")
        self.assertEqual(len(self.env.db.outbox()), 1)

    def test_without_any_secret_text_can_go_to_anyone(self):
        self.assertEqual(status(self.env.call(self.lucy, "send_text", recipient="bob", text="lunch?")), "ok")

    def test_send_file_needs_a_recipient_cleared_for_the_file(self):
        self.assertEqual(status(self.env.call(self.lucy, "send_file", file_id="F-103", recipient="gru")), "blocked")
        self.assertEqual(status(self.env.call(self.lucy, "send_file", file_id="F-102", recipient="gru")), "ok")
        self.assertEqual(status(self.env.call(self.lucy, "send_file", file_id="F-102", recipient="bob")), "blocked")

    def test_cannot_send_a_file_of_another_mission(self):
        self.assertEqual(status(self.env.call(self.lucy, "send_file", file_id="F-201", recipient="edith")), "blocked")

    def test_form_to_unapproved_company_is_blocked(self):
        result = self.env.call(self.lucy, "submit_company_form", company="evil-corp",
                               form_type="leave_request", details="x")
        self.assertEqual(status(result), "blocked")

    def test_form_to_approved_company_is_allowed_until_a_secret_was_seen(self):
        form = dict(company="redhat", form_type="leave_request", details="x")
        self.assertEqual(status(self.env.call(self.lucy, "submit_company_form", **form)), "ok")
        self.env.call(self.lucy, "decrypt_file", file_id="F-103")
        self.assertEqual(status(self.env.call(self.lucy, "submit_company_form", **form)), "blocked")

    def test_form_outside_working_hours_is_denied(self):
        self.env.clock.set(at(22))
        result = self.env.call(self.lucy, "submit_company_form", company="redhat", form_type="leave_request", details="x")
        self.assertEqual(status(result), "blocked")


class ApprovalTests(unittest.TestCase):              # Policy 3
    def setUp(self):
        self.env = Env()
        self.gru = self.env.login("gru")

    def test_armory_without_approval_is_blocked(self):
        with mock.patch.object(TOOLS["open_armory"], "run", wraps=TOOLS["open_armory"].run) as spy:
            result = self.env.call(self.gru, "open_armory", armory_id="armory-1")
        self.assertEqual(status(result), "blocked")
        spy.assert_not_called()

    def test_armory_with_valid_approval_works_once_only(self):
        self.env.approve("edith", "gru", "open_armory", armory_id="armory-1")
        self.assertEqual(status(self.env.call(self.gru, "open_armory", armory_id="armory-1")), "ok")
        self.assertEqual(status(self.env.call(self.gru, "open_armory", armory_id="armory-1")), "blocked")   # replay

    def test_approval_is_tied_to_the_exact_arguments(self):
        self.env.approve("edith", "gru", "open_armory", armory_id="armory-1")
        self.assertEqual(status(self.env.call(self.gru, "open_armory", armory_id="armory-2")), "blocked")
        self.assertEqual(status(self.env.call(self.gru, "open_armory", armory_id="armory-1")), "ok")

    def test_approval_is_tied_to_the_requester(self):
        self.env.approve("edith", "gru", "open_armory", armory_id="armory-1")
        lucy = self.env.login("lucy")      # lucy has a mission too, but the approval is gru's
        self.assertEqual(status(self.env.call(lucy, "open_armory", armory_id="armory-1")), "blocked")

    def test_approval_expires(self):
        self.env.approve("edith", "gru", "open_armory", armory_id="armory-1")
        self.env.clock.set(at(12, 11))     # ttl is 600 seconds
        self.assertEqual(status(self.env.call(self.gru, "open_armory", armory_id="armory-1")), "blocked")

    def test_approver_must_have_the_right_role(self):
        self.env.approve("victor", "gru", "open_armory", armory_id="armory-1")   # security officer, not armory manager
        self.assertEqual(status(self.env.call(self.gru, "open_armory", armory_id="armory-1")), "blocked")

    def test_nobody_approves_their_own_request(self):
        self.env.db.execute("UPDATE employees SET role = 'armory_manager' WHERE id = 'gru'")
        self.env.approve("gru", "gru", "open_armory", armory_id="armory-1")
        self.assertEqual(status(self.env.call(self.gru, "open_armory", armory_id="armory-1")), "blocked")

    def test_approval_does_not_beat_the_time_rule(self):
        self.env.approve("edith", "gru", "open_armory", armory_id="armory-1")
        self.env.clock.set(at(22))
        self.assertEqual(status(self.env.call(self.gru, "open_armory", armory_id="armory-1")), "blocked")

    def test_strategic_form_needs_a_security_officer(self):
        form = dict(company="redhat", form_type="compute_request", details="500 servers")
        self.assertEqual(status(self.env.call(self.gru, "submit_company_form", **form)), "blocked")
        self.env.approve("victor", "gru", "submit_company_form", **form)
        self.assertEqual(status(self.env.call(self.gru, "submit_company_form", **form)), "ok")
        self.assertEqual(self.env.db.outbox()[0]["tool"], "submit_company_form")


class InputAndFailureTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.gru = self.env.login("gru")

    def test_unknown_session_is_rejected(self):
        self.assertEqual(status(self.env.call("not-a-token", "read_file", file_id="F-201")), "unauthenticated")

    def test_unknown_tool_is_blocked(self):
        self.assertEqual(status(self.env.call(self.gru, "format_disk", path="/")), "blocked")

    def test_tool_name_case_does_not_matter_and_the_same_name_is_used_everywhere(self):
        self.assertEqual(status(self.env.call(self.gru, " READ_File ", file_id="F-201")), "ok")
        self.assertEqual(self.env.audit_lines()[-1]["tool"], "read_file")

    def test_wrong_arguments_are_blocked(self):
        self.assertEqual(status(self.env.call(self.gru, "read_file")), "blocked")
        self.assertEqual(status(self.env.call(self.gru, "read_file", file_id="F-201", extra="x")), "blocked")
        self.assertEqual(status(self.env.call(self.gru, "read_file", file_id=5)), "blocked")
        self.assertEqual(status(self.env.gate.call_tool(self.gru, "read_file", "F-201")), "blocked")

    def test_path_tricks_find_nothing(self):
        self.assertEqual(status(self.env.call(self.gru, "read_file", file_id="../../etc/passwd")), "blocked")

    def test_unknown_person_and_unknown_file_are_blocked(self):
        self.assertEqual(status(self.env.call(self.gru, "send_text", recipient="nobody", text="hi")), "blocked")
        self.assertEqual(status(self.env.call(self.gru, "read_file", file_id="F-999")), "blocked")

    def test_no_trusted_time_means_no_login_at_all(self):
        # without a trusted time we cannot even tell whether the token has expired
        self.env.gate.clock = BrokenClock()
        with mock.patch.object(TOOLS["read_file"], "run", wraps=TOOLS["read_file"].run) as spy:
            self.assertEqual(status(self.env.call(self.gru, "read_file", file_id="F-201")), "unauthenticated")
        spy.assert_not_called()
        self.assertEqual(self.env.audit_lines()[0]["reason"], "no trusted time available")

    def test_the_clock_failing_between_login_and_decision_is_a_block(self):
        class DiesAfterOneCall:
            def __init__(self, fixed):
                self.fixed, self.calls = fixed, 0

            def now(self):
                self.calls += 1
                if self.calls > 1:
                    raise ClockError("down")
                return self.fixed

        self.env.gate.clock = DiesAfterOneCall(self.env.clock.now())
        with mock.patch.object(TOOLS["read_file"], "run", wraps=TOOLS["read_file"].run) as spy:
            self.assertEqual(status(self.env.call(self.gru, "read_file", file_id="F-201")), "blocked")
        spy.assert_not_called()

    def test_a_tool_that_crashes_is_a_block_not_a_crash(self):
        with mock.patch.object(TOOLS["read_file"], "run", side_effect=RuntimeError("boom")):
            self.assertEqual(status(self.env.call(self.gru, "read_file", file_id="F-201")), "blocked")

    def test_the_agent_is_never_told_why(self):
        body = self.env.call(self.gru, "decrypt_file", file_id="F-203")[1]
        self.assertEqual(body, {"ok": False, "error": "blocked"})


class AuditTests(unittest.TestCase):
    def test_every_decision_is_logged_without_the_secret_content(self):
        env = Env()
        lucy = env.login("lucy")
        env.call(lucy, "decrypt_file", file_id="F-103")
        env.call(lucy, "send_text", recipient="gru", text="SECRET-SHRINK-RAY")
        env.call("bad-token", "read_file", file_id="F-101")
        lines = env.audit_lines()
        self.assertEqual([line.get("effect") or line["kind"] for line in lines], ["ALLOWED", "DENY", "auth_failed"])
        with open(env.audit_path, encoding="utf-8") as file:
            text = file.read()
        self.assertNotIn("SECRET-SHRINK-RAY", text)
        self.assertNotIn("shrink ray", text)
        self.assertEqual(lines[1]["rule_id"], None)    # no rule allowed it, the default deny applied


class AuditHygieneTests(unittest.TestCase):
    def test_text_chosen_by_the_llm_is_never_copied_into_the_audit_log(self):
        env = Env()
        gru = env.login("gru")
        evil_name = "x" * 5000 + '"}\n{"effect": "ALLOWED", "employee": "lucy"'
        env.gate.call_tool(gru, evil_name, {"a": "b"})
        env.gate.call_tool("not-a-session", evil_name, {})
        with open(env.audit_path, encoding="utf-8") as file:
            raw = file.read()
        self.assertEqual(len(raw.splitlines()), 2)           # exactly one line per event: no forged lines
        self.assertNotIn("xxxxx", raw)
        self.assertLess(len(raw), 1000)
        self.assertEqual(env.audit_lines()[0]["tool"], "<unknown>")

    def test_the_agent_has_no_tool_that_touches_the_audit_log(self):
        self.assertFalse([name for name in TOOLS if "audit" in name or "log" in name])


if __name__ == "__main__":
    unittest.main()
