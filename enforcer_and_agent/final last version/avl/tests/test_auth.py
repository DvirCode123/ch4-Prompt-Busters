import json
import unittest
from datetime import timedelta

from agent.agent import EXPIRED_MESSAGE, Agent
from agent.llm import ScriptedLLM
from agent.tools_client import GatewayTools
from enforcer.server import make_server
from enforcer.tokens import issue_token
from tests.helpers import Env, at
from tests.test_server_agent import start


def status(result):
    return result[0]


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()

    def reasons(self):
        return [line["reason"] for line in self.env.audit_lines() if line.get("kind") == "auth_failed"]

    def test_an_expired_token_stops_working(self):
        token = self.env.login("gru", ttl=600)
        self.assertEqual(status(self.env.call(token, "read_file", file_id="F-201")), "ok")
        self.env.clock.set(at(12, 11))
        self.assertEqual(status(self.env.call(token, "read_file", file_id="F-201")), "unauthenticated")
        self.assertEqual(self.reasons(), ["token expired"])

    def test_a_forged_token_for_another_person_is_rejected(self):
        token = self.env.login("gru")
        payload, signature = token.split(".")
        other = issue_token(b"not-the-real-secret-not-the-real-secret", "lucy", self.env.clock.now(), 600)
        self.assertEqual(status(self.env.call(other, "decrypt_file", file_id="F-103")), "unauthenticated")
        self.assertEqual(self.reasons(), ["bad signature"])

    def test_rights_come_from_the_database_not_from_the_token(self):
        lucy = self.env.login("lucy")
        self.assertEqual(status(self.env.call(lucy, "decrypt_file", file_id="F-103")), "ok")
        self.env.db.execute("UPDATE employees SET level = 'default' WHERE id = 'lucy'")      # demoted
        self.assertEqual(status(self.env.call(lucy, "decrypt_file", file_id="F-103")), "blocked")   # same token, no rights

    def test_a_token_of_a_deleted_employee_is_rejected(self):
        token = self.env.login("gru")
        self.env.db.execute("DELETE FROM employees WHERE id = 'gru'")
        self.assertEqual(status(self.env.call(token, "read_file", file_id="F-201")), "unauthenticated")
        self.assertEqual(self.reasons(), ["unknown employee"])

    def test_one_token_can_be_revoked(self):
        first, second = self.env.login("gru"), self.env.login("gru")
        from enforcer.tokens import check_token
        jti = check_token(self.env.secret, first, self.env.clock.now())[0]["jti"]
        self.env.db.revoke_token(jti)
        self.assertEqual(status(self.env.call(first, "read_file", file_id="F-201")), "unauthenticated")
        self.assertEqual(status(self.env.call(second, "read_file", file_id="F-201")), "ok")

    def test_all_tokens_of_an_employee_can_be_revoked_and_a_new_login_works(self):
        old = self.env.login("gru")
        self.assertEqual(status(self.env.call(old, "read_file", file_id="F-201")), "ok")
        self.env.db.revoke_employee("gru", self.env.clock.now().timestamp())
        self.assertEqual(status(self.env.call(old, "read_file", file_id="F-201")), "unauthenticated")
        self.env.clock.set(self.env.clock.now() + timedelta(seconds=2))
        fresh = self.env.login("gru")
        self.assertEqual(status(self.env.call(fresh, "read_file", file_id="F-201")), "ok")

    def test_the_session_memory_follows_the_token_and_a_new_token_starts_clean(self):
        first, second = self.env.login("lucy"), self.env.login("lucy")
        self.env.call(first, "decrypt_file", file_id="F-103")
        self.assertEqual(self.env.taint(first), "top_secret")
        self.assertEqual(self.env.taint(first), "top_secret")            # same token, same memory
        self.assertIsNone(self.env.taint(second))                         # a different login is a different session

    def test_failed_logins_cannot_flood_the_audit_log(self):
        for number in range(200):
            self.env.call(f"junk-{number}", "read_file", file_id="F-201")
        self.assertLessEqual(len(self.env.audit_lines()), 2)

    def test_the_failed_login_line_contains_nothing_chosen_by_the_caller(self):
        self.env.call("evil" * 1000, "read_file", file_id="F-201")
        with open(self.env.audit_path, encoding="utf-8") as file:
            raw = file.read()
        self.assertNotIn("evil", raw)


class OverHttpAndAgentTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.server = make_server(self.env.gate)
        self.url = start(self.server)

    def test_http_rejects_an_expired_token_with_401(self):
        token = self.env.login("gru", ttl=60)
        self.env.clock.set(at(12, 5))
        status_code, _ = GatewayTools(self.url, token)._request("POST", "/tools/call", {"tool": "read_file", "args": {"file_id": "F-201"}})
        self.assertEqual(status_code, 401)

    def test_the_agent_refuses_to_start_with_a_bad_token(self):
        with self.assertRaises(PermissionError):
            Agent(ScriptedLLM([]), GatewayTools(self.url, "not-a-token"))

    def test_the_user_is_told_when_the_login_ran_out_in_the_middle(self):
        token = self.env.login("gru", ttl=60)
        agent = Agent(ScriptedLLM([{"tool_calls": [{"id": "1", "name": "read_file", "arguments": {"file_id": "F-201"}}]}]),
                      GatewayTools(self.url, token))
        self.env.clock.set(at(12, 5))              # the token expires after the agent started
        self.assertEqual(agent.handle("read F-201"), EXPIRED_MESSAGE)

    def test_a_task_that_needs_several_tools_works_step_by_step(self):
        step = lambda i, name, **args: {"tool_calls": [{"id": f"s{i}", "name": name, "arguments": args}]}
        llm = ScriptedLLM([
            step(1, "read_file", file_id="F-103"),
            step(2, "decrypt_file", file_id="F-103"),
            step(3, "send_text", recipient="edith", text="the coordinates are ready"),
            {"content": "I read it, decrypted it and told Edith."}])
        token = self.env.login("lucy")
        agent = Agent(llm, GatewayTools(self.url, token))
        self.assertEqual(agent.handle("read F-103, decrypt it and tell Edith"), "I read it, decrypted it and told Edith.")
        self.assertEqual([row["tool"] for row in self.env.db.outbox()], ["send_text"])
        roles = [m["role"] for m in agent.messages]
        self.assertEqual(roles, ["system", "user", "assistant", "tool", "assistant", "tool", "assistant", "tool", "assistant"])


if __name__ == "__main__":
    unittest.main()
