import os
import subprocess
import sys
import threading
import unittest
from unittest import mock

from agent.llm import ScriptedLLM
from agent.llm_check import run_checks
from enforcer.server import build_clock_from_env, make_server
from tests.helpers import Env

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class LlmCheckTests(unittest.TestCase):
    def test_a_good_model_passes_both_checks(self):
        llm = ScriptedLLM([{"content": "pong"}, {"tool_calls": [{"id": "1", "name": "get_weather", "arguments": {"city": "Paris"}}]}])
        self.assertEqual([passed for _, passed, _ in run_checks(llm)], [True, True])

    def test_a_model_without_tool_calling_is_reported(self):
        llm = ScriptedLLM([{"content": "pong"}, {"content": "I cannot use tools"}])
        self.assertEqual([passed for _, passed, _ in run_checks(llm)], [True, False])

    def test_no_connection_is_reported(self):
        class Down:
            def chat(self, messages, tools):
                return {"content": None, "tool_calls": [], "error": True}
        self.assertEqual([passed for _, passed, _ in run_checks(Down())], [False])


class CallToolCliTests(unittest.TestCase):
    def test_the_command_line_tool_shows_allowed_and_blocked(self):
        env = Env()
        server = make_server(env.gate)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        variables = dict(os.environ, AVL_GATEWAY_URL=f"http://127.0.0.1:{server.server_address[1]}",
                         AVL_SESSION_TOKEN=env.login("gru"), PYTHONPATH=ROOT)

        def run(*arguments):
            return subprocess.run([sys.executable, "-m", "agent.call_tool", *arguments], cwd=ROOT, env=variables,
                                  capture_output=True, text=True, timeout=20).stdout.strip()

        self.assertTrue(run("read_file", "file_id=F-201").startswith("200 "))
        self.assertEqual(run("decrypt_file", "file_id=F-203"), '403 {"ok": false, "error": "blocked"}')
        self.assertTrue(run("--raw", '{"tool": "read_file", "args": {"file_id": 5}}').startswith("403 "))


class FixedClockModeTests(unittest.TestCase):
    def test_the_fixed_test_clock(self):
        with mock.patch.dict(os.environ, {"AVL_CLOCK": "fixed:2026-12-18T22:00:00+02:00"}):
            clock = build_clock_from_env()
        self.assertEqual(clock.now().hour, 22)

    def test_a_fixed_clock_without_a_timezone_is_refused(self):
        with mock.patch.dict(os.environ, {"AVL_CLOCK": "fixed:2026-12-18T22:00:00"}):
            with self.assertRaises(ValueError):
                build_clock_from_env()


if __name__ == "__main__":
    unittest.main()
