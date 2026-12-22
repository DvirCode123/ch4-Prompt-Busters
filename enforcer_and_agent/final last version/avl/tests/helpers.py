"""Builds a complete enforcer (policy + database + audit + fixed clock) in a temp folder."""
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from enforcer.audit import AuditLog
from enforcer.gate import Gate
from enforcer.seed import ensure_demo_db
from enforcer.tokens import issue_token
from policy_engine import FixedClock, load_policy

IL = ZoneInfo("Asia/Jerusalem")
POLICY = Path(__file__).parent.parent / "policies" / "avl_demo_policy.json"


def at(hour, minute=0):
    return datetime(2026, 12, 18, hour, minute, tzinfo=IL)


class Env:
    def __init__(self):
        self.folder = tempfile.mkdtemp()
        self.db = ensure_demo_db(os.path.join(self.folder, "avl.db"))
        self.audit_path = os.path.join(self.folder, "audit.jsonl")
        self.clock = FixedClock(at(12))
        self.secret = b"test-secret-that-is-long-enough-for-the-tests"
        self.gate = Gate(load_policy(POLICY), self.db, AuditLog(self.audit_path), self.clock, self.secret)

    def login(self, employee, ttl=24 * 3600):
        """A signed token. The long default lets the tests move the clock around within a day."""
        return issue_token(self.secret, employee, self.clock.now(), ttl)

    def taint(self, token):
        return self.gate.authenticate(token)["taint"]

    def call(self, token, tool, **args):
        return self.gate.call_tool(token, tool, args)

    def approve(self, approver, requester, tool, **args):
        self.db.add_approval(approver, requester, tool, args, self.clock.now().timestamp())

    def audit_lines(self):
        if not os.path.exists(self.audit_path):
            return []
        with open(self.audit_path, encoding="utf-8") as file:
            return [json.loads(line) for line in file]
