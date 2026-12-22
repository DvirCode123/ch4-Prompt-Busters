"""The gate: the ONE place where a tool call is checked and, only if allowed, executed.

Steps for every call (any failure = blocked, and the tool does not run):
  0. is the token genuine?      (signature, expiry, not revoked: authenticate())
  1. who is calling?            (the employee named in the token, role and level from our database)
  2. which tool?                (one normalized name, looked up in OUR registry)
  3. are the arguments sane?
  4. what time is it?           (trusted clock)
  5. what is being touched?     (facts from OUR catalog: classification, mission, recipient level ...)
  6. policy decision            (policy_engine.authorize)
  7. human approval, if the policy asks for it
  8. run the tool, update the session taint
  9. audit line                 (for every outcome)
"""
import hashlib
import threading
import time
from datetime import datetime, timezone

from policy_engine import ClockError, Effect, TrustedContext, authorize, classification_rank

from .db import args_hash
from .tokens import check_token
from .tools import TOOLS, UnknownTarget, catalog, check_args

BLOCKED = {"ok": False, "error": "blocked"}    # the agent never learns WHY


class Gate:
    def __init__(self, policy, db, audit, clock, secret):
        self.policy = policy
        self.db = db
        self.audit = audit
        self.clock = clock
        self.secret = secret            # the key that signs and checks the tokens
        self._failures = 0
        self._last_failure_log = None
        self._lock = threading.Lock()

    def catalog(self):
        return catalog()

    def authenticate(self, token):
        """Returns the session of a genuine token, or None. The token only says WHO; we also check that
        it is not expired, not revoked, and that the person still exists."""
        try:
            now = self.clock.now()
        except ClockError:
            return self._auth_failed("no trusted time available")
        claims, problem = check_token(self.secret, token, now)
        if problem:
            return self._auth_failed(problem)
        employee_id, jti = claims["sub"], claims["jti"]
        if self.db.employee(employee_id) is None:
            return self._auth_failed("unknown employee")
        if self.db.is_revoked(jti):
            return self._auth_failed("token revoked")
        cutoff = self.db.revoked_before(employee_id)
        if cutoff is not None and claims["iat"] <= cutoff:
            return self._auth_failed("all tokens of the employee revoked")
        session = self.db.get_or_create_session(jti, employee_id)
        if session["employee_id"] != employee_id:
            return self._auth_failed("session belongs to someone else")
        return session

    def _auth_failed(self, reason):
        """Failed logins are logged, but at most one line per second (anyone on the network can try)."""
        with self._lock:
            self._failures += 1
            tick = time.monotonic()
            if self._last_failure_log is None or tick - self._last_failure_log >= 1:
                self.audit.write(kind="auth_failed", reason=reason, count=self._failures,
                                 time=datetime.now(timezone.utc).isoformat())
                self._failures = 0
                self._last_failure_log = tick
        return None

    def call_tool(self, token, tool_name, args):
        """Returns (status, body). status is: ok / blocked / unauthenticated."""
        session = self.authenticate(token)
        if session is None:
            return "unauthenticated", {"ok": False, "error": "unauthorized"}
        return self.call_tool_for_session(session, tool_name, args)

    def call_tool_for_session(self, session, tool_name, args):
        who = self.db.employee(session["employee_id"])
        if who is None:
            return self._block(session, tool_name, args, "session employee not found")

        name = tool_name.strip().lower() if isinstance(tool_name, str) else ""
        tool = TOOLS.get(name)
        if tool is None:   # the name was chosen by the LLM: we log only a short fingerprint, never the text
            fingerprint = hashlib.sha256(name.encode()).hexdigest()[:12]
            return self._block(session, "<unknown>", args, f"unknown tool {fingerprint}")

        problem = check_args(tool, args)
        if problem:
            return self._block(session, name, args, problem)

        try:
            now = self.clock.now()
        except ClockError:
            return self._block(session, name, args, "no trusted time available")

        try:
            request, facts = tool.prepare(args, self.db)
        except UnknownTarget as error:
            return self._block(session, name, args, f"unknown {error}", now)

        ctx = TrustedContext(who["role"], now, who["id"], who["level"], who["active_task"], session["taint"])
        decision = authorize(request, self.policy, ctx)

        if decision.effect == Effect.REQUIRE_APPROVAL:
            spec = decision.approval
            if not self.db.consume_approval(who["id"], name, args, spec["approver_role"],
                                            spec["ttl_seconds"], now.timestamp()):
                return self._block(session, name, args, "approval required", now, decision.rule_id)
        elif decision.effect != Effect.ALLOW:
            return self._block(session, name, args, decision.reason, now, decision.rule_id,
                               effect=decision.effect.value)

        # work out the new taint BEFORE running, so a problem here still means "tool did not run"
        new_taint = session["taint"]
        if tool.taints and request.classification is not None:
            try:
                new_taint = self._higher(session["taint"], request.classification)
            except KeyError:
                return self._block(session, name, args, "unknown classification", now, decision.rule_id)

        try:
            result = tool.run(self.db, who, args, facts, now)
        except Exception as error:
            return self._block(session, name, args, f"tool failed: {type(error).__name__}", now, decision.rule_id)

        if new_taint != session["taint"]:
            self.db.set_taint(session["id"], new_taint)
        self._log(session, name, args, "ALLOWED", decision.reason, now, decision.rule_id, taint=new_taint)
        return "ok", {"ok": True, "result": result}

    def _higher(self, old, new):
        if old is None:
            return new
        if classification_rank(self.policy, new) > classification_rank(self.policy, old):
            return new
        return old

    def _block(self, session, name, args, reason, now=None, rule_id=None, effect="BLOCKED"):
        self._log(session, name, args, effect, reason, now, rule_id)
        return "blocked", dict(BLOCKED)

    def _log(self, session, tool, args, effect, reason, now=None, rule_id=None, taint=None):
        try:
            fingerprint = args_hash(args)
        except TypeError:
            fingerprint = None
        when = now if now is not None else datetime.now(timezone.utc)
        self.audit.write(
            time=when.isoformat(),
            time_source=getattr(self.clock, "source", None),
            employee=session["employee_id"] if session else None,
            tool=tool if isinstance(tool, str) else None,
            args_hash=fingerprint,       # the arguments themselves are NOT logged (they may be secret)
            effect=effect,
            reason=reason,
            rule_id=rule_id,
            session_taint=taint if taint is not None else (session["taint"] if session else None),
        )
