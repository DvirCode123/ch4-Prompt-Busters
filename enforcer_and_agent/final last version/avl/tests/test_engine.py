import unittest
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from policy_engine import (
    AuthorizationRequest, Effect, TrustedContext, authorize, load_policy, parse_policy,
)

POLICY_FILE = Path(__file__).parent.parent / "policies" / "example_policy.json"
IL = ZoneInfo("Asia/Jerusalem")
READ_DB = AuthorizationRequest(action="read", resource="avl_database")


def ctx_il(hour, minute=0, role="minion", day=(2026, 12, 18)):
    return TrustedContext(role, datetime(*day, hour, minute, tzinfo=IL))


class ExamplePolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy(POLICY_FILE)

    def decide(self, ctx, req=READ_DB):
        return authorize(req, self.policy, ctx)

    def test_allowed_during_working_hours(self):
        d = self.decide(ctx_il(12))
        self.assertEqual(d.effect, Effect.ALLOW)
        self.assertEqual(d.rule_id, "AVL-001-A")

    def test_denied_at_night(self):
        d = self.decide(ctx_il(22))
        self.assertEqual(d.effect, Effect.DENY)
        self.assertEqual(d.rule_id, "AVL-001-B")

    def test_boundaries_start_inclusive_end_exclusive(self):
        self.assertEqual(self.decide(ctx_il(7, 59)).effect, Effect.DENY)
        self.assertEqual(self.decide(ctx_il(8, 0)).effect, Effect.ALLOW)
        self.assertEqual(self.decide(ctx_il(17, 59)).effect, Effect.ALLOW)
        self.assertEqual(self.decide(ctx_il(18, 0)).effect, Effect.DENY)

    def test_timezone_conversion_winter_and_summer(self):
        # Jerusalem is UTC+2 in winter, UTC+3 in summer. 08:00 local must be allowed in both.
        winter = TrustedContext("minion", datetime(2026, 12, 18, 6, 0, tzinfo=timezone.utc))
        summer = TrustedContext("minion", datetime(2026, 7, 1, 5, 0, tzinfo=timezone.utc))
        self.assertEqual(self.decide(winter).effect, Effect.ALLOW)
        self.assertEqual(self.decide(summer).effect, Effect.ALLOW)
        # one minute earlier in UTC is 07:59 local -> denied
        early = TrustedContext("minion", datetime(2026, 12, 18, 5, 59, tzinfo=timezone.utc))
        self.assertEqual(self.decide(early).effect, Effect.DENY)

    def test_unknown_role_is_denied_by_default(self):
        d = self.decide(ctx_il(12, role="gru"))
        self.assertEqual(d.effect, Effect.DENY)
        self.assertIsNone(d.rule_id)

    def test_unknown_action_or_resource_is_denied_by_default(self):
        self.assertEqual(self.decide(ctx_il(12), AuthorizationRequest("write", "avl_database")).effect, Effect.DENY)
        self.assertEqual(self.decide(ctx_il(12), AuthorizationRequest("read", "armory")).effect, Effect.DENY)

    def test_naive_datetime_is_indeterminate(self):
        naive = TrustedContext("minion", datetime(2026, 12, 18, 12, 0))
        self.assertEqual(self.decide(naive).effect, Effect.INDETERMINATE)


class CombiningTests(unittest.TestCase):
    def test_deny_overrides_allow(self):
        rule = {"subject_role": "minion", "action": "read", "resource": "x"}
        policy = parse_policy({
            "schema_version": "1.0", "default_effect": "deny", "combining_algorithm": "deny_overrides",
            "rules": [{"id": "A", "effect": "allow", **rule}, {"id": "D", "effect": "deny", **rule}],
        })
        d = authorize(AuthorizationRequest("read", "x"), policy, ctx_il(12))
        self.assertEqual((d.effect, d.rule_id), (Effect.DENY, "D"))

    def test_overnight_range(self):
        policy = parse_policy({
            "schema_version": "1.0", "default_effect": "deny", "combining_algorithm": "deny_overrides",
            "rules": [{"id": "N", "effect": "allow", "subject_role": "minion", "action": "read",
                       "resource": "x", "condition": {"type": "time_range", "start": "22:00",
                                                      "end": "06:00", "timezone": "Asia/Jerusalem"}}],
        })
        req = AuthorizationRequest("read", "x")
        self.assertEqual(authorize(req, policy, ctx_il(23)).effect, Effect.ALLOW)
        self.assertEqual(authorize(req, policy, ctx_il(5, 59)).effect, Effect.ALLOW)
        self.assertEqual(authorize(req, policy, ctx_il(6, 0)).effect, Effect.DENY)
        self.assertEqual(authorize(req, policy, ctx_il(12)).effect, Effect.DENY)

    def test_empty_policy_denies_everything(self):
        policy = parse_policy({"schema_version": "1.0", "default_effect": "deny",
                               "combining_algorithm": "deny_overrides", "rules": []})
        self.assertEqual(authorize(READ_DB, policy, ctx_il(12)).effect, Effect.DENY)



def level_policy():
    base = {"subject_role": "minion", "action": "read"}
    return parse_policy({
        "schema_version": "1.0", "default_effect": "deny", "combining_algorithm": "deny_overrides",
        "rules": [
            {"id": "W", "effect": "allow", "resource": "x", "level": "worker", **base},
            {"id": "A", "effect": "allow", "resource": "x", "level": "admin", **base},
            {"id": "M", "effect": "allow", "resource": "y", **base},   # no level -> "default"
        ],
    })


def ctx_level(level=None, role="minion"):
    now = datetime(2026, 12, 18, 12, 0, tzinfo=IL)
    if level is None:
        return TrustedContext(role, now)            # no level given -> "default"
    return TrustedContext(role, now, level=level)


class LevelTests(unittest.TestCase):
    def setUp(self):
        self.policy = level_policy()

    def decide(self, ctx, resource):
        return authorize(AuthorizationRequest("read", resource), self.policy, ctx)

    def test_worker_matches_worker_rule(self):
        d = self.decide(ctx_level("worker"), "x")
        self.assertEqual((d.effect, d.rule_id), (Effect.ALLOW, "W"))

    def test_admin_is_also_covered_by_the_worker_rule(self):
        # a rule's level is the MINIMUM level: admin is above worker, so rule W applies to admin too
        d = self.decide(ctx_level("admin"), "x")
        self.assertEqual((d.effect, d.rule_id), (Effect.ALLOW, "W"))

    def test_missing_level_is_default_level(self):
        # "default" can only use rules written for "default"
        self.assertEqual(self.decide(ctx_level(), "x").effect, Effect.DENY)
        d = self.decide(ctx_level(), "y")
        self.assertEqual((d.effect, d.rule_id), (Effect.ALLOW, "M"))

    def test_rule_without_level_applies_to_everyone(self):
        # no level = "default" = the minimum, so every level is covered
        self.assertEqual(self.decide(ctx_level("worker"), "y").effect, Effect.ALLOW)
        self.assertEqual(self.decide(ctx_level("admin"), "y").effect, Effect.ALLOW)

    def test_unknown_level_is_denied(self):
        self.assertEqual(self.decide(ctx_level("superadmin"), "x").effect, Effect.DENY)


class CaseInsensitiveTests(unittest.TestCase):
    def test_everything_ignores_case(self):
        policy = level_policy()
        ctx = TrustedContext("MINION", datetime(2026, 12, 18, 12, 0, tzinfo=IL), level="Worker")
        d = authorize(AuthorizationRequest("READ", "X"), policy, ctx)
        self.assertEqual((d.effect, d.rule_id), (Effect.ALLOW, "W"))


if __name__ == "__main__":
    unittest.main()
