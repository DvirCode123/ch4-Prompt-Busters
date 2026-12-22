import copy
import unittest

from policy_engine import PolicyLoadError, parse_policy

BASE_RULE = {"id": "R1", "effect": "allow", "subject_role": "minion", "action": "read", "resource": "x"}
BASE = {"schema_version": "1.0", "default_effect": "deny",
        "combining_algorithm": "deny_overrides", "rules": [BASE_RULE]}


def mutated(fn):
    d = copy.deepcopy(BASE)
    fn(d)
    return d


class LoaderRejectsBadPolicies(unittest.TestCase):
    def assert_rejected(self, data):
        with self.assertRaises(PolicyLoadError):
            parse_policy(data)

    def test_valid_policy_loads(self):
        self.assertEqual(len(parse_policy(BASE).rules), 1)

    def test_not_an_object(self):
        self.assert_rejected([])

    def test_wrong_schema_version(self):
        self.assert_rejected(mutated(lambda d: d.update(schema_version="2.0")))

    def test_unsupported_algorithm(self):
        self.assert_rejected(mutated(lambda d: d.update(combining_algorithm="allow_overrides")))

    def test_default_allow_is_refused(self):
        self.assert_rejected(mutated(lambda d: d.update(default_effect="allow")))

    def test_unknown_effect(self):
        self.assert_rejected(mutated(lambda d: d["rules"][0].update(effect="maybe")))

    def test_missing_field(self):
        self.assert_rejected(mutated(lambda d: d["rules"][0].pop("resource")))

    def test_duplicate_rule_ids(self):
        self.assert_rejected(mutated(lambda d: d["rules"].append(dict(BASE_RULE))))

    def test_unknown_condition_type(self):
        self.assert_rejected(mutated(lambda d: d["rules"][0].update(condition={"type": "ip_range"})))

    def test_bad_time_format(self):
        cond = {"type": "time_range", "start": "8am", "end": "18:00", "timezone": "Asia/Jerusalem"}
        self.assert_rejected(mutated(lambda d: d["rules"][0].update(condition=cond)))

    def test_unknown_timezone(self):
        cond = {"type": "time_range", "start": "08:00", "end": "18:00", "timezone": "Mars/Olympus"}
        self.assert_rejected(mutated(lambda d: d["rules"][0].update(condition=cond)))

    def test_start_equals_end(self):
        cond = {"type": "time_range", "start": "08:00", "end": "08:00", "timezone": "Asia/Jerusalem"}
        self.assert_rejected(mutated(lambda d: d["rules"][0].update(condition=cond)))



class LevelAndCaseLoading(unittest.TestCase):
    def rule_with(self, **extra):
        data = copy.deepcopy(BASE)
        data["rules"][0].update(extra)
        return parse_policy(data).rules[0]

    def test_missing_level_becomes_default(self):
        self.assertEqual(parse_policy(BASE).rules[0].level, "default")

    def test_null_level_becomes_default(self):
        self.assertEqual(self.rule_with(level=None).level, "default")

    def test_level_is_lowercased(self):
        self.assertEqual(self.rule_with(level="ADMIN").level, "admin")

    def test_unknown_level_rejected(self):
        with self.assertRaises(PolicyLoadError):
            self.rule_with(level="boss")

    def test_non_string_level_rejected(self):
        with self.assertRaises(PolicyLoadError):
            self.rule_with(level=5)

    def test_uppercase_effect_accepted(self):
        self.assertEqual(self.rule_with(effect="ALLOW").effect.value, "ALLOW")

    def test_uppercase_default_effect_and_algorithm_accepted(self):
        data = mutated(lambda d: d.update(default_effect="DENY", combining_algorithm="Deny_Overrides"))
        self.assertEqual(len(parse_policy(data).rules), 1)

    def test_uppercase_condition_type_accepted(self):
        cond = {"type": "TIME_RANGE", "start": "08:00", "end": "18:00", "timezone": "Asia/Jerusalem"}
        self.assertEqual(self.rule_with(condition=cond).conditions[0].type, "time_range")

    def test_algorithm_that_is_not_a_string_rejected(self):
        with self.assertRaises(PolicyLoadError):
            parse_policy(mutated(lambda d: d.update(combining_algorithm=["deny_overrides"])))



class NewSchemaLoading(unittest.TestCase):
    def policy_with(self, **top):
        data = copy.deepcopy(BASE)
        data["schema_version"] = "1.1"
        data.update(top)
        return data

    def rule(self, **extra):
        rule = dict(BASE_RULE)
        rule.update(extra)
        return rule

    def test_demo_policy_loads(self):
        from policy_engine import load_policy
        policy = load_policy("policies/avl_demo_policy.json")
        self.assertEqual(len(policy.rules), 8)
        self.assertEqual(policy.classifications["top_secret"], "admin")

    def test_conditions_list_is_read(self):
        data = self.policy_with(rules=[self.rule(conditions=[{"type": "task_active"}, {"type": "resource_in_task"}])])
        self.assertEqual([c.type for c in parse_policy(data).rules[0].conditions], ["task_active", "resource_in_task"])

    def test_condition_and_conditions_together_rejected(self):
        data = self.policy_with(rules=[self.rule(condition={"type": "task_active"}, conditions=[])])
        with self.assertRaises(PolicyLoadError):
            parse_policy(data)

    def test_clearance_needs_classifications(self):
        cond = {"type": "clearance_covers", "holder": "subject", "data": "resource"}
        with self.assertRaises(PolicyLoadError):
            parse_policy(self.policy_with(rules=[self.rule(conditions=[cond])]))

    def test_clearance_with_bad_holder_rejected(self):
        cond = {"type": "clearance_covers", "holder": "everybody", "data": "resource"}
        data = self.policy_with(classifications={"public": "default"}, rules=[self.rule(conditions=[cond])])
        with self.assertRaises(PolicyLoadError):
            parse_policy(data)

    def test_classification_must_point_to_a_known_level(self):
        with self.assertRaises(PolicyLoadError):
            parse_policy(self.policy_with(classifications={"secret": "emperor"}))

    def test_lowest_level_must_be_default(self):
        with self.assertRaises(PolicyLoadError):
            parse_policy(self.policy_with(levels=["worker", "admin"]))

    def test_require_approval_needs_an_approval_block(self):
        with self.assertRaises(PolicyLoadError):
            parse_policy(self.policy_with(rules=[self.rule(effect="require_approval")]))

    def test_approval_block_is_validated(self):
        for bad in ({"approver_role": "boss"}, {"approver_role": "", "ttl_seconds": 60},
                    {"approver_role": "boss", "ttl_seconds": 0}, {"approver_role": "boss", "ttl_seconds": True}):
            with self.assertRaises(PolicyLoadError):
                parse_policy(self.policy_with(rules=[self.rule(effect="require_approval", approval=bad)]))

    def test_good_approval_is_read(self):
        approval = {"approver_role": "armory_manager", "ttl_seconds": 600}
        rule = parse_policy(self.policy_with(rules=[self.rule(effect="require_approval", approval=approval)])).rules[0]
        self.assertEqual(rule.approval, approval)

    def test_approval_on_a_normal_rule_rejected(self):
        approval = {"approver_role": "boss", "ttl_seconds": 60}
        with self.assertRaises(PolicyLoadError):
            parse_policy(self.policy_with(rules=[self.rule(approval=approval)]))



class UnknownFieldsAreErrors(unittest.TestCase):
    def reject(self, data):
        with self.assertRaises(PolicyLoadError):
            parse_policy(data)

    def test_a_typo_in_conditions_is_not_silently_ignored(self):
        data = copy.deepcopy(BASE)
        data["rules"][0]["conditons"] = [{"type": "task_active"}]
        self.reject(data)

    def test_unknown_field_at_every_level(self):
        data = copy.deepcopy(BASE); data["colour"] = "red"; self.reject(data)
        cond = {"type": "time_range", "start": "08:00", "end": "18:00", "timezone": "Asia/Jerusalem", "extra": 1}
        data = copy.deepcopy(BASE); data["rules"][0]["condition"] = cond; self.reject(data)
        data = copy.deepcopy(BASE); data["rules"][0]["conditions"] = [{"type": "task_active", "x": 1}]; self.reject(data)
        data = copy.deepcopy(BASE); data["classifications"] = {"public": "default"}
        data["rules"][0]["conditions"] = [{"type": "clearance_covers", "holder": "subject", "data": "resource", "x": 1}]
        self.reject(data)
        data = copy.deepcopy(BASE); data["rules"][0].update(effect="require_approval",
            approval={"approver_role": "boss", "ttl_seconds": 60, "single_use": True}); self.reject(data)

    def test_metadata_fields_are_allowed(self):
        data = copy.deepcopy(BASE)
        data.update(description="x", policy_id="P-1", generated_at="2026-12-20", compiler_version="0.3")
        data["rules"][0].update(description="x", source_policy="Policy 1", source_text="...", explanation="...")
        self.assertEqual(len(parse_policy(data).rules), 1)


if __name__ == "__main__":
    unittest.main()
