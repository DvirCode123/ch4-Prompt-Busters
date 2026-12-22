"""Loads the policy JSON. If anything is unexpected we raise PolicyLoadError and the
system does not start (better than running with a policy we do not understand)."""
import json
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .models import Condition, Effect, Policy, Rule

EFFECTS = {"allow": Effect.ALLOW, "deny": Effect.DENY, "require_approval": Effect.REQUIRE_APPROVAL}
TIME_TYPES = ("time_range", "outside_time_range")
SIMPLE_TYPES = ("task_active", "resource_in_task", "destination_approved")
HOLDERS = ("subject", "recipient", "destination")
DATA_KINDS = ("resource", "session_taint")
DEFAULT_LEVELS = ["default", "worker", "admin"]   # lowest first. "default" = minimum permissions

# The fields we know. Anything else is an ERROR: a typo such as "conditons" would otherwise
# silently turn a narrow rule into a wide one. "Metadata" fields are allowed but never used.
POLICY_FIELDS = {"schema_version", "default_effect", "combining_algorithm", "levels", "classifications", "rules"}
POLICY_METADATA = {"description", "policy_id", "generated_at", "compiler_version"}
RULE_FIELDS = {"id", "effect", "subject_role", "level", "action", "resource", "condition", "conditions", "approval"}
RULE_METADATA = {"description", "source_policy", "source_text", "explanation"}
TIME_FIELDS = {"type", "start", "end", "timezone"}
CLEARANCE_FIELDS = {"type", "holder", "data"}
APPROVAL_FIELDS = {"approver_role", "ttl_seconds"}


class PolicyLoadError(Exception):
    pass


def lower(value):
    """Lower-case text. Anything that is not text becomes None."""
    if isinstance(value, str):
        return value.strip().lower()
    return None


def _only_known(raw, allowed, where):
    unknown = sorted(str(key) for key in raw if key not in allowed)
    if unknown:
        raise PolicyLoadError(f"{where}: unknown field(s) {unknown} (a typo could silently widen a rule)")


def load_policy(path):
    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, json.JSONDecodeError) as error:
        raise PolicyLoadError(f"cannot read policy file: {error}") from error
    return parse_policy(data)


def parse_policy(data):
    if not isinstance(data, dict):
        raise PolicyLoadError("policy must be a JSON object")
    _only_known(data, POLICY_FIELDS | POLICY_METADATA, "policy")
    if data.get("schema_version") not in ("1.0", "1.1"):
        raise PolicyLoadError(f"unsupported schema_version: {data.get('schema_version')!r}")
    if lower(data.get("combining_algorithm")) != "deny_overrides":
        raise PolicyLoadError(f"unsupported combining_algorithm: {data.get('combining_algorithm')!r}")
    if lower(data.get("default_effect")) != "deny":   # we refuse a policy that is "allow by default"
        raise PolicyLoadError("default_effect must be 'deny'")
    if not isinstance(data.get("rules"), list):
        raise PolicyLoadError("'rules' must be a list")

    levels = _parse_levels(data.get("levels"))
    classifications = _parse_classifications(data.get("classifications"), levels)

    rules = []
    ids = []
    for raw in data["rules"]:
        rule = _parse_rule(raw, levels, classifications)
        if rule.id in ids:
            raise PolicyLoadError(f"duplicate rule id: {rule.id}")
        ids.append(rule.id)
        rules.append(rule)
    return Policy(data["schema_version"], Effect.DENY, "deny_overrides", rules, levels, classifications)


def _parse_levels(raw):
    if raw is None:
        return list(DEFAULT_LEVELS)
    if not isinstance(raw, list) or len(raw) == 0:
        raise PolicyLoadError("'levels' must be a non-empty list")
    levels = [lower(item) for item in raw]
    if None in levels or len(set(levels)) != len(levels):
        raise PolicyLoadError("'levels' must be unique text values")
    if levels[0] != "default":
        raise PolicyLoadError("the lowest level must be 'default'")
    return levels


def _parse_classifications(raw, levels):
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyLoadError("'classifications' must be an object")
    result = {}
    for name, needed_level in raw.items():
        key = lower(name)
        needed = lower(needed_level)
        if key == "" or needed not in levels:
            raise PolicyLoadError(f"classification {name!r}: unknown level {needed_level!r}")
        if key in result:
            raise PolicyLoadError(f"classification {name!r} appears twice")
        result[key] = needed
    return result


def _parse_rule(raw, levels, classifications):
    if not isinstance(raw, dict):
        raise PolicyLoadError("each rule must be an object")
    _only_known(raw, RULE_FIELDS | RULE_METADATA, f"rule {raw.get('id')}")
    for key in ("id", "effect", "subject_role", "action", "resource"):
        if not isinstance(raw.get(key), str) or raw[key] == "":
            raise PolicyLoadError(f"rule has a missing or invalid '{key}': {raw}")

    effect = lower(raw["effect"])
    if effect not in EFFECTS:
        raise PolicyLoadError(f"rule {raw['id']}: unsupported effect {raw['effect']!r}")

    if raw.get("level") is None:      # no level means "default" (minimum permissions)
        level = "default"
    else:
        level = lower(raw["level"])
    if level not in levels:
        raise PolicyLoadError(f"rule {raw['id']}: unsupported level {raw['level']!r}")

    # 'condition' (one) is the old form, 'conditions' (a list) is the new one
    raw_conditions = raw.get("conditions")
    if raw_conditions is not None and raw.get("condition") is not None:
        raise PolicyLoadError(f"rule {raw['id']}: use 'condition' or 'conditions', not both")
    if raw_conditions is None:
        raw_conditions = [] if raw.get("condition") is None else [raw["condition"]]
    if not isinstance(raw_conditions, list):
        raise PolicyLoadError(f"rule {raw['id']}: 'conditions' must be a list")
    conditions = [_parse_condition(item, raw["id"], classifications) for item in raw_conditions]

    approval = None
    if effect == "require_approval":
        approval = _parse_approval(raw.get("approval"), raw["id"])
    elif raw.get("approval") is not None:
        raise PolicyLoadError(f"rule {raw['id']}: 'approval' is only for require_approval rules")

    return Rule(raw["id"], EFFECTS[effect], raw["subject_role"], raw["action"],
                raw["resource"], conditions, level, approval)


def _parse_approval(raw, rule_id):
    if not isinstance(raw, dict):
        raise PolicyLoadError(f"rule {rule_id}: require_approval needs an 'approval' object")
    _only_known(raw, APPROVAL_FIELDS, f"rule {rule_id} approval")
    role = raw.get("approver_role")
    ttl = raw.get("ttl_seconds")
    if not isinstance(role, str) or role.strip() == "":
        raise PolicyLoadError(f"rule {rule_id}: approval needs 'approver_role'")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
        raise PolicyLoadError(f"rule {rule_id}: approval needs a positive 'ttl_seconds'")
    return {"approver_role": role.strip(), "ttl_seconds": ttl}


def _parse_condition(raw, rule_id, classifications):
    if not isinstance(raw, dict):
        raise PolicyLoadError(f"rule {rule_id}: unsupported condition: {raw}")
    kind = lower(raw.get("type"))

    if kind in TIME_TYPES:
        _only_known(raw, TIME_FIELDS, f"rule {rule_id} condition")
        try:
            start = datetime.strptime(raw["start"], "%H:%M").time()
            end = datetime.strptime(raw["end"], "%H:%M").time()
            tz = ZoneInfo(raw["timezone"])
        except (KeyError, TypeError, ValueError, ZoneInfoNotFoundError) as error:
            raise PolicyLoadError(f"rule {rule_id}: bad time condition ({error!r})") from error
        if start == end:
            raise PolicyLoadError(f"rule {rule_id}: start and end are the same")
        return Condition(kind, start=start, end=end, tz=tz)

    if kind in SIMPLE_TYPES:
        _only_known(raw, {"type"}, f"rule {rule_id} condition")
        return Condition(kind)

    if kind == "clearance_covers":
        _only_known(raw, CLEARANCE_FIELDS, f"rule {rule_id} condition")
        holder = lower(raw.get("holder"))
        data = lower(raw.get("data"))
        if holder not in HOLDERS or data not in DATA_KINDS:
            raise PolicyLoadError(f"rule {rule_id}: bad clearance_covers condition: {raw}")
        if not classifications:
            raise PolicyLoadError(f"rule {rule_id}: clearance_covers needs 'classifications' in the policy")
        return Condition(kind, holder=holder, data=data)

    raise PolicyLoadError(f"rule {rule_id}: unsupported condition: {raw}")
