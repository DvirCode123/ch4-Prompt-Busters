"""Checks a policy file with the SAME loader the enforcer uses, and warns about rules that
can never work because of our tool vocabulary.

    python -m policy_engine.validate policies/my_policy.json
"""
import sys

from .loader import PolicyLoadError, load_policy

# What our tools produce: (action, resource) -> the facts the enforcer can give the policy.
# (A test checks that this table matches the real tools.)
VOCABULARY = {
    ("read", "file"): {"classification", "mission"},
    ("decrypt", "file"): {"classification", "mission"},
    ("send", "file"): {"classification", "mission", "recipient_level"},
    ("send", "text"): {"recipient_level"},
    ("submit", "company_form"): {"destination_level", "destination_approved"},
    ("submit", "strategic_form"): {"destination_level", "destination_approved"},
    ("open", "armory"): set(),
}
KNOWN_ROLES = {"minion", "armory_manager", "security_officer"}


def facts_needed(condition):
    if condition.type == "resource_in_task":
        return {"mission"}
    if condition.type == "destination_approved":
        return {"destination_approved"}
    if condition.type == "clearance_covers":
        needed = set()
        if condition.holder == "recipient":
            needed.add("recipient_level")
        if condition.holder == "destination":
            needed.add("destination_level")
        if condition.data == "resource":
            needed.add("classification")
        return needed
    return set()


def check_vocabulary(policy):
    """Returns a list of warning texts."""
    warnings = []
    for rule in policy.rules:
        pair = (rule.action.strip().lower(), rule.resource.strip().lower())
        if rule.subject_role.strip().lower() not in KNOWN_ROLES:
            warnings.append(f"{rule.id}: unknown role {rule.subject_role!r}. Known roles: {sorted(KNOWN_ROLES)}")
        if rule.approval and rule.approval["approver_role"].strip().lower() not in KNOWN_ROLES:
            warnings.append(f"{rule.id}: unknown approver_role {rule.approval['approver_role']!r}")
        if pair not in VOCABULARY:
            warnings.append(f"{rule.id}: no tool produces action={pair[0]!r} resource={pair[1]!r}, so this rule never applies")
            continue
        for condition in rule.conditions:
            missing = facts_needed(condition) - VOCABULARY[pair]
            if missing:
                warnings.append(f"{rule.id}: condition {condition.type} needs {sorted(missing)}, "
                                f"which the tool for {pair[0]}/{pair[1]} does not provide: it can never hold")
    return warnings


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    try:
        policy = load_policy(sys.argv[1])
    except PolicyLoadError as error:
        print("REJECTED:", error)
        sys.exit(1)
    print(f"OK: schema {policy.schema_version}, {len(policy.rules)} rules, levels {policy.levels}, "
          f"classifications {policy.classifications}")
    for rule in policy.rules:
        kinds = ", ".join(c.type for c in rule.conditions) or "-"
        print(f"  {rule.id:<10} {rule.effect.value:<17} role={rule.subject_role:<8} level>={rule.level:<8} "
              f"{rule.action}/{rule.resource}   conditions: {kinds}")
    warnings = check_vocabulary(policy)
    for warning in warnings:
        print("WARNING:", warning)
    if not warnings:
        print("no vocabulary warnings")


if __name__ == "__main__":
    main()
