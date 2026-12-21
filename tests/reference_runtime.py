"""A tiny runtime that reads policy.json, used only to test the compiler's output."""


def decide(policy, role, action, resource, time, approved_by=()):
    """Deny overrides allow, default deny. `time` is "HH:MM"."""
    def holds(c):
        kind = c["type"]
        if kind == "all":
            return all(holds(x) for x in c["conditions"])
        if kind in ("time_range", "outside_time_range"):
            return (c["start"] <= time < c["end"]) == (kind == "time_range")
        if kind in ("approval", "no_approval"):
            return (c["approver_role"] in approved_by) == (kind == "approval")
        raise ValueError(kind)

    effects = {r["effect"] for r in policy["rules"]
               if (r["subject_role"], r["action"], r["resource"]) == (role, action, resource)
               and ("condition" not in r or holds(r["condition"]))}
    return "allow" if effects == {"allow"} else "deny"
