"""A tiny runtime that reads policy.json, used only to test the compiler's output.

It follows the enforcer's rules: deny beats require_approval beats allow, and
the default is deny. `holding` lists the runtime conditions that are true.
"""
STRENGTH = ("deny", "require_approval", "allow")


def decide(policy, role, action, resource, time, holding=()):
    def holds(c):
        if c["type"] in ("time_range", "outside_time_range"):
            return (c["start"] <= time < c["end"]) == (c["type"] == "time_range")
        return c in holding

    effects = {r["effect"] for r in policy["rules"]
               if (r["subject_role"], r["action"], r["resource"]) == (role, action, resource)
               and all(holds(c) for c in r.get("conditions", []))}
    return next((e for e in STRENGTH if e in effects), "deny")
