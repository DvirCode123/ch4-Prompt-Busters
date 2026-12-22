"""The policy engine: decides one request.

  * a rule applies when the role matches, the person's level is at least the rule's level,
    action and resource match (ignoring case) and ALL its conditions hold
  * order of strength: DENY, then REQUIRE_APPROVAL, then ALLOW, then the default (DENY)
  * any error -> INDETERMINATE (the caller must treat it as a block)
"""
from .models import Decision, Effect


def authorize(request, policy, ctx):
    try:
        return _authorize(request, policy, ctx)
    except Exception as error:   # on any error we block, we never allow
        return Decision(Effect.INDETERMINATE, f"error while deciding: {type(error).__name__}: {error}")


def _authorize(request, policy, ctx):
    if ctx.now.utcoffset() is None:
        raise ValueError("the time in the context has no timezone")

    person_rank = level_rank(policy, ctx.level)

    # keep only the rules that apply to this request
    applying = []
    for rule in policy.rules:
        if not same(rule.subject_role, ctx.subject_role):
            continue
        if person_rank < level_rank(policy, rule.level):
            continue
        if not same(rule.action, request.action):
            continue
        if not same(rule.resource, request.resource):
            continue
        all_hold = True
        for condition in rule.conditions:
            if not _condition_holds(condition, request, ctx, policy):
                all_hold = False
                break
        if not all_hold:
            continue
        applying.append(rule)

    for rule in applying:
        if rule.effect == Effect.DENY:
            return Decision(Effect.DENY, "explicit deny rule applies", rule.id)
    for rule in applying:
        if rule.effect == Effect.REQUIRE_APPROVAL:
            return Decision(Effect.REQUIRE_APPROVAL, "human approval required", rule.id, rule.approval)
    for rule in applying:
        if rule.effect == Effect.ALLOW:
            return Decision(Effect.ALLOW, "allow rule applies", rule.id)
    return Decision(policy.default_effect, "no rule applies (default deny)")


def same(a, b):
    """Case-insensitive comparison."""
    return a.strip().casefold() == b.strip().casefold()


def level_rank(policy, level):
    """Position of a level in policy.levels (0 = lowest). An unknown level is -1: below everything."""
    name = level.strip().lower()
    if name in policy.levels:
        return policy.levels.index(name)
    return -1


def classification_rank(policy, classification):
    """How high a classification is, measured by the level needed to see it."""
    needed_level = policy.classifications[classification.strip().lower()]   # unknown -> KeyError -> INDETERMINATE
    return level_rank(policy, needed_level)


def _condition_holds(cond, request, ctx, policy):
    if cond.type in ("time_range", "outside_time_range"):
        return _time_condition_holds(cond, ctx.now)
    if cond.type == "task_active":
        return ctx.task_id is not None
    if cond.type == "resource_in_task":
        return ctx.task_id is not None and request.mission is not None and same(request.mission, ctx.task_id)
    if cond.type == "destination_approved":
        return request.destination_approved is True
    if cond.type == "clearance_covers":
        return _clearance_covers(cond, request, ctx, policy)
    raise ValueError(f"unknown condition type: {cond.type}")


def _time_condition_holds(cond, now):
    t = now.astimezone(cond.tz).time()        # the time of day in the rule's timezone
    if cond.start < cond.end:
        inside = cond.start <= t < cond.end   # start included, end NOT included
    else:
        inside = t >= cond.start or t < cond.end   # range passes midnight, e.g. 22:00-06:00
    if cond.type == "time_range":
        return inside
    return not inside


def _clearance_covers(cond, request, ctx, policy):
    """Is the level of the holder high enough for the data?"""
    holder_levels = {
        "subject": ctx.level,
        "recipient": request.recipient_level,
        "destination": request.destination_level,
    }
    holder_level = holder_levels[cond.holder]
    if holder_level is None:
        raise ValueError(f"the request has no {cond.holder} level")

    if cond.data == "resource":
        classification = request.classification
        if classification is None:
            raise ValueError("the resource has no classification")
    else:
        classification = ctx.session_taint
        if classification is None:     # nothing sensitive was seen in this session yet
            return True

    needed_level = policy.classifications[classification.strip().lower()]
    return level_rank(policy, holder_level) >= level_rank(policy, needed_level)
