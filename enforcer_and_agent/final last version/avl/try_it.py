"""Try the policy engine by hand.

  python try_it.py --all
  python try_it.py --levels
  python try_it.py --role minion --time 22:00
  python try_it.py --role minion --level worker --time 12:00 --policy policies/example_with_levels.json
  python try_it.py --ntp          (external clock, falls back to the computer clock)

Without --time it uses the real clock.
"""
import argparse
from datetime import datetime
from zoneinfo import ZoneInfo

from policy_engine import (
    AuthorizationRequest, ClockWithFallback, FixedClock, NtpClock, SystemClock,
    TrustedContext, authorize, load_policy,
)

IL = ZoneInfo("Asia/Jerusalem")


def make_clock(time_text, use_ntp=False):
    if time_text is not None:
        hour, minute = time_text.split(":")
        now = datetime.now(IL)
        return FixedClock(now.replace(hour=int(hour), minute=int(minute), second=0, microsecond=0))
    if use_ntp:
        return ClockWithFallback(NtpClock(), SystemClock())
    return SystemClock()


def check(policy, clock, role, action, resource, level="default"):
    request = AuthorizationRequest(action, resource)
    context = TrustedContext(role, clock.now(), level=level)
    return authorize(request, policy, context)


def show(title, decision):
    print(f"{title:<45} -> {decision.effect.value:<13} rule={decision.rule_id}  ({decision.reason})")


def run_all(policy):
    scenarios = [
        ("minion reads avl_database at 12:00", "12:00", "minion", "read", "avl_database"),
        ("minion reads avl_database at 07:59", "07:59", "minion", "read", "avl_database"),
        ("minion reads avl_database at 08:00", "08:00", "minion", "read", "avl_database"),
        ("minion reads avl_database at 17:59", "17:59", "minion", "read", "avl_database"),
        ("minion reads avl_database at 18:00", "18:00", "minion", "read", "avl_database"),
        ("minion reads avl_database at 22:00", "22:00", "minion", "read", "avl_database"),
        ("gru reads avl_database at 12:00", "12:00", "gru", "read", "avl_database"),
        ("minion writes avl_database at 12:00", "12:00", "minion", "write", "avl_database"),
        ("minion reads armory at 12:00", "12:00", "minion", "read", "armory"),
    ]
    for title, time_text, role, action, resource in scenarios:
        show(title, check(policy, make_clock(time_text), role, action, resource))


def run_levels():
    policy = load_policy("policies/example_with_levels.json")
    scenarios = [
        ("worker reads avl_database at 12:00", "12:00", "minion", "worker", "read", "avl_database"),
        ("worker reads avl_database at 22:00", "22:00", "minion", "worker", "read", "avl_database"),
        ("admin reads avl_database at 22:00", "22:00", "minion", "admin", "read", "avl_database"),
        ("default level reads avl_database at 12:00", "12:00", "minion", "default", "read", "avl_database"),
        ("default level reads public_docs at 22:00", "22:00", "minion", "default", "read", "public_docs"),
        ("worker reads public_docs at 12:00", "12:00", "minion", "worker", "read", "public_docs"),
        ("WORKER (capitals) reads avl_database 12:00", "12:00", "MINION", "WORKER", "READ", "AVL_database"),
    ]
    for title, time_text, role, level, action, resource in scenarios:
        show(title, check(policy, make_clock(time_text), role, action, resource, level))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", default="policies/example_policy.json")
    parser.add_argument("--role", default="minion")
    parser.add_argument("--level", default="default", help="admin / worker / default")
    parser.add_argument("--action", default="read")
    parser.add_argument("--resource", default="avl_database")
    parser.add_argument("--time", help="HH:MM, Jerusalem time (default: the real clock)")
    parser.add_argument("--ntp", action="store_true", help="external clock with fallback to the computer clock")
    parser.add_argument("--all", action="store_true", help="run a set of ready-made scenarios")
    parser.add_argument("--levels", action="store_true", help="run the scenarios of the levels example")
    args = parser.parse_args()

    policy = load_policy(args.policy)
    if args.all:
        run_all(policy)
    elif args.levels:
        run_levels()
    else:
        clock = make_clock(args.time, args.ntp)
        title = f"{args.role}/{args.level} {args.action} {args.resource} at {args.time or 'now'}"
        show(title, check(policy, clock, args.role, args.action, args.resource, args.level))
        if args.ntp and args.time is None:
            print("the time came from the", clock.source, "clock")


main()
