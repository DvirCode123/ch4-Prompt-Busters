"""Admin commands. This is the TRUSTED side (login system, approval system, audit viewer).
It is run by people, never by the agent.

  python -m enforcer.admin login gru                      prints a signed token (valid 60 minutes)
  python -m enforcer.admin login gru --minutes 480
  python -m enforcer.admin revoke --token <token>         kills one token
  python -m enforcer.admin revoke --employee gru          kills every token gru has now
  python -m enforcer.admin approve --approver edith --requester gru --tool open_armory --arg armory_id=armory-1
      (several --arg are fine; or --args '{"armory_id": "armory-1"}' as JSON, which is awkward in PowerShell)
  python -m enforcer.admin audit --tail 20                what was decided, and why
  python -m enforcer.admin outbox                         what the tools REALLY did in the (fake) outside world
"""
import argparse
import json
import os
import sys

from .seed import ensure_demo_db
from .server import build_clock_from_env
from .tokens import check_token, issue_token, load_secret


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    login = sub.add_parser("login", help="start a session for an employee and print its token")
    login.add_argument("employee")
    login.add_argument("--minutes", type=int, default=60)
    revoke = sub.add_parser("revoke", help="cancel tokens")
    revoke.add_argument("--token")
    revoke.add_argument("--employee")
    approve = sub.add_parser("approve", help="record a human approval")
    approve.add_argument("--approver", required=True)
    approve.add_argument("--requester", required=True)
    approve.add_argument("--tool", required=True)
    approve.add_argument("--args", help="the exact arguments of the call, as JSON")
    approve.add_argument("--arg", action="append", default=[], help="one argument, name=value (repeat for more)")
    audit = sub.add_parser("audit", help="show the last audit lines")
    audit.add_argument("--tail", type=int, default=20)
    sub.add_parser("outbox", help="show what the tools really did")
    args = parser.parse_args()

    data_dir = os.environ.get("AVL_DATA_DIR", "./data")
    os.makedirs(data_dir, exist_ok=True)
    db = ensure_demo_db(os.path.join(data_dir, "avl.db"))

    if args.command == "login":
        if db.employee(args.employee) is None:
            raise SystemExit("unknown employee")
        token = issue_token(load_secret(data_dir), args.employee, build_clock_from_env().now(), args.minutes * 60)
        print(token)
        print(f"(valid for {args.minutes} minutes)", file=sys.stderr)
    elif args.command == "revoke":
        if bool(args.token) == bool(args.employee):
            raise SystemExit("give exactly one of --token or --employee")
        if args.token:
            claims, problem = check_token(load_secret(data_dir), args.token, build_clock_from_env().now())
            if claims is None and problem not in ("token expired", "token not valid yet"):
                raise SystemExit("that is not a token we issued: " + problem)
            jti = claims["jti"] if claims else json.loads(_payload(args.token))["jti"]
            db.revoke_token(jti)
        else:
            if db.employee(args.employee) is None:
                raise SystemExit("unknown employee")
            db.revoke_employee(args.employee, build_clock_from_env().now().timestamp())
        print("revoked")
    elif args.command == "approve":
        for person in (args.approver, args.requester):
            if db.employee(person) is None:
                raise SystemExit(f"unknown employee: {person}")
        # the approval must be timed with the SAME clock the enforcer uses
        call_args = json.loads(args.args) if args.args else {}
        for item in args.arg:
            name, found, value = item.partition("=")
            if not found:
                raise SystemExit(f"--arg looks like name=value, not: {item}")
            call_args[name] = value
        if not call_args:
            raise SystemExit("give the exact arguments with --arg name=value (or --args JSON)")
        db.add_approval(args.approver, args.requester, args.tool.strip().lower(), call_args,
                        build_clock_from_env().now().timestamp())
        print("approval recorded")
    elif args.command == "outbox":
        rows = db.outbox()
        for row in rows:
            print(json.dumps({"employee": row["employee_id"], "tool": row["tool"], "detail": json.loads(row["detail"])},
                             ensure_ascii=False))
        if not rows:
            print("nothing was sent, submitted or opened")
    elif args.command == "audit":
        path = os.path.join(data_dir, "audit.jsonl")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as file:
                for line in file.readlines()[-args.tail:]:
                    print(line.rstrip())


def _payload(token):
    """The readable part of a token (only used after the signature was already found to be genuine)."""
    from .tokens import _unb64
    return _unb64(token.split(".")[0])


if __name__ == "__main__":
    main()
