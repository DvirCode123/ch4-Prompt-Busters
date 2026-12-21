"""Usage: python -m compiler policies/avl.policy [--org FILE] [--out DIR]"""
import argparse
import json
import os
import sys

from .diagnostics import CompilationError
from .pipeline import compile_policy
from .semantic import ConfigError, Organization


def main() -> int:
    args = argparse.ArgumentParser(prog="compiler", description="AVL policy compiler")
    args.add_argument("source")
    args.add_argument("--org", default="config/organization.json")
    args.add_argument("--out", default="compiled")
    opts = args.parse_args()

    with open(opts.source, encoding="utf-8") as f:
        source = f.read()
    try:
        result = compile_policy(source, Organization.load(opts.org))
    except ConfigError as e:
        print(f"Invalid organization file {opts.org}:\n{e}", file=sys.stderr)
        return 1
    except CompilationError as e:
        print(e, file=sys.stderr)
        print("Compilation failed. No output was written.", file=sys.stderr)
        return 1

    for w in result.warnings:
        print(w, file=sys.stderr)

    # Write next to the final place, then rename, so the runtime never sees a
    # half-written file. The four renames are not one atomic step, so policy.json
    # goes last: if we are interrupted, the runtime still has the old policy.
    os.makedirs(opts.out, exist_ok=True)
    outputs = {
        "trace.json": json.dumps(result.trace, indent=2),
        "tests.json": json.dumps(result.tests, indent=2),
        "permissions.txt": "\n".join(result.permissions),
        "policy.json": json.dumps(result.policy, indent=2),
    }
    for name, text in outputs.items():
        with open(os.path.join(opts.out, name + ".tmp"), "w", encoding="utf-8") as f:
            f.write(text + "\n")
    for name in outputs:
        os.replace(os.path.join(opts.out, name + ".tmp"), os.path.join(opts.out, name))

    print("Effective permissions:")
    for line in result.permissions:
        print("  " + line)
    print(f"Compiled {len(result.trace)} policies into {len(result.policy['rules'])} rules, "
          f"{len(result.tests)} test cases ({len(result.warnings)} warnings) -> {opts.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
