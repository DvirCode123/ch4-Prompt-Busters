"""Usage: python -m compiler policies/avl.policy [--org FILE] [--out DIR]"""
import argparse
import json
import os
import sys

from .diagnostics import CompilationError
from .pipeline import compile_policy
from .semantic import Organization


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
    except CompilationError as e:
        print(e, file=sys.stderr)
        print("Compilation failed. No output was written.", file=sys.stderr)
        return 1

    for w in result.warnings:
        print(w, file=sys.stderr)

    # Write both files next to their final place, then rename, so the runtime
    # never sees a half-written policy.
    os.makedirs(opts.out, exist_ok=True)
    outputs = {"policy.json": result.policy, "trace.json": result.trace}
    for name, data in outputs.items():
        with open(os.path.join(opts.out, name + ".tmp"), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
    for name in outputs:
        os.replace(os.path.join(opts.out, name + ".tmp"), os.path.join(opts.out, name))

    print(f"Compiled {len(result.trace)} policies into {len(result.policy['rules'])} rules "
          f"({len(result.warnings)} warnings) -> {opts.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
