"""Command-line interface for the AVL Policy Compiler."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile

from pathlib import Path

from .translation import (
    TranslationError,
    compile_english,
    write_candidate,
)

from . import (
    Compiled,
    CompilationError,
    ConfigError,
    Organization,
    compile_policy,
)


def write_artifacts(
    result: Compiled,
    output_dir: Path,
) -> None:
    """Write compilation artifacts.

    Each file is replaced atomically.
    policy.json is published last.

    The complete set of artifacts is not an atomic transaction.
    """

    output_dir.mkdir(parents=True, exist_ok=True)

    outputs = {
        "trace.json": json.dumps(result.trace, indent=2),
        "tests.json": json.dumps(result.tests, indent=2),
        "permissions.txt": "\n".join(result.permissions),
        "policy.json": json.dumps(result.policy, indent=2),
    }

    temporary_files: dict[str, Path] = {}

    try:
        # Prepare all artifacts before publishing any of them.
        for name, content in outputs.items():
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=output_dir,
                prefix=f".{name}.",
                suffix=".tmp",
                delete=False,
            ) as file:
                temporary_files[name] = Path(file.name)
                file.write(content + "\n")

        # Publish artifacts, with policy.json last.
        for name, temporary_path in temporary_files.items():
            os.replace(
                temporary_path,
                output_dir / name,
            )

    finally:
        # Remove temporary files that were not published.
        for temporary_path in temporary_files.values():
            temporary_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="compiler",
        description="AVL Policy Compiler",
    )

    parser.add_argument(
        "source",
        type=Path,
        help="Path to the policy source file",
    )

    parser.add_argument(
        "--org",
        type=Path,
        default=Path("config/organization.json"),
        help="Path to the organization configuration",
    )

    parser.add_argument(
        "--input-format",
        choices=["dsl", "english"],
        default="dsl",
        help="Policy source format (default: dsl)",
    )

    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output directory for compilation artifacts",
    )

    args = parser.parse_args()

    if args.out is None:
        args.out = (
            Path("candidates")
            if args.input_format == "english"
            else Path("compiled")
        )

    # Load and compile the policy.
    candidate_dsl = None

    try:
        source = args.source.read_text(encoding="utf-8")
        organization = Organization.load(args.org)

        if args.input_format == "english":
            translated = compile_english(
                source,
                organization,
            )

            candidate_dsl = translated.dsl
            result = translated.compiled

        else:
            result = compile_policy(
                source,
                organization,
            )

    except ConfigError as error:
        print(
            f"Invalid organization configuration:\n{error}",
            file=sys.stderr,
        )
        return 1

    except CompilationError as error:
        print(error, file=sys.stderr)
        print(
            "Compilation failed. No output was written.",
            file=sys.stderr,
        )
        return 1

    except TranslationError as error:
        print(
            f"Translation failed: {error}",
            file=sys.stderr,
        )
        return 1

    except ValueError as error:
        print(
            f"Invalid input: {error}",
            file=sys.stderr,
        )
        return 1

    except (OSError, UnicodeError) as error:
        print(
            f"Failed to read input: {error}",
            file=sys.stderr,
        )
        return 1

    # Display static analysis warnings.
    for warning in result.warnings:
        print(warning, file=sys.stderr)

    # Publish the compiled artifacts.
    try:
        if candidate_dsl is not None:
            args.out.mkdir(parents=True, exist_ok=True)

            args.out = Path(
                tempfile.mkdtemp(
                    prefix="candidate-",
                    dir=args.out,
                )
            )

            write_candidate(
                candidate_dsl,
                args.out / "translated.policy",
            )

        write_artifacts(result, args.out)

    except OSError as error:
        print(
            f"Failed to write compilation artifacts: {error}",
            file=sys.stderr,
        )
        return 1

    # Display effective permissions.
    print("Effective permissions:")

    for permission in result.permissions:
        print(f"  {permission}")

    print(
        f"Compiled {len(result.trace)} policies into "
        f"{len(result.policy['rules'])} rules, "
        f"{len(result.tests)} test cases "
        f"({len(result.warnings)} warnings) "
        f"-> {args.out}/"
    )

    if candidate_dsl is not None:
        print(
            "\nCandidate policy generated successfully."
        )
        print(
            "Review translated.policy and permissions.txt "
            "before deployment."
        )
        print(
            "The candidate was not automatically deployed."
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())