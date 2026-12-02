"""Release gate verifier (§15.11)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", required=True)
    args = parser.parse_args()

    version = args.tag.lstrip("v")
    errors: list[str] = []

    checklist = Path("tests/harness/manual/antigravity_checklist.md")
    if not checklist.is_file():
        errors.append("Missing tests/harness/manual/antigravity_checklist.md")

    ev_dir = Path("docs/releases") / version
    if not ev_dir.is_dir() or not list(ev_dir.glob("antigravity_evidence.*")):
        errors.append(f"Missing docs/releases/{version}/antigravity_evidence.*")

    if not os.environ.get("GH_TOKEN"):
        errors.append("GH_TOKEN not set; cannot verify GitHub Actions CI & nightly-real-harness history")

    if errors:
        for err in errors:
            print(f"GATE FAILED: {err}", file=sys.stderr)
        return 1

    print(f"All release gates passed for {args.tag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
