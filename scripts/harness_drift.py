"""Weekly harness drift checker (§15.10)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

_NPM_PACKAGES = {
    "claude-code": "@anthropic-ai/claude-code",
    "codex": "@openai/codex",
}


def cmd_install(harness: str, state_file: Path) -> int:
    pkg = _NPM_PACKAGES.get(harness)
    detected = "not_checkable"
    if pkg and shutil.which("npm"):
        res = subprocess.run(
            ["npm", "view", pkg, "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            detected = res.stdout.strip()
    state_file.write_text(json.dumps({"harness": harness, "detected_version": detected}), encoding="utf-8")
    print(f"[{harness}] detected version: {detected}")
    return 0


def cmd_compare(harness: str, compat_path: Path, state_file: Path, out_path: Path) -> int:
    compat = tomllib.loads(compat_path.read_text(encoding="utf-8"))
    entry = compat.get(harness, {})
    tested = entry.get("tested_version", "FILL_ME")
    strict = bool(entry.get("strict", False))

    detected = "version not checkable"
    if state_file.is_file():
        detected = json.loads(state_file.read_text(encoding="utf-8")).get("detected_version", detected)

    mismatch = strict and tested != "FILL_ME" and detected not in ("version not checkable", "not_checkable", tested)
    report = "\n".join([
        f"## Harness Drift Report: `{harness}`",
        "",
        f"- **Tested version (`HARNESS_COMPAT.toml`):** `{tested}`",
        f"- **Detected version:** `{detected}`",
        f"- **Strict:** `{strict}`",
        f"- **Status:** {'DRIFT DETECTED' if mismatch else 'OK / Advisory'}",
    ])
    out_path.write_text(report + "\n", encoding="utf-8")
    print(report)
    return 1 if mismatch else 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_inst = sub.add_parser("install")
    p_inst.add_argument("--harness", required=True)
    p_inst.add_argument("--state", type=Path, default=Path(".drift_state.json"))

    p_cmp = sub.add_parser("compare")
    p_cmp.add_argument("--harness", required=True)
    p_cmp.add_argument("--compat", type=Path, default=Path("HARNESS_COMPAT.toml"))
    p_cmp.add_argument("--state", type=Path, default=Path(".drift_state.json"))
    p_cmp.add_argument("--out", type=Path, default=Path("drift.md"))

    args = parser.parse_args()
    if args.cmd == "install":
        return cmd_install(args.harness, args.state)
    return cmd_compare(args.harness, args.compat, args.state, args.out)


if __name__ == "__main__":
    sys.exit(main())
