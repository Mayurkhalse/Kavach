"""Fetch/verify pinned benchmark repository (§15.12)."""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path


def main() -> int:
    bench_toml = Path("bench/BENCH.toml")
    if not bench_toml.is_file():
        print("Missing bench/BENCH.toml", file=sys.stderr)
        return 1
    cfg = tomllib.loads(bench_toml.read_text(encoding="utf-8"))
    fixture = Path(cfg["benchmark"]["fixture"])
    if not fixture.is_dir():
        print(f"Benchmark fixture directory not found: {fixture}", file=sys.stderr)
        return 1
    print(f"Benchmark target ready: {fixture}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
