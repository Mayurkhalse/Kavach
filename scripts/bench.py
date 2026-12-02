"""Cold scan and incremental scan benchmark runner (§15.12)."""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import sys
import tempfile
import tomllib
from pathlib import Path

from kavach.core.config import load_config
from kavach.core.scanner import run_scan


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=Path("bench-result.json"))
    args = parser.parse_args()

    cfg_data = tomllib.loads(Path("bench/BENCH.toml").read_text(encoding="utf-8"))
    fixture = Path(cfg_data["benchmark"]["fixture"])
    runs = int(cfg_data["benchmark"].get("runs", 3))

    cold_times: list[float] = []
    inc_times: list[float] = []

    for _ in range(runs):
        with tempfile.TemporaryDirectory(prefix="kavach-bench-") as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(fixture, repo)
            kcfg = load_config(repo)
            cold = run_scan(repo, kcfg, incremental=False)
            inc = run_scan(repo, kcfg, incremental=True)
            cold_times.append(float(cold.duration_ms))
            inc_times.append(float(inc.duration_ms))

    result = {
        "cold_scan_ms": round(statistics.median(cold_times), 2),
        "incremental_scan_ms": round(statistics.median(inc_times), 2),
        "runs": runs,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
