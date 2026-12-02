"""Compare benchmark results against stored baseline (§15.12)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--max-regression", type=float, default=0.25)
    args = parser.parse_args()

    base = json.loads(args.baseline.read_text(encoding="utf-8"))
    res = json.loads(args.result.read_text(encoding="utf-8"))

    base_cold = float(base["cold_scan_ms"])
    res_cold = float(res["cold_scan_ms"])
    limit = base_cold * (1.0 + args.max_regression)

    print(f"Cold scan: {res_cold} ms (baseline: {base_cold} ms, max allowed: {limit:.1f} ms)")
    if res_cold > limit:
        print("PERFORMANCE REGRESSION DETECTED", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
