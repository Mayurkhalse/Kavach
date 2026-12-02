"""Cross-platform smoke installer for built wheels (venv and pipx modes)."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import venv
from pathlib import Path


def _find_wheel(dist_dir: Path) -> Path:
    wheels = sorted(dist_dir.glob("*.whl"))
    if not wheels:
        raise FileNotFoundError(f"No .whl file found in {dist_dir}")
    return wheels[-1]


def _venv_exe(venv_dir: Path, name: str) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / f"{name}.exe"
    return venv_dir / "bin" / name


def run_venv_smoke(wheel: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="kavach-smoke-") as tmp:
        vdir = Path(tmp) / "venv"
        venv.create(vdir, with_pip=True)
        py = _venv_exe(vdir, "python")
        subprocess.run([str(py), "-m", "pip", "install", "--quiet", str(wheel)], check=True)
        kavach_bin = _venv_exe(vdir, "kavach")
        subprocess.run([str(kavach_bin), "--json", "doctor"], check=True)


def run_pipx_smoke(wheel: Path) -> None:
    if shutil.which("pipx") is None:
        raise RuntimeError("pipx is not installed on PATH")
    subprocess.run(["pipx", "install", "--force", str(wheel)], check=True)
    subprocess.run(["kavach", "--json", "doctor"], check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["venv", "pipx"], required=True)
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    args = parser.parse_args()

    wheel = _find_wheel(args.dist)
    if args.mode == "venv":
        run_venv_smoke(wheel)
    else:
        run_pipx_smoke(wheel)
    print(f"Smoke install ({args.mode}) passed for {wheel.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
