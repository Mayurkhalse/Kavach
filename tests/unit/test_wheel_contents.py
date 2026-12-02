"""Wheel content audit: ensures no .env, tokens, or secret fixtures ship in built wheels."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

_FORBIDDEN_PATTERNS = (".env", "sk_live_", "ghp_", "AKIA", "vuln_mini")


def test_wheel_contents_clean() -> None:
    dist_dir = Path("dist")
    wheels = sorted(dist_dir.glob("*.whl"))
    if not wheels:
        pytest.skip("No built wheel in dist/; run `python -m build` or `uv build` first")

    whl = wheels[-1]
    with zipfile.ZipFile(whl) as zf:
        names = zf.namelist()
        assert any(n.startswith("kavach/") for n in names)
        for name in names:
            low = name.lower()
            assert not low.endswith(".env"), f"Forbidden .env in wheel: {name}"
            assert "vuln_mini" not in low, f"Test fixture leaked into wheel: {name}"
            if name.endswith((".py", ".yaml", ".json", ".toml")) and not name.endswith("parsing/snippets.py"):
                content = zf.read(name).decode("utf-8", errors="replace")
                for pat in ("sk_live_", "ghp_", "AKIA"):
                    assert pat not in content, f"Secret pattern {pat} found in {name}"
