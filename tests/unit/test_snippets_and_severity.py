"""Unit tests for snippet hashing, secret masking, severity math, and OpenCRE catalog lint."""

from __future__ import annotations

from pathlib import Path

from kavach.audit.catalog_loader import lint_catalog, load_catalog
from kavach.audit.severity import compute_severity
from kavach.parsing.snippets import extract_snippet, mask_secrets, snippet_hash
from kavach.standards.store import StandardsStore


def test_snippet_hash_whitespace_invariant() -> None:
    a = "def foo():\n    return   1\n"
    b = "def foo(): return 1"
    assert snippet_hash(a) == snippet_hash(b)


def test_secret_masking() -> None:
    raw = 'API_SECRET = "sk_live_1234567890abcdef1234"'
    masked = mask_secrets(raw)
    assert "sk_live_" not in masked
    assert "***MASKED_SECRET***" in masked


def test_extract_snippet_bounds(tmp_path: Path) -> None:
    f = tmp_path / "sample.py"
    f.write_text("line1\nline2\nline3\n", encoding="utf-8")
    sha, snip = extract_snippet(f, 2, 3)
    assert snip == "line2\nline3"
    assert sha == snippet_hash("line2\nline3")


def test_severity_derivation() -> None:
    sev, deriv = compute_severity(
        "high",
        severity_max="critical",
        exploitability="demonstrable_in_code",
        is_public_candidate=True,
        is_reachable=True,
        touches_sensitive_data=True,
    )
    assert sev == "critical"
    assert deriv["reachability_delta"] == 1
    assert deriv["sensitivity_delta"] == 1


def test_catalog_lint_passes_against_bundled_opencre() -> None:
    std = StandardsStore.load()
    checks = load_catalog()
    assert len(checks) >= 15
    errors = lint_catalog(checks, std)
    assert errors == []
