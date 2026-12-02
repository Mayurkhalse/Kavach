"""Severity derivation math (§10.10)."""

from __future__ import annotations

from typing import Any

from kavach.core.models import Exploitability, Severity

_LEVELS: list[Severity] = ["info", "low", "medium", "high", "critical"]


def compute_severity(
    base: Severity,
    *,
    severity_max: Severity = "critical",
    exploitability: Exploitability = "plausible",
    is_public_candidate: bool = False,
    is_reachable: bool = True,
    touches_sensitive_data: bool = False,
) -> tuple[Severity, dict[str, Any]]:
    """Derive final severity and return (severity, derivation_dict)."""
    idx = _LEVELS.index(base)
    max_idx = _LEVELS.index(severity_max)

    reach_delta = 0
    if is_public_candidate and is_reachable:
        reach_delta = 1
    elif not is_reachable:
        reach_delta = -1

    exp_delta = -1 if exploitability == "theoretical" else 0
    sens_delta = 1 if touches_sensitive_data else 0

    raw_idx = idx + reach_delta + exp_delta + sens_delta
    clamped = max(0, min(len(_LEVELS) - 1, raw_idx))
    final_idx = min(clamped, max_idx)
    final_sev = _LEVELS[final_idx]

    derivation = {
        "base": base,
        "reachability_delta": reach_delta,
        "exploitability_delta": exp_delta,
        "sensitivity_delta": sens_delta,
        "max_cap": severity_max,
        "final": final_sev,
    }
    return final_sev, derivation
