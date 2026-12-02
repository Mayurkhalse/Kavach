"""Middleware categorisation rules and heuristic classifier."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

import yaml


@lru_cache(maxsize=1)
def _load_categories() -> dict[str, list[str]]:
    raw = resources.files("kavach.resolvers").joinpath("middleware_categories.yaml").read_text(
        encoding="utf-8"
    )
    data = yaml.safe_load(raw) or {}
    return {str(k): [str(x).lower() for x in v] for k, v in data.items()}


def categorise_middleware(name: str) -> tuple[str, float]:
    """Return (category, confidence) for a middleware/dependency identifier."""
    low = name.lower().strip()
    cats = _load_categories()

    # Exact or substring rule match
    for category, patterns in cats.items():
        for pat in patterns:
            if low == pat or pat in low:
                return category, 0.90

    # Heuristic fallback
    if any(k in low for k in ("auth", "jwt", "token", "session", "login", "bearer")):
        return "authn", 0.70
    if any(k in low for k in ("role", "admin", "perm", "acl", "rbac", "guard")):
        return "authz", 0.70
    if any(k in low for k in ("rate", "limit", "throttle")):
        return "rate_limit", 0.70
    if any(k in low for k in ("valid", "schema", "sanitize")):
        return "validation", 0.70
    if "cors" in low:
        return "cors", 0.75
    if "csrf" in low:
        return "csrf", 0.75
    return "other", 0.50
