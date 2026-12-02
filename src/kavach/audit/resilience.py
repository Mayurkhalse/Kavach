"""Resilience posture matrix (§10.6)."""

from __future__ import annotations

from typing import Any

from kavach.core.models import EdgeKind, NodeKind
from kavach.graph.store import GraphStore


def build_resilience_matrix(store: GraphStore) -> list[dict[str, Any]]:
    """Compute per-attack-class posture indicators from the graph and facts."""
    endpoints = store.get_all_nodes(NodeKind.ENDPOINT)
    facts = store.get_all_facts()

    has_rate_limit = any(
        e.attrs.get("category") == "rate_limit"
        for ep in endpoints
        for e in store.get_edges_from(ep.id, kind=EdgeKind.GUARDED_BY.value)
    )
    outbound = [f for f in facts if f.kind == "ext.outbound_call"]
    all_outbound_have_timeout = bool(outbound) and all(f.data.get("has_timeout") for f in outbound)

    return [
        {
            "attack_class": "Request flooding / L7 DDoS",
            "posture": "PARTIAL" if has_rate_limit else "INDICATORS_MISSING",
            "source_indicators": "Rate limit middleware detected" if has_rate_limit else "No rate limiting middleware detected",
            "runtime_not_assessed": "CDN/WAF behaviour, real capacity, L3/L4 mitigation",
        },
        {
            "attack_class": "Resource exhaustion",
            "posture": "PARTIAL" if all_outbound_have_timeout else "INDICATORS_MISSING",
            "source_indicators": "Outbound timeouts present" if all_outbound_have_timeout else "Unbounded list endpoints or missing timeouts",
            "runtime_not_assessed": "Container CPU/memory saturation thresholds",
        },
        {
            "attack_class": "Brute force / credential stuffing",
            "posture": "PARTIAL" if has_rate_limit else "INDICATORS_MISSING",
            "source_indicators": "Rate limiting present" if has_rate_limit else "No login rate limit or lockout detected",
            "runtime_not_assessed": "Real traffic patterns and gateway throttling",
        },
        {
            "attack_class": "Cascading failure",
            "posture": "INDICATORS_PRESENT" if all_outbound_have_timeout else ("NOT_ASSESSED" if not outbound else "INDICATORS_MISSING"),
            "source_indicators": f"{len(outbound)} outbound HTTP call(s) inspected",
            "runtime_not_assessed": "Dependency outage behaviour",
        },
    ]
