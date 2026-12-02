"""JSON graph export renderer (§8.5)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from kavach import __schema_version__
from kavach.core.models import Edge, Node
from kavach.graph.store import GraphStore


def render_json(
    store: GraphStore,
    nodes: list[Node],
    edges: list[Edge],
    *,
    repo_name: str = "repo",
) -> str:
    payload: dict[str, Any] = {
        "schema_version": __schema_version__,
        "scan_id": store.get_meta("scan_id", ""),
        "repo": repo_name,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "nodes": [n.model_dump() for n in nodes],
        "edges": [e.model_dump() for e in edges],
        "unresolved": [u.model_dump() for u in store.get_unresolved(limit=500)],
        "stats": store.counts_summary(),
    }
    return json.dumps(payload, indent=2)
