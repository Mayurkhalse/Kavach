"""Graph query helpers: neighbors, trace, impact, endpoint_card, and view subgraphs."""

from __future__ import annotations

from collections import deque
from typing import Any

from kavach.core.models import Edge, EdgeKind, Node, NodeKind
from kavach.graph.store import GraphStore


def graph_summary(store: GraphStore) -> dict[str, Any]:
    counts = store.counts_summary()
    return {
        "scan_id": store.get_meta("scan_id", "unknown"),
        "nodes": counts["nodes"],
        "edges": counts["edges"],
        "unresolved": counts["unresolved"],
    }


def neighbors(
    store: GraphStore,
    node_id: str,
    *,
    direction: str = "both",
    edge_kinds: list[str] | None = None,
    depth: int = 1,
    min_confidence: float = 0.0,
) -> dict[str, Any]:
    """BFS up to `depth` returning nodes and edges."""
    start = store.get_node(node_id)
    if start is None:
        return {"nodes": [], "edges": []}

    visited_nodes: dict[str, Node] = {start.id: start}
    collected_edges: dict[str, Edge] = {}
    queue: deque[tuple[str, int]] = deque([(start.id, 0)])

    while queue:
        cur_id, d = queue.popleft()
        if d >= depth:
            continue
        adj_edges: list[Edge] = []
        if direction in ("out", "both"):
            adj_edges.extend(store.get_edges_from(cur_id, min_confidence=min_confidence))
        if direction in ("in", "both"):
            adj_edges.extend(store.get_edges_to(cur_id, min_confidence=min_confidence))

        for e in adj_edges:
            if edge_kinds and e.kind.value not in edge_kinds:
                continue
            collected_edges[e.id] = e
            other_id = e.dst if e.src == cur_id else e.src
            if other_id not in visited_nodes:
                other = store.get_node(other_id)
                if other is not None:
                    visited_nodes[other_id] = other
                    queue.append((other_id, d + 1))

    return {
        "nodes": [n.model_dump() for n in visited_nodes.values()],
        "edges": [e.model_dump() for e in collected_edges.values()],
    }


def trace_paths(
    store: GraphStore,
    from_id: str,
    *,
    to_kind: str | None = None,
    to_id: str | None = None,
    max_depth: int = 8,
    min_confidence: float = 0.0,
) -> list[list[dict[str, Any]]]:
    """Find directed paths from `from_id` to `to_id` or any node of `to_kind`."""
    start = store.get_node(from_id)
    if start is None:
        return []

    paths: list[list[dict[str, Any]]] = []
    # BFS of paths: [(node_id, path_steps)]
    queue: deque[tuple[str, list[dict[str, Any]]]] = deque(
        [(start.id, [{"node": start.model_dump(), "edge": None}])]
    )

    while queue:
        cur_id, path = queue.popleft()
        if len(path) - 1 >= max_depth:
            continue
        for e in store.get_edges_from(cur_id, min_confidence=min_confidence):
            if any(step["node"]["id"] == e.dst for step in path):
                continue
            nxt = store.get_node(e.dst)
            if nxt is None:
                continue
            new_path = path + [{"node": nxt.model_dump(), "edge": e.model_dump()}]
            matched = (to_id and nxt.id == to_id) or (to_kind and nxt.kind.value == to_kind)
            if matched:
                paths.append(new_path)
            elif not to_id and not to_kind:
                # If neither target specified, collect leaf paths
                if not store.get_edges_from(nxt.id, min_confidence=min_confidence):
                    paths.append(new_path)
                else:
                    queue.append((nxt.id, new_path))
            else:
                queue.append((nxt.id, new_path))
    return paths


def impact(store: GraphStore, node_id: str, *, depth: int = 5) -> dict[str, Any]:
    """Reverse reachability from `node_id` grouped by node kind."""
    sub = neighbors(store, node_id, direction="in", depth=depth)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for n in sub["nodes"]:
        if n["id"] == node_id:
            continue
        grouped.setdefault(n["kind"], []).append(n)
    return {"target": node_id, "impacted_by_kind": grouped, "total": sum(len(v) for v in grouped.values())}


def endpoint_card(store: GraphStore, method: str, path: str) -> dict[str, Any] | None:
    """Return full details for an Endpoint: middleware chain, handler, data access, callers."""
    ep_id = f"endpoint:{method.upper()}:{path}"
    ep = store.get_node(ep_id)
    if ep is None:
        # Try fuzzy search on Endpoint nodes
        cands = [
            n
            for n in store.get_all_nodes(NodeKind.ENDPOINT)
            if n.attrs.get("method", "").upper() == method.upper()
            and (n.attrs.get("path") == path or n.attrs.get("raw_path") == path)
        ]
        if not cands:
            return None
        ep = cands[0]

    out_edges = store.get_edges_from(ep.id)
    in_edges = store.get_edges_to(ep.id)

    middleware = []
    handlers = []
    data_access = []

    for e in out_edges:
        if e.kind == EdgeKind.GUARDED_BY:
            mw = store.get_node(e.dst)
            if mw:
                middleware.append({"id": mw.id, "name": mw.name, "category": mw.attrs.get("category"), "order": e.attrs.get("order", 0)})
        elif e.kind == EdgeKind.HANDLED_BY:
            h = store.get_node(e.dst)
            if h:
                handlers.append(h.model_dump())
                for de in store.get_edges_from(h.id):
                    if de.kind in (EdgeKind.READS, EdgeKind.WRITES):
                        dn = store.get_node(de.dst)
                        if dn:
                            data_access.append({"op": de.kind.value, "target": dn.model_dump(), "raw_sql": de.attrs.get("raw_sql", False)})

    middleware.sort(key=lambda m: m["order"])
    callers = []
    for e in in_edges:
        if e.kind == EdgeKind.INVOKES:
            c = store.get_node(e.src)
            if c:
                callers.append({"node": c.model_dump(), "confidence": e.confidence})

    return {
        "endpoint": ep.model_dump(),
        "middleware": middleware,
        "handlers": handlers,
        "data_access": data_access,
        "callers": callers,
    }


def view_subgraph(
    store: GraphStore,
    view: str = "overview",
    *,
    focus: str | None = None,
    min_confidence: float = 0.0,
) -> tuple[list[Node], list[Edge]]:
    """Return (nodes, edges) for a named view."""
    all_nodes = store.get_all_nodes()
    all_edges = store.get_all_edges(min_confidence=min_confidence)

    if view == "ui-api":
        allowed_kinds = {NodeKind.COMPONENT, NodeKind.HOOK, NodeKind.API_CLIENT, NodeKind.API_CALL, NodeKind.ENDPOINT}
        nodes = [n for n in all_nodes if n.kind in allowed_kinds]
        node_ids = {n.id for n in nodes}
        edges = [e for e in all_edges if e.src in node_ids and e.dst in node_ids]
        return nodes, edges

    if view in ("request-path", "endpoint") and focus:
        sub = neighbors(store, focus, direction="both", depth=5, min_confidence=min_confidence)
        nodes = [Node.model_validate(n) for n in sub["nodes"]]
        edges = [Edge.model_validate(e) for e in sub["edges"]]
        return nodes, edges

    if view == "impact" and focus:
        sub = neighbors(store, focus, direction="in", depth=5, min_confidence=min_confidence)
        nodes = [Node.model_validate(n) for n in sub["nodes"]]
        edges = [Edge.model_validate(e) for e in sub["edges"]]
        return nodes, edges

    # Default: overview (exclude File and Package nodes to keep map focused on architecture)
    nodes = [n for n in all_nodes if n.kind not in (NodeKind.FILE, NodeKind.PACKAGE)]
    node_ids = {n.id for n in nodes}
    edges = [e for e in all_edges if e.src in node_ids and e.dst in node_ids]
    return nodes, edges
