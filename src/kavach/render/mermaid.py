"""Mermaid flowchart renderer (§8.4)."""

from __future__ import annotations

from kavach.core.models import Edge, Node, NodeKind

_LAYER_MAP: dict[NodeKind, str] = {
    NodeKind.COMPONENT: "UI",
    NodeKind.HOOK: "UI",
    NodeKind.PAGE: "UI",
    NodeKind.API_CLIENT: "UI",
    NodeKind.API_CALL: "API",
    NodeKind.ENDPOINT: "API",
    NodeKind.HANDLER: "Backend",
    NodeKind.MIDDLEWARE: "Backend",
    NodeKind.SERVICE: "Backend",
    NodeKind.MODEL: "Data",
    NodeKind.DATA_STORE: "Data",
    NodeKind.QUEUE: "Async",
    NodeKind.JOB: "Async",
    NodeKind.EXTERNAL_SERVICE: "External",
    NodeKind.ENV_VAR: "Config",
    NodeKind.INFRA_UNIT: "Infra",
    NodeKind.PACKAGE: "Packages",
    NodeKind.FILE: "Files",
}


def _safe_id(raw_id: str) -> str:
    return "n_" + "".join(c if c.isalnum() else "_" for c in raw_id)


def _safe_label(text: str) -> str:
    return text.replace('"', "'").replace("[", "(").replace("]", ")")


def render_mermaid(
    nodes: list[Node],
    edges: list[Edge],
    *,
    max_nodes: int = 150,
    min_confidence: float = 0.0,
) -> str:
    shown_nodes = nodes[:max_nodes]
    shown_ids = {n.id for n in shown_nodes}

    by_layer: dict[str, list[Node]] = {}
    for n in shown_nodes:
        layer = _LAYER_MAP.get(n.kind, "Other")
        by_layer.setdefault(layer, []).append(n)

    lines: list[str] = ["flowchart LR"]
    for layer, lnodes in by_layer.items():
        lines.append(f"  subgraph {layer}")
        for n in lnodes:
            sid = _safe_id(n.id)
            lbl = _safe_label(n.name)
            if n.kind == NodeKind.MIDDLEWARE:
                lines.append(f'    {sid}[["{lbl}"]]')
            elif n.kind in (NodeKind.DATA_STORE, NodeKind.MODEL):
                lines.append(f'    {sid}[("{lbl}")]')
            else:
                lines.append(f'    {sid}["{lbl}"]')
        lines.append("  end")

    for e in edges:
        if e.confidence < min_confidence:
            continue
        if e.src not in shown_ids or e.dst not in shown_ids:
            continue
        s_id = _safe_id(e.src)
        d_id = _safe_id(e.dst)
        lbl = f"{e.kind.value} {e.confidence:.2f}"
        arrow = "-.->" if e.confidence < 0.8 else "-->"
        lines.append(f'  {s_id} {arrow}|"{lbl}"| {d_id}')

    if len(nodes) > max_nodes:
        lines.append(f"  %% Truncated: showing {max_nodes} of {len(nodes)} nodes")
    return "\n".join(lines)
