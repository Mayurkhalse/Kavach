"""Interactive offline HTML viewer renderer."""

from __future__ import annotations

import json
from importlib import resources

from jinja2 import Template

from kavach.core.models import Edge, Node
from kavach.graph.store import GraphStore


def render_html(
    store: GraphStore,
    nodes: list[Node],
    edges: list[Edge],
    *,
    repo_name: str = "repo",
    max_visible: int = 2000,
) -> str:
    tpl_text = (
        resources.files("kavach.render.html")
        .joinpath("viewer.html.j2")
        .read_text(encoding="utf-8")
    )
    shown_nodes = nodes[:max_visible]
    shown_ids = {n.id for n in shown_nodes}
    shown_edges = [e for e in edges if e.src in shown_ids and e.dst in shown_ids]

    graph_json = json.dumps(
        {
            "nodes": [n.model_dump() for n in shown_nodes],
            "edges": [e.model_dump() for e in shown_edges],
        }
    )
    # Prevent </script> injection inside embedded JSON
    graph_json = graph_json.replace("</", "<\\/")

    tpl = Template(tpl_text)
    return tpl.render(
        repo_name=repo_name,
        scan_id=store.get_meta("scan_id", "unknown"),
        graph_json=graph_json,
    )
