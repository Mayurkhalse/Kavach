"""Graphviz DOT and GraphML renderers."""

from __future__ import annotations

import html

from kavach.core.models import Edge, Node


def render_dot(nodes: list[Node], edges: list[Edge]) -> str:
    lines = ['digraph kavach {', '  rankdir=LR;', '  node [shape=box, fontname="sans-serif"];']
    ids = {n.id for n in nodes}
    for n in nodes:
        nid = n.id.replace('"', '\\"')
        lbl = f"{n.kind.value}\\n{n.name}".replace('"', '\\"')
        lines.append(f'  "{nid}" [label="{lbl}"];')
    for e in edges:
        if e.src in ids and e.dst in ids:
            src = e.src.replace('"', '\\"')
            dst = e.dst.replace('"', '\\"')
            style = "dashed" if e.confidence < 0.8 else "solid"
            lines.append(f'  "{src}" -> "{dst}" [label="{e.kind.value}", style={style}];')
    lines.append("}")
    return "\n".join(lines)


def render_graphml(nodes: list[Node], edges: list[Edge]) -> str:
    ids = {n.id for n in nodes}
    out = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
        '  <key id="kind" for="node" attr.name="kind" attr.type="string"/>',
        '  <key id="name" for="node" attr.name="name" attr.type="string"/>',
        '  <key id="ekind" for="edge" attr.name="kind" attr.type="string"/>',
        '  <graph id="kavach" edgedefault="directed">',
    ]
    for n in nodes:
        nid = html.escape(n.id, quote=True)
        out.append(f'    <node id="{nid}">')
        out.append(f'      <data key="kind">{html.escape(n.kind.value)}</data>')
        out.append(f'      <data key="name">{html.escape(n.name)}</data>')
        out.append("    </node>")
    for e in edges:
        if e.src in ids and e.dst in ids:
            eid = html.escape(e.id, quote=True)
            src = html.escape(e.src, quote=True)
            dst = html.escape(e.dst, quote=True)
            out.append(f'    <edge id="{eid}" source="{src}" target="{dst}">')
            out.append(f'      <data key="ekind">{html.escape(e.kind.value)}</data>')
            out.append("    </edge>")
    out.append("  </graph>")
    out.append("</graphml>")
    return "\n".join(out)
