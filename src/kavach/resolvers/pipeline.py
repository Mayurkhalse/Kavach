"""Global resolver pipeline: turns Facts into Nodes, Edges, and UnresolvedItems."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from kavach.core.config import KavachConfig
from kavach.core.ids import (
    edge_id,
    endpoint_id,
    env_id,
    external_id,
    file_id,
    infra_id,
    package_id,
    store_id,
    symbol_id,
    unresolved_id,
)
from kavach.core.models import (
    Edge,
    EdgeKind,
    Evidence,
    Fact,
    Node,
    NodeKind,
    ProjectContext,
    UnresolvedItem,
)
from kavach.resolvers.middleware import categorise_middleware
from kavach.resolvers.urlnorm import RouteTrie, canonicalise_parts, canonicalise_path


@dataclass
class GraphBuilder:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[str, Edge] = field(default_factory=dict)
    unresolved: dict[str, UnresolvedItem] = field(default_factory=dict)

    def add_node(self, node: Node) -> Node:
        existing = self.nodes.get(node.id)
        if existing is None:
            self.nodes[node.id] = node
            return node
        # Merge attrs
        existing.attrs.update(node.attrs)
        return existing

    def add_edge(self, edge: Edge) -> Edge:
        if edge.src in self.nodes and edge.dst in self.nodes:
            self.edges[edge.id] = edge
        return edge

    def add_unresolved(self, item: UnresolvedItem) -> UnresolvedItem:
        self.unresolved[item.id] = item
        return item


def _ev_from_fact(fact: Fact) -> Evidence:
    return Evidence(
        file=fact.file,
        start_line=fact.start_line,
        end_line=fact.end_line,
        snippet_sha256=fact.snippet_sha256,
    )


def _compose_prefix(prefixes: list[str]) -> str:
    joined = "/".join(p.strip("/") for p in prefixes if p and p.strip("/"))
    return "/" + joined if joined else ""


def resolve_facts(
    facts: list[Fact],
    ctx: ProjectContext,
    config: KavachConfig,
) -> GraphBuilder:
    """Run all deterministic resolution stages over the full fact set."""
    gb = GraphBuilder()

    # Index facts by kind
    by_kind: dict[str, list[Fact]] = defaultdict(list)
    for f in facts:
        by_kind[f.kind].append(f)

    # 1. Symbols, Components, Hooks, Imports
    symbol_lookup: dict[tuple[str, str], str] = {}  # (file, name) -> node_id
    global_symbol_by_name: dict[str, list[str]] = defaultdict(list)

    for f in by_kind["symbol.def"]:
        name = f.data.get("name", "")
        if not name:
            continue
        stype = f.data.get("type", "function")
        if stype == "component":
            nkind = NodeKind.COMPONENT
        elif stype == "hook":
            nkind = NodeKind.HOOK
        else:
            nkind = NodeKind.SERVICE
        nid = symbol_id(nkind.value, f.file, name)
        gb.add_node(
            Node(
                id=nid,
                kind=nkind,
                name=name,
                file=f.file,
                start_line=f.start_line,
                end_line=f.end_line,
                attrs={"exported": f.data.get("exported", False)},
            )
        )
        symbol_lookup[(f.file, name)] = nid
        global_symbol_by_name[name].append(nid)

    # Imports -> Package nodes + File nodes
    for f in by_kind["symbol.import"]:
        src_file_nid = file_id(f.file)
        gb.add_node(Node(id=src_file_nid, kind=NodeKind.FILE, name=Path(f.file).name, file=f.file))
        mod = f.data.get("source", "")
        if mod and not mod.startswith(".") and not mod.startswith("@/"):
            pkg_name = mod.split("/")[0] if not mod.startswith("@") else "/".join(mod.split("/")[:2])
            eco = "py" if f.file.endswith(".py") else "npm"
            pnid = package_id(eco, pkg_name)
            gb.add_node(Node(id=pnid, kind=NodeKind.PACKAGE, name=pkg_name, attrs={"ecosystem": eco}))
            gb.add_edge(
                Edge(
                    id=edge_id(src_file_nid, pnid, EdgeKind.DEPENDS_ON.value),
                    src=src_file_nid,
                    dst=pnid,
                    kind=EdgeKind.DEPENDS_ON,
                    confidence=0.95,
                    provenance="static",
                    resolver="symbols@0.1.0",
                    evidence=[_ev_from_fact(f)],
                )
            )

    # JSX RENDERS & Hook USES_HOOK
    for f in by_kind["ui.component_use"]:
        parent_name = f.data.get("parent", "")
        child_name = f.data.get("child_local_name", "")
        src_nid = symbol_lookup.get((f.file, parent_name))
        dst_cands = global_symbol_by_name.get(child_name, [])
        if src_nid and dst_cands:
            dst_nid = dst_cands[0]
            gb.add_edge(
                Edge(
                    id=edge_id(src_nid, dst_nid, EdgeKind.RENDERS.value),
                    src=src_nid,
                    dst=dst_nid,
                    kind=EdgeKind.RENDERS,
                    confidence=0.90,
                    provenance="static",
                    resolver="symbols@0.1.0",
                    evidence=[_ev_from_fact(f)],
                )
            )

    for f in by_kind["ui.hook_use"]:
        comp_name = f.data.get("component", "")
        hook_name = f.data.get("hook", "")
        src_nid = symbol_lookup.get((f.file, comp_name))
        dst_cands = global_symbol_by_name.get(hook_name, [])
        if src_nid and dst_cands:
            dst_nid = dst_cands[0]
            gb.add_edge(
                Edge(
                    id=edge_id(src_nid, dst_nid, EdgeKind.USES_HOOK.value),
                    src=src_nid,
                    dst=dst_nid,
                    kind=EdgeKind.USES_HOOK,
                    confidence=0.90,
                    provenance="static",
                    resolver="symbols@0.1.0",
                    evidence=[_ev_from_fact(f)],
                )
            )

    # 2. Router mount composition -> Endpoint + Handler
    mount_parents: dict[str, list[tuple[str, str]]] = defaultdict(list)  # child -> [(parent, prefix)]
    for f in by_kind["http.router_mount"]:
        parent = f.data.get("parent_router", "app")
        child = f.data.get("child_router", "")
        prefix = f.data.get("prefix", "")
        if child:
            mount_parents[child].append((parent, prefix))

    def get_router_prefixes(router_ref: str) -> list[str]:
        # BFS up mount_parents with cycle protection
        results: list[str] = []
        stack: list[tuple[str, list[str], set[str]]] = [(router_ref, [], {router_ref})]
        while stack:
            cur, prefs, visited = stack.pop()
            parents = mount_parents.get(cur)
            if not parents:
                results.append(_compose_prefix(list(reversed(prefs))))
                continue
            for par, pref in parents:
                if par in visited:
                    continue
                stack.append((par, prefs + [pref], visited | {par}))
        return results or [""]

    trie = RouteTrie()
    endpoint_nodes: dict[str, Node] = {}
    handler_by_file_name: dict[tuple[str, str], str] = {}
    route_key_to_endpoint: dict[str, str] = {}  # "METHOD:router_ref:raw_path" -> endpoint_id

    for f in by_kind["http.route_def"]:
        method = str(f.data.get("method", "GET")).upper()
        raw_path = str(f.data.get("path_template", "/"))
        router_ref = str(f.data.get("router_ref", "app"))
        handler_ref = str(f.data.get("handler_ref", "<inline>"))
        framework = str(f.data.get("framework", ""))

        prefixes = get_router_prefixes(router_ref)
        for pref in prefixes:
            full_raw = _compose_prefix([pref, raw_path]) or "/"
            canon_path, param_names, _ = canonicalise_path(full_raw)
            ep_id = endpoint_id(method, canon_path)
            ep_node = gb.add_node(
                Node(
                    id=ep_id,
                    kind=NodeKind.ENDPOINT,
                    name=f"{method} {canon_path}",
                    file=f.file,
                    start_line=f.start_line,
                    end_line=f.end_line,
                    attrs={
                        "method": method,
                        "path": canon_path,
                        "raw_path": full_raw,
                        "params": param_names,
                        "framework": framework,
                        "public_candidate": True,
                    },
                )
            )
            endpoint_nodes[ep_id] = ep_node
            route_key_to_endpoint[f"{method}:{router_ref}:{raw_path}"] = ep_id
            trie.insert(method, canon_path, {"endpoint_id": ep_id, "path": canon_path, "method": method})

            # Handler node
            h_id = symbol_id(NodeKind.HANDLER.value, f.file, handler_ref)
            gb.add_node(
                Node(
                    id=h_id,
                    kind=NodeKind.HANDLER,
                    name=handler_ref,
                    file=f.file,
                    start_line=f.start_line,
                    end_line=f.end_line,
                )
            )
            handler_by_file_name[(f.file, handler_ref)] = h_id
            gb.add_edge(
                Edge(
                    id=edge_id(ep_id, h_id, EdgeKind.HANDLED_BY.value),
                    src=ep_id,
                    dst=h_id,
                    kind=EdgeKind.HANDLED_BY,
                    confidence=0.95,
                    provenance="static",
                    resolver="router_mounts@0.1.0",
                    evidence=[_ev_from_fact(f)],
                )
            )

    # 3. Middleware attachment
    global_middlewares: list[tuple[Fact, str, int]] = []
    router_middlewares: list[tuple[Fact, str, int]] = []
    route_middlewares: list[tuple[Fact, str, int]] = []
    nextjs_middlewares: list[tuple[Fact, str, int]] = []

    for f in by_kind["http.middleware_use"]:
        scope = f.data.get("scope", "global")
        mw_ref = str(f.data.get("middleware_ref", "unknown"))
        order = int(f.data.get("order", 0))
        if scope == "global":
            global_middlewares.append((f, mw_ref, order))
        elif scope == "router":
            router_middlewares.append((f, mw_ref, order))
        elif scope == "nextjs_matcher":
            nextjs_middlewares.append((f, mw_ref, order))
        else:
            route_middlewares.append((f, mw_ref, order))

    def attach_mw(
        ep_id: str, f: Fact, mw_ref: str, order: int, *, category_override: str | None = None
    ) -> None:
        cat, cat_conf = categorise_middleware(mw_ref)
        if category_override and category_override in ("authn", "authz", "other"):
            cat = category_override
            cat_conf = 0.85 if cat in ("authn", "authz") else 0.70
        mw_id = symbol_id(NodeKind.MIDDLEWARE.value, f.file, mw_ref)
        gb.add_node(
            Node(
                id=mw_id,
                kind=NodeKind.MIDDLEWARE,
                name=mw_ref,
                file=f.file,
                start_line=f.start_line,
                end_line=f.end_line,
                attrs={"category": cat},
            )
        )
        gb.add_edge(
            Edge(
                id=edge_id(ep_id, mw_id, EdgeKind.GUARDED_BY.value),
                src=ep_id,
                dst=mw_id,
                kind=EdgeKind.GUARDED_BY,
                confidence=cat_conf,
                provenance="static",
                resolver="middleware@0.1.0",
                evidence=[_ev_from_fact(f)],
                attrs={"order": order, "category": cat},
            )
        )
        if cat == "authn":
            endpoint_nodes[ep_id].attrs["public_candidate"] = False

    # Attach global middleware to all endpoints
    for ep_id in endpoint_nodes:
        for f, mw_ref, order in global_middlewares:
            attach_mw(ep_id, f, mw_ref, order)

    # Attach route-level middleware
    for f, mw_ref, order in route_middlewares:
        target = str(f.data.get("target", ""))
        ep_id = route_key_to_endpoint.get(target)
        if ep_id and ep_id in endpoint_nodes:
            attach_mw(ep_id, f, mw_ref, order)

    # Attach Next.js matcher-based middleware
    for f, mw_ref, order in nextjs_middlewares:
        matchers = f.data.get("target", [])
        if isinstance(matchers, str):
            matchers = [matchers]
        cat_hint = f.data.get("category_hint")
        for ep_id, ep_node in endpoint_nodes.items():
            ep_path = str(ep_node.attrs.get("path", ""))
            if any(_nextjs_matcher_matches(str(m), ep_path) for m in matchers):
                attach_mw(ep_id, f, mw_ref, order, category_override=cat_hint)

    # Build proxy rewrite rules from config + infra.proxy facts
    proxy_rules: list[dict[str, str]] = list(ctx.proxies)
    for f in by_kind["infra.proxy"]:
        if f.data.get("kind") == "rewrite":
            src_pat = str(f.data.get("source", ""))
            dst_pat = str(f.data.get("destination", ""))
            src_pref = _strip_catchall_suffix(src_pat)
            dst_pref = _strip_catchall_suffix(urlparse(dst_pat).path if "://" in dst_pat else dst_pat)
            if src_pref:
                proxy_rules.append({"from": src_pref, "to_prefix": dst_pref})

    # Mark intentionally public endpoints from config
    public_set = {p.upper() for p in config.audit.public_endpoints}
    for _ep_id, ep_node in endpoint_nodes.items():
        key = f"{ep_node.attrs.get('method')}:{ep_node.attrs.get('path')}".upper()
        if key in public_set:
            ep_node.attrs["intentionally_public"] = True

    # 4. Cross-boundary API linking (ApiCall -> Endpoint)
    for f in by_kind["http.client_call"]:
        method = str(f.data.get("method", "GET")).upper()
        parts = f.data.get("url_template", [])
        enclosing = str(f.data.get("enclosing_symbol", "<module>"))
        canon_path, _, host, has_expr = canonicalise_parts(parts)

        call_id = symbol_id(NodeKind.API_CALL.value, f.file, f"L{f.start_line}")
        gb.add_node(
            Node(
                id=call_id,
                kind=NodeKind.API_CALL,
                name=f"{method} {canon_path}",
                file=f.file,
                start_line=f.start_line,
                end_line=f.end_line,
                attrs={"method": method, "canonical_path": canon_path, "host": host},
            )
        )
        caller_nid = symbol_lookup.get((f.file, enclosing))
        if caller_nid:
            gb.add_edge(
                Edge(
                    id=edge_id(caller_nid, call_id, EdgeKind.MAKES_CALL.value),
                    src=caller_nid,
                    dst=call_id,
                    kind=EdgeKind.MAKES_CALL,
                    confidence=0.95,
                    provenance="static",
                    resolver="api_link@0.1.0",
                    evidence=[_ev_from_fact(f)],
                )
            )

        # Rungs 1 & 2: literal or parameterised trie match
        candidates = trie.match(method, canon_path)
        rung_conf = 0.90 if has_expr else 0.95

        # Rung 5: proxy rewrite fallback (kavach.toml proxies + next.config rewrites)
        if not candidates and proxy_rules:
            for proxy in proxy_rules:
                pfrom = proxy.get("from", "")
                pto_pref = proxy.get("to_prefix", "")
                if pfrom and canon_path.startswith(pfrom):
                    rem = canon_path[len(pfrom) :]
                    rewritten = (pto_pref.rstrip("/") + "/" + rem.lstrip("/")) if pto_pref else rem
                    rewritten = "/" + rewritten.lstrip("/")
                    candidates = trie.match(method, rewritten)
                    if candidates:
                        rung_conf = 0.80
                        break

        if candidates:
            ambiguous = len(candidates) > 1
            penalty = max(0.3, 1.0 / len(candidates))
            conf = round(rung_conf * penalty, 3)
            for cand in candidates:
                ep_id = cand["endpoint_id"]
                gb.add_edge(
                    Edge(
                        id=edge_id(call_id, ep_id, EdgeKind.INVOKES.value),
                        src=call_id,
                        dst=ep_id,
                        kind=EdgeKind.INVOKES,
                        confidence=conf,
                        provenance="static",
                        resolver="api_link@0.1.0",
                        evidence=[_ev_from_fact(f)],
                        attrs={"ambiguous": ambiguous},
                    )
                )
        else:
            # Rung 8: Unresolved
            all_eps = list(endpoint_nodes.keys())[:10]
            unr_id = unresolved_id("api_call", call_id, canon_path)
            gb.add_unresolved(
                UnresolvedItem(
                    id=unr_id,
                    kind="api_call",
                    site=call_id,
                    hint={
                        "url_parts": parts,
                        "canonical_path": canon_path,
                        "candidates": all_eps,
                        "reason": "no matching route in trie",
                    },
                )
            )

    # 5. Data models & Data access
    model_nodes: dict[str, str] = {}
    for f in by_kind["data.model_def"]:
        mname = str(f.data.get("name", ""))
        table = str(f.data.get("table", mname.lower()))
        if not mname:
            continue
        mid = symbol_id(NodeKind.MODEL.value, f.file, mname)
        gb.add_node(
            Node(
                id=mid,
                kind=NodeKind.MODEL,
                name=mname,
                file=f.file,
                start_line=f.start_line,
                end_line=f.end_line,
                attrs={"table": table},
            )
        )
        model_nodes[mname] = mid
        model_nodes[table] = mid

    for f in by_kind["data.query"]:
        target_name = str(f.data.get("model_or_table", "sql_db"))
        op = str(f.data.get("op", "read"))
        is_raw = bool(f.data.get("is_raw", False))
        uses_interp = bool(f.data.get("uses_interpolation", False))
        enclosing = str(f.data.get("enclosing_symbol", "<module>"))

        src_nid = handler_by_file_name.get((f.file, enclosing)) or symbol_lookup.get(
            (f.file, enclosing)
        )
        if not src_nid:
            continue

        dst_nid = model_nodes.get(target_name)
        if not dst_nid:
            dst_nid = store_id("sql", target_name)
            gb.add_node(Node(id=dst_nid, kind=NodeKind.DATA_STORE, name=target_name))

        ekind = EdgeKind.WRITES if op == "write" else EdgeKind.READS
        gb.add_edge(
            Edge(
                id=edge_id(src_nid, dst_nid, ekind.value),
                src=src_nid,
                dst=dst_nid,
                kind=ekind,
                confidence=0.85,
                provenance="static",
                resolver="data_access@0.1.0",
                evidence=[_ev_from_fact(f)],
                attrs={"raw_sql": is_raw, "interpolated": uses_interp},
            )
        )

    # 6. Env vars & External services
    for f in by_kind["config.env_def"]:
        name = str(f.data.get("name", ""))
        if name:
            gb.add_node(
                Node(
                    id=env_id(name),
                    kind=NodeKind.ENV_VAR,
                    name=name,
                    file=f.file,
                    start_line=f.start_line,
                    end_line=f.end_line,
                )
            )

    for f in by_kind["config.env_read"]:
        name = str(f.data.get("name", ""))
        enclosing = str(f.data.get("enclosing_symbol", "<module>"))
        if not name:
            continue
        eid = env_id(name)
        gb.add_node(Node(id=eid, kind=NodeKind.ENV_VAR, name=name))
        src_nid = symbol_lookup.get((f.file, enclosing)) or handler_by_file_name.get(
            (f.file, enclosing)
        )
        if src_nid:
            gb.add_edge(
                Edge(
                    id=edge_id(src_nid, eid, EdgeKind.CONFIGURED_BY.value),
                    src=src_nid,
                    dst=eid,
                    kind=EdgeKind.CONFIGURED_BY,
                    confidence=0.95,
                    provenance="static",
                    resolver="config_links@0.1.0",
                    evidence=[_ev_from_fact(f)],
                )
            )

    for f in by_kind["ext.outbound_call"]:
        sdk = str(f.data.get("host_or_sdk", "http"))
        xid = external_id(sdk)
        gb.add_node(Node(id=xid, kind=NodeKind.EXTERNAL_SERVICE, name=sdk))
        enclosing = str(f.data.get("enclosing_symbol", "<module>"))
        src_nid = handler_by_file_name.get((f.file, enclosing)) or symbol_lookup.get(
            (f.file, enclosing)
        )
        if src_nid:
            gb.add_edge(
                Edge(
                    id=edge_id(src_nid, xid, EdgeKind.CALLS_EXTERNAL.value),
                    src=src_nid,
                    dst=xid,
                    kind=EdgeKind.CALLS_EXTERNAL,
                    confidence=0.85,
                    provenance="static",
                    resolver="config_links@0.1.0",
                    evidence=[_ev_from_fact(f)],
                    attrs={"has_timeout": f.data.get("has_timeout", False)},
                )
            )

    # 7. Imported function CALLS, Server Actions, and Unresolved config items
    called_targets: set[str] = set()
    for f in by_kind["symbol.call"]:
        caller_name = str(f.data.get("caller", ""))
        callee_name = str(f.data.get("callee", ""))
        src_nid = symbol_lookup.get((f.file, caller_name))
        dst_cands = global_symbol_by_name.get(callee_name, [])
        if src_nid and dst_cands:
            dst_nid = dst_cands[0]
            called_targets.add(dst_nid)
            gb.add_edge(
                Edge(
                    id=edge_id(src_nid, dst_nid, EdgeKind.CALLS.value),
                    src=src_nid,
                    dst=dst_nid,
                    kind=EdgeKind.CALLS,
                    confidence=0.90,
                    provenance="static",
                    resolver="symbols@0.1.0",
                    evidence=[_ev_from_fact(f)],
                )
            )

    for f in by_kind["nextjs.server_action"]:
        aname = str(f.data.get("name", ""))
        if not aname:
            continue
        aid = symbol_id(NodeKind.SERVICE.value, f.file, aname)
        gb.add_node(
            Node(
                id=aid,
                kind=NodeKind.SERVICE,
                name=aname,
                file=f.file,
                start_line=f.start_line,
                end_line=f.end_line,
                attrs={"server_action": True},
            )
        )
        if aid not in called_targets:
            gb.add_unresolved(
                UnresolvedItem(
                    id=unresolved_id("server_action", aid, aname),
                    kind="server_action",
                    site=aid,
                    hint={"name": aname, "reason": "Next.js server action has no statically resolved UI caller"},
                )
            )

    for f in by_kind["unresolved.config"]:
        site_id = infra_id("config", f.file)
        gb.add_node(
            Node(
                id=site_id,
                kind=NodeKind.INFRA_UNIT,
                name=Path(f.file).name,
                file=f.file,
                start_line=f.start_line,
                end_line=f.end_line,
            )
        )
        kind = str(f.data.get("kind", "config"))
        gb.add_unresolved(
            UnresolvedItem(
                id=unresolved_id(kind, site_id, f"{f.start_line}"),
                kind=kind,
                site=site_id,
                hint=dict(f.data),
            )
        )

    return gb


def _strip_catchall_suffix(path: str) -> str:
    for suffix in ("/:path*", "/{**}", "/*"):
        if path.endswith(suffix):
            return path[: -len(suffix)] or "/"
    return path.rstrip("/") or "/"


def _nextjs_matcher_matches(matcher: str, ep_path: str) -> bool:
    pref = _strip_catchall_suffix(matcher)
    if pref == "/":
        return True
    return ep_path == pref or ep_path.startswith(pref + "/")
