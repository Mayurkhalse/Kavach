"""Next.js App Router, middleware, next.config, and Server Actions extractor."""

from __future__ import annotations

import re
from collections.abc import Iterable

from tree_sitter import Node

from kavach.core.models import Fact, ProjectContext, SourceFile
from kavach.extractors.base import register_extractor
from kavach.parsing.snippets import snippet_hash
from kavach.parsing.treesitter import line_span, node_text, parse_js_ts, unquote, walk_nodes

_NEXT_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_ROUTE_FILE_RE = re.compile(r"^(?:src/)?app/(.*/)?route\.(?:ts|js)$")
_PAGE_FILE_RE = re.compile(r"^(?:src/)?app/(?:.*/)?(page|layout)\.(?:ts|tsx|js|jsx)$")
_MIDDLEWARE_FILE_RE = re.compile(r"^(?:src/)?middleware\.(?:ts|js)$")
_CONFIG_FILE_RE = re.compile(r"^next\.config\.(?:js|mjs|ts)$")


def app_router_path_from_file(relpath: str) -> str | None:
    """Convert `app/api/(group)/users/[id]/route.ts` to `/api/users/[id]`."""
    norm = relpath.replace("\\", "/")
    m = _ROUTE_FILE_RE.match(norm)
    if not m:
        return None
    inner = (m.group(1) or "").strip("/")
    if not inner:
        return "/"
    segments: list[str] = []
    for seg in inner.split("/"):
        if not seg:
            continue
        # Strip Next.js route groups `(marketing)` and parallel route slots `@modal`
        if (seg.startswith("(") and seg.endswith(")")) or seg.startswith("@"):
            continue
        segments.append(seg)
    return "/" + "/".join(segments) if segments else "/"


def _has_directive(root: Node, raw: bytes, directive: str) -> bool:
    for child in root.named_children[:5]:
        if child.type == "expression_statement":
            txt = unquote(node_text(child, raw).rstrip(";").strip())
            if txt == directive:
                return True
    return False


def _extract_string_array_or_single(node: Node, raw: bytes) -> list[str]:
    if node.type == "string":
        return [unquote(node_text(node, raw))]
    if node.type == "array":
        out: list[str] = []
        for c in node.named_children:
            if c.type == "string":
                out.append(unquote(node_text(c, raw)))
        return out
    return []


def _classify_nextjs_middleware(txt: str) -> str:
    low = txt.lower()
    has_authn = any(
        k in low
        for k in (
            "gettoken",
            "getsession",
            "verifyjwt",
            "authorization",
            "cookies.get",
            "401",
            "login",
            "authenticate",
        )
    )
    has_authz = any(
        k in low
        for k in ("role", "permission", "isadmin", "403", "forbidden", "authorize")
    )
    if has_authn:
        return "authn"
    if has_authz:
        return "authz"
    return "other"


class NextJSExtractor:
    id = "js.nextjs"
    version = "0.1.0"
    languages = {"ts", "tsx", "js", "jsx", "config"}

    def applies(self, file: SourceFile, ctx: ProjectContext) -> bool:
        if file.lang not in self.languages:
            return False
        norm = file.relpath.replace("\\", "/")
        return (
            "nextjs" in ctx.frameworks
            or bool(_ROUTE_FILE_RE.match(norm))
            or bool(_MIDDLEWARE_FILE_RE.match(norm))
            or bool(_CONFIG_FILE_RE.match(norm))
            or bool(_PAGE_FILE_RE.match(norm))
        )

    def extract(self, file: SourceFile, ctx: ProjectContext) -> Iterable[Fact]:
        norm = file.relpath.replace("\\", "/")
        raw = file.abs_path.read_bytes()
        ts_lang = "ts" if norm.endswith((".ts", ".tsx")) else "js"
        if norm.endswith(".tsx"):
            ts_lang = "tsx"
        elif norm.endswith(".jsx"):
            ts_lang = "jsx"

        root = parse_js_ts(raw, ts_lang)
        facts: list[Fact] = []

        if _ROUTE_FILE_RE.match(norm):
            facts.extend(self._extract_route_handler(root, raw, norm))
        elif _MIDDLEWARE_FILE_RE.match(norm):
            facts.extend(self._extract_middleware(root, raw, norm))
        elif _CONFIG_FILE_RE.match(norm):
            facts.extend(self._extract_next_config(root, raw, norm))
        else:
            if _has_directive(root, raw, "use server"):
                facts.extend(self._extract_server_actions(root, raw, norm))
            # Track calls to imported functions in JS/TS files for wrapper linking
            facts.extend(self._extract_imported_calls(root, raw, norm))

        return facts

    def _extract_route_handler(self, root: Node, raw: bytes, relpath: str) -> list[Fact]:
        route_path = app_router_path_from_file(relpath)
        if route_path is None:
            return []
        facts: list[Fact] = []

        for node in root.named_children:
            if node.type != "export_statement":
                continue
            s, e = line_span(node)
            txt = node_text(node, raw)
            sha = snippet_hash(txt)

            for child in node.named_children:
                if child.type in ("function_declaration", "generator_function_declaration"):
                    name_n = child.child_by_field_name("name")
                    if name_n:
                        mname = node_text(name_n, raw)
                        if mname in _NEXT_HTTP_METHODS:
                            facts.append(
                                Fact(
                                    kind="http.route_def",
                                    file=relpath,
                                    start_line=s,
                                    end_line=e,
                                    data={
                                        "method": mname,
                                        "path_template": route_path,
                                        "handler_ref": mname,
                                        "router_ref": "nextjs_app",
                                        "framework": "nextjs",
                                    },
                                    snippet_sha256=sha,
                                )
                            )
                elif child.type in ("lexical_declaration", "variable_declaration"):
                    for decl in walk_nodes(child):
                        if decl.type == "variable_declarator":
                            name_n = decl.child_by_field_name("name")
                            if name_n:
                                mname = node_text(name_n, raw)
                                if mname in _NEXT_HTTP_METHODS:
                                    facts.append(
                                        Fact(
                                            kind="http.route_def",
                                            file=relpath,
                                            start_line=s,
                                            end_line=e,
                                            data={
                                                "method": mname,
                                                "path_template": route_path,
                                                "handler_ref": mname,
                                                "router_ref": "nextjs_app",
                                                "framework": "nextjs",
                                            },
                                            snippet_sha256=sha,
                                        )
                                    )
                elif child.type == "export_clause":
                    for spec in child.named_children:
                        if spec.type == "export_specifier":
                            alias_n = spec.child_by_field_name("alias")
                            name_n = spec.child_by_field_name("name")
                            exported = node_text(alias_n or name_n, raw) if (alias_n or name_n) else ""
                            local = node_text(name_n, raw) if name_n else exported
                            if exported in _NEXT_HTTP_METHODS:
                                facts.append(
                                    Fact(
                                        kind="http.route_def",
                                        file=relpath,
                                        start_line=s,
                                        end_line=e,
                                        data={
                                            "method": exported,
                                            "path_template": route_path,
                                            "handler_ref": local,
                                            "router_ref": "nextjs_app",
                                            "framework": "nextjs",
                                        },
                                        snippet_sha256=sha,
                                    )
                                )
        return facts

    def _extract_middleware(self, root: Node, raw: bytes, relpath: str) -> list[Fact]:
        facts: list[Fact] = []
        full_txt = raw.decode("utf-8", errors="replace")
        cat_hint = _classify_nextjs_middleware(full_txt)
        matchers: list[str] = []
        mw_line = (1, 1)
        mw_sha = snippet_hash(full_txt[:200])

        for node in walk_nodes(root):
            if node.type == "function_declaration":
                name_n = node.child_by_field_name("name")
                if name_n and node_text(name_n, raw) == "middleware":
                    mw_line = line_span(node)
                    mw_sha = snippet_hash(node_text(node, raw))
            elif node.type == "variable_declarator":
                name_n = node.child_by_field_name("name")
                val_n = node.child_by_field_name("value")
                if name_n and val_n and node_text(name_n, raw) == "config" and val_n.type == "object":
                    for prop in val_n.named_children:
                        if prop.type == "pair":
                            k_n = prop.child_by_field_name("key")
                            v_n = prop.child_by_field_name("value")
                            if k_n and v_n and node_text(k_n, raw).strip("'\"") == "matcher":
                                matchers.extend(_extract_string_array_or_single(v_n, raw))

        if not matchers:
            matchers = ["/:path*"]

        facts.append(
            Fact(
                kind="http.middleware_use",
                file=relpath,
                start_line=mw_line[0],
                end_line=mw_line[1],
                data={
                    "scope": "nextjs_matcher",
                    "target": matchers,
                    "middleware_ref": "nextjs_middleware",
                    "category_hint": cat_hint,
                    "order": 0,
                },
                snippet_sha256=mw_sha,
            )
        )
        return facts

    def _extract_next_config(self, root: Node, raw: bytes, relpath: str) -> list[Fact]:
        facts: list[Fact] = []
        base_path = ""

        # Extract literal basePath if present
        for node in walk_nodes(root):
            if node.type == "pair":
                k_n = node.child_by_field_name("key")
                v_n = node.child_by_field_name("value")
                if k_n and v_n and node_text(k_n, raw).strip("'\"") == "basePath" and v_n.type == "string":
                    base_path = unquote(node_text(v_n, raw))

        # Extract rewrites() and redirects()
        for node in walk_nodes(root):
            if node.type not in ("method_definition", "pair"):
                continue
            name_n = node.child_by_field_name("name") or node.child_by_field_name("key")
            if name_n is None:
                continue
            prop_name = node_text(name_n, raw).strip("'\"")
            if prop_name not in ("rewrites", "redirects"):
                continue

            kind = "rewrite" if prop_name == "rewrites" else "redirect"
            found_static_rule = False
            s_fn, e_fn = line_span(node)

            for obj in walk_nodes(node):
                if obj.type != "object":
                    continue
                src_val: str | None = None
                dst_val: str | None = None
                has_dynamic = False
                for pair in obj.named_children:
                    if pair.type != "pair":
                        continue
                    pk = pair.child_by_field_name("key")
                    pv = pair.child_by_field_name("value")
                    if pk is None or pv is None:
                        continue
                    key_str = node_text(pk, raw).strip("'\"")
                    if key_str == "source":
                        if pv.type == "string":
                            src_val = unquote(node_text(pv, raw))
                        else:
                            has_dynamic = True
                    elif key_str == "destination":
                        if pv.type == "string":
                            dst_val = unquote(node_text(pv, raw))
                        else:
                            has_dynamic = True

                if src_val is not None and dst_val is not None:
                    found_static_rule = True
                    os_, oe_ = line_span(obj)
                    facts.append(
                        Fact(
                            kind="infra.proxy",
                            file=relpath,
                            start_line=os_,
                            end_line=oe_,
                            data={
                                "kind": kind,
                                "source": src_val,
                                "destination": dst_val,
                                "base_path": base_path,
                            },
                            snippet_sha256=snippet_hash(node_text(obj, raw)),
                        )
                    )
                elif has_dynamic:
                    os_, oe_ = line_span(obj)
                    facts.append(
                        Fact(
                            kind="unresolved.config",
                            file=relpath,
                            start_line=os_,
                            end_line=oe_,
                            data={
                                "kind": f"next_config_{kind}",
                                "reason": f"dynamic {kind} source or destination cannot be statically resolved",
                            },
                            snippet_sha256=snippet_hash(node_text(obj, raw)),
                        )
                    )

            if not found_static_rule and not any(f.kind == "unresolved.config" for f in facts):
                facts.append(
                    Fact(
                        kind="unresolved.config",
                        file=relpath,
                        start_line=s_fn,
                        end_line=e_fn,
                        data={
                            "kind": f"next_config_{kind}",
                            "reason": f"dynamic {kind}() function could not be statically resolved",
                        },
                        snippet_sha256=snippet_hash(node_text(node, raw)),
                    )
                )

        return facts

    def _extract_server_actions(self, root: Node, raw: bytes, relpath: str) -> list[Fact]:
        facts: list[Fact] = []
        for node in root.named_children:
            if node.type != "export_statement":
                continue
            for child in node.named_children:
                if child.type in ("function_declaration", "generator_function_declaration"):
                    name_n = child.child_by_field_name("name")
                    if name_n:
                        s, e = line_span(child)
                        facts.append(
                            Fact(
                                kind="nextjs.server_action",
                                file=relpath,
                                start_line=s,
                                end_line=e,
                                data={"name": node_text(name_n, raw)},
                                snippet_sha256=snippet_hash(node_text(child, raw)),
                            )
                        )
        return facts

    def _extract_imported_calls(self, root: Node, raw: bytes, relpath: str) -> list[Fact]:
        """Emit symbol.call facts when an enclosing function calls another local/imported function."""
        facts: list[Fact] = []
        imported_locals: set[str] = set()
        for node in walk_nodes(root):
            if node.type == "import_statement":
                for c in walk_nodes(node):
                    if c.type == "import_specifier":
                        alias_n = c.child_by_field_name("alias")
                        name_n = c.child_by_field_name("name")
                        if alias_n or name_n:
                            imported_locals.add(node_text(alias_n or name_n, raw))

        if not imported_locals:
            return facts

        for node in walk_nodes(root):
            if node.type == "call_expression":
                fn_n = node.child_by_field_name("function")
                if fn_n is None:
                    continue
                callee = node_text(fn_n, raw)
                if callee in imported_locals:
                    # Find enclosing function
                    cur = node.parent
                    enclosing = None
                    while cur is not None:
                        if cur.type in ("function_declaration", "generator_function_declaration"):
                            nn = cur.child_by_field_name("name")
                            if nn:
                                enclosing = node_text(nn, raw)
                                break
                        elif cur.type in ("arrow_function", "function_expression") and cur.parent and cur.parent.type == "variable_declarator":
                            nn = cur.parent.child_by_field_name("name")
                            if nn:
                                enclosing = node_text(nn, raw)
                                break
                        cur = cur.parent
                    if enclosing:
                        s, e = line_span(node)
                        facts.append(
                            Fact(
                                kind="symbol.call",
                                file=relpath,
                                start_line=s,
                                end_line=e,
                                data={"caller": enclosing, "callee": callee},
                                snippet_sha256=snippet_hash(node_text(node, raw)),
                            )
                        )
        return facts


register_extractor(NextJSExtractor())
