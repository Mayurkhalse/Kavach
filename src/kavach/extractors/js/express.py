"""Express.js route, router mount, middleware, and data-access extractor."""

from __future__ import annotations

import re
from collections.abc import Iterable

from tree_sitter import Node

from kavach.core.models import Fact, ProjectContext, SourceFile
from kavach.extractors.base import register_extractor
from kavach.extractors.js.react import _enclosing_function_name
from kavach.parsing.snippets import looks_like_secret, snippet_hash
from kavach.parsing.treesitter import line_span, node_text, parse_js_ts, unquote, walk_nodes

_JS_LANGS = {"js", "jsx", "ts", "tsx"}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "all"}
_SQL_METHODS = {"query", "execute", "raw", "all", "get", "run"}
_EXEC_FUNCS = {"exec", "execSync", "spawn", "spawnSync"}


def _named_args(call_node: Node) -> list[Node]:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return []
    return [c for c in args_node.named_children]


class ExpressExtractor:
    id = "js.express"
    version = "0.1.0"
    languages = _JS_LANGS

    def applies(self, file: SourceFile, ctx: ProjectContext) -> bool:
        return file.lang in self.languages

    def extract(self, file: SourceFile, ctx: ProjectContext) -> Iterable[Fact]:
        raw = file.abs_path.read_bytes()
        root = parse_js_ts(raw, file.lang)
        facts: list[Fact] = []
        mw_order = 0

        for node in walk_nodes(root):
            if node.type == "lexical_declaration" or node.type == "variable_declaration":
                txt = node_text(node, raw)
                if looks_like_secret(txt):
                    s, e = line_span(node)
                    facts.append(
                        Fact(
                            kind="sec.signal",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={"kind": "hardcoded_secret_candidate"},
                            snippet_sha256=snippet_hash(txt),
                        )
                    )
                continue

            if node.type != "call_expression":
                continue
            fn_node = node.child_by_field_name("function")
            if fn_node is None:
                continue
            fn_text = node_text(fn_node, raw)
            args = _named_args(node)
            s, e = line_span(node)
            call_txt = node_text(node, raw)
            sha = snippet_hash(call_txt)
            enclosing = _enclosing_function_name(node, raw) or "<module>"

            # Check app.get('/path', ...mw, handler) or router.post('/path', handler)
            if "." in fn_text:
                obj_name, method_name = fn_text.rsplit(".", 1)
                if method_name in _HTTP_METHODS and args and args[0].type in ("string", "template_string"):
                    path_str = unquote(node_text(args[0], raw))
                    handler_ref = self._handler_name(args[-1], raw) if len(args) >= 2 else "<inline>"
                    facts.append(
                        Fact(
                            kind="http.route_def",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "method": method_name.upper(),
                                "path_template": path_str,
                                "handler_ref": handler_ref,
                                "router_ref": obj_name,
                                "framework": "express",
                            },
                            snippet_sha256=sha,
                        )
                    )
                    # Any intermediate args between path and handler are route-level middlewares
                    for idx, mw_arg in enumerate(args[1:-1]):
                        mw_ref = self._mw_name(mw_arg, raw)
                        facts.append(
                            Fact(
                                kind="http.middleware_use",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={
                                    "scope": "route",
                                    "target": f"{method_name.upper()}:{obj_name}:{path_str}",
                                    "middleware_ref": mw_ref,
                                    "order": idx,
                                },
                                snippet_sha256=sha,
                            )
                        )
                elif method_name == "use" and args:
                    mw_order += 1
                    if args[0].type in ("string", "template_string") and len(args) >= 2:
                        prefix = unquote(node_text(args[0], raw))
                        target_arg = args[-1]
                        target_name = node_text(target_arg, raw)
                        # Heuristic: if target_arg is an identifier ending in Router/Routes or imported, emit router_mount
                        if target_arg.type == "identifier" and (
                            "router" in target_name.lower() or "route" in target_name.lower()
                        ):
                            facts.append(
                                Fact(
                                    kind="http.router_mount",
                                    file=file.relpath,
                                    start_line=s,
                                    end_line=e,
                                    data={
                                        "parent_router": obj_name,
                                        "child_router": target_name,
                                        "prefix": prefix,
                                    },
                                    snippet_sha256=sha,
                                )
                            )
                        else:
                            for mw_arg in args[1:]:
                                facts.append(
                                    Fact(
                                        kind="http.middleware_use",
                                        file=file.relpath,
                                        start_line=s,
                                        end_line=e,
                                        data={
                                            "scope": "router",
                                            "target": f"{obj_name}:{prefix}",
                                            "middleware_ref": self._mw_name(mw_arg, raw),
                                            "order": mw_order,
                                        },
                                        snippet_sha256=sha,
                                    )
                                )
                    else:
                        for mw_arg in args:
                            facts.append(
                                Fact(
                                    kind="http.middleware_use",
                                    file=file.relpath,
                                    start_line=s,
                                    end_line=e,
                                    data={
                                        "scope": "global",
                                        "target": obj_name,
                                        "middleware_ref": self._mw_name(mw_arg, raw),
                                        "order": mw_order,
                                    },
                                    snippet_sha256=sha,
                                )
                            )

                # SQL / ORM query detection
                if method_name in _SQL_METHODS and args:
                    first_arg = args[0]
                    uses_interp = first_arg.type in ("template_string", "binary_expression")
                    arg_txt = node_text(first_arg, raw)
                    if "SELECT " in arg_txt.upper() or "INSERT " in arg_txt.upper() or "UPDATE " in arg_txt.upper() or "DELETE " in arg_txt.upper():
                        op = "read" if arg_txt.lstrip("`'\" ").upper().startswith("SELECT") else "write"
                        table = self._guess_table(arg_txt)
                        facts.append(
                            Fact(
                                kind="data.query",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={
                                    "model_or_table": table,
                                    "op": op,
                                    "is_raw": True,
                                    "uses_interpolation": uses_interp,
                                    "enclosing_symbol": enclosing,
                                },
                                snippet_sha256=sha,
                            )
                        )
                        if uses_interp:
                            facts.append(
                                Fact(
                                    kind="sec.signal",
                                    file=file.relpath,
                                    start_line=s,
                                    end_line=e,
                                    data={"kind": "raw_sql_interpolation", "enclosing_symbol": enclosing},
                                    snippet_sha256=sha,
                                )
                            )

                # Command execution
                if method_name in _EXEC_FUNCS:
                    facts.append(
                        Fact(
                            kind="sec.signal",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={"kind": "command_exec", "enclosing_symbol": enclosing},
                            snippet_sha256=sha,
                        )
                    )

                # JWT decode without verify
                if fn_text == "jwt.decode":
                    facts.append(
                        Fact(
                            kind="sec.signal",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={"kind": "jwt_decode_no_verify", "enclosing_symbol": enclosing},
                            snippet_sha256=sha,
                        )
                    )

            # CORS wildcard check
            if fn_text == "cors" and ("*" in call_txt or not args):
                facts.append(
                    Fact(
                        kind="sec.signal",
                        file=file.relpath,
                        start_line=s,
                        end_line=e,
                        data={"kind": "cors_wildcard", "enclosing_symbol": enclosing},
                        snippet_sha256=sha,
                    )
                )

        return facts

    @staticmethod
    def _handler_name(arg: Node, raw: bytes) -> str:
        if arg.type == "identifier":
            return node_text(arg, raw)
        if arg.type == "member_expression":
            return node_text(arg, raw)
        s, _ = line_span(arg)
        return f"<inline:L{s}>"

    @staticmethod
    def _mw_name(arg: Node, raw: bytes) -> str:
        txt = node_text(arg, raw)
        if "(" in txt:
            return txt.split("(", 1)[0].strip()
        return txt.strip()

    @staticmethod
    def _guess_table(sql: str) -> str:
        m = re.search(r"(?:FROM|INTO|UPDATE)\s+([a-zA-Z_][a-zA-Z0-9_]*)", sql, re.IGNORECASE)
        return m.group(1) if m else "sql_db"


register_extractor(ExpressExtractor())
