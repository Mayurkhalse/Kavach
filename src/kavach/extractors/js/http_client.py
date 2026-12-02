"""JS/TS HTTP client call extractor (fetch, axios, ky)."""

from __future__ import annotations

from collections.abc import Iterable

from tree_sitter import Node

from kavach.core.models import Fact, ProjectContext, SourceFile
from kavach.extractors.base import register_extractor
from kavach.extractors.js.react import _enclosing_function_name
from kavach.parsing.snippets import snippet_hash
from kavach.parsing.treesitter import line_span, node_text, parse_js_ts, unquote, walk_nodes

_JS_LANGS = {"js", "jsx", "ts", "tsx"}
_AXIOS_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def extract_url_parts_js(node: Node, raw: bytes) -> list[dict[str, str]]:
    """Convert a JS string, template literal, or binary `+` expression into url_template parts."""
    if node.type == "string":
        return [{"kind": "lit", "value": unquote(node_text(node, raw))}]
    if node.type == "template_string":
        parts: list[dict[str, str]] = []
        for child in node.children:
            if child.type == "string_fragment":
                parts.append({"kind": "lit", "value": node_text(child, raw)})
            elif child.type == "template_substitution":
                parts.append({"kind": "expr", "value": node_text(child, raw).strip("${} ")})
        return parts or [{"kind": "lit", "value": ""}]
    if node.type == "binary_expression":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        out: list[dict[str, str]] = []
        if left is not None:
            out.extend(extract_url_parts_js(left, raw))
        if right is not None:
            out.extend(extract_url_parts_js(right, raw))
        return out
    return [{"kind": "expr", "value": node_text(node, raw)}]


def _named_args(call_node: Node) -> list[Node]:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return []
    return [c for c in args_node.named_children]


def _extract_method_from_options(opt_node: Node, raw: bytes) -> str:
    txt = node_text(opt_node, raw)
    for m in ("POST", "PUT", "PATCH", "DELETE", "GET", "HEAD", "OPTIONS"):
        if f"'{m}'" in txt or f'"{m}"' in txt or f"'{m.lower()}'" in txt or f'"{m.lower()}"' in txt:
            return m
    return "GET"


class JSHttpClientExtractor:
    id = "js.http_client"
    version = "0.1.0"
    languages = _JS_LANGS

    def applies(self, file: SourceFile, ctx: ProjectContext) -> bool:
        return file.lang in self.languages

    def extract(self, file: SourceFile, ctx: ProjectContext) -> Iterable[Fact]:
        raw = file.abs_path.read_bytes()
        root = parse_js_ts(raw, file.lang)
        facts: list[Fact] = []

        for node in walk_nodes(root):
            if node.type != "call_expression":
                continue
            fn_node = node.child_by_field_name("function")
            if fn_node is None:
                continue
            fn_text = node_text(fn_node, raw)
            args = _named_args(node)
            s, e = line_span(node)
            sha = snippet_hash(node_text(node, raw))
            enclosing = _enclosing_function_name(node, raw) or "<module>"

            if fn_text == "fetch" and args:
                url_parts = extract_url_parts_js(args[0], raw)
                method = "GET"
                has_auth = False
                if len(args) > 1:
                    method = _extract_method_from_options(args[1], raw)
                    has_auth = "Authorization" in node_text(args[1], raw)
                facts.append(
                    Fact(
                        kind="http.client_call",
                        file=file.relpath,
                        start_line=s,
                        end_line=e,
                        data={
                            "method": method,
                            "url_template": url_parts,
                            "client": "fetch",
                            "enclosing_symbol": enclosing,
                            "has_auth_header": has_auth,
                        },
                        snippet_sha256=sha,
                    )
                )
            elif fn_text.startswith("axios."):
                sub = fn_text.split(".", 1)[1]
                if sub in _AXIOS_METHODS and args:
                    url_parts = extract_url_parts_js(args[0], raw)
                    has_auth = "Authorization" in node_text(node, raw)
                    facts.append(
                        Fact(
                            kind="http.client_call",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "method": sub.upper(),
                                "url_template": url_parts,
                                "client": "axios",
                                "enclosing_symbol": enclosing,
                                "has_auth_header": has_auth,
                            },
                            snippet_sha256=sha,
                        )
                    )
            elif fn_text in ("eval", "Function"):
                facts.append(
                    Fact(
                        kind="sec.signal",
                        file=file.relpath,
                        start_line=s,
                        end_line=e,
                        data={"kind": "eval_use", "enclosing_symbol": enclosing},
                        snippet_sha256=sha,
                    )
                )
        return facts


register_extractor(JSHttpClientExtractor())
