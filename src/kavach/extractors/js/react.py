"""JS/TS/JSX/TSX React component, hook, symbol, and import extractor."""

from __future__ import annotations

from collections.abc import Iterable

from tree_sitter import Node

from kavach.core.models import Fact, ProjectContext, SourceFile
from kavach.extractors.base import register_extractor
from kavach.parsing.snippets import snippet_hash
from kavach.parsing.treesitter import line_span, node_text, parse_js_ts, unquote, walk_nodes

_JS_LANGS = {"js", "jsx", "ts", "tsx"}


def _enclosing_function_name(node: Node, source: bytes) -> str | None:
    cur = node.parent
    while cur is not None:
        if cur.type in ("function_declaration", "generator_function_declaration"):
            name_node = cur.child_by_field_name("name")
            if name_node is not None:
                return node_text(name_node, source)
        elif cur.type in ("arrow_function", "function_expression"):
            parent = cur.parent
            if parent is not None and parent.type == "variable_declarator":
                name_node = parent.child_by_field_name("name")
                if name_node is not None:
                    return node_text(name_node, source)
        elif cur.type == "method_definition":
            name_node = cur.child_by_field_name("name")
            if name_node is not None:
                return node_text(name_node, source)
        cur = cur.parent
    return None


def _contains_jsx(node: Node) -> bool:
    for n in walk_nodes(node):
        if n.type in ("jsx_element", "jsx_self_closing_element", "jsx_fragment"):
            return True
    return False


class ReactJSExtractor:
    id = "js.react"
    version = "0.1.0"
    languages = _JS_LANGS

    def applies(self, file: SourceFile, ctx: ProjectContext) -> bool:
        return file.lang in self.languages

    def extract(self, file: SourceFile, ctx: ProjectContext) -> Iterable[Fact]:
        raw = file.abs_path.read_bytes()
        root = parse_js_ts(raw, file.lang)
        facts: list[Fact] = []

        for node in walk_nodes(root):
            if node.type == "import_statement":
                facts.extend(self._extract_import(node, raw, file.relpath))
            elif node.type == "function_declaration":
                name_n = node.child_by_field_name("name")
                if name_n:
                    name = node_text(name_n, raw)
                    facts.extend(self._emit_symbol_or_component(node, name, raw, file.relpath))
            elif node.type == "variable_declarator":
                name_n = node.child_by_field_name("name")
                val_n = node.child_by_field_name("value")
                if name_n and val_n and val_n.type in ("arrow_function", "function_expression", "call_expression"):
                    name = node_text(name_n, raw)
                    facts.extend(self._emit_symbol_or_component(node, name, raw, file.relpath))
            elif node.type in ("jsx_opening_element", "jsx_self_closing_element"):
                name_n = node.child_by_field_name("name")
                if name_n:
                    tag = node_text(name_n, raw)
                    if tag and tag[0].isupper():
                        parent = _enclosing_function_name(node, raw) or "<module>"
                        s, e = line_span(node)
                        facts.append(
                            Fact(
                                kind="ui.component_use",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={"parent": parent, "child_local_name": tag},
                                snippet_sha256=snippet_hash(node_text(node, raw)),
                            )
                        )
            elif node.type == "call_expression":
                fn_n = node.child_by_field_name("function")
                if fn_n:
                    fn_name = node_text(fn_n, raw)
                    if fn_name.startswith("use") and len(fn_name) > 3 and fn_name[3].isupper():
                        parent = _enclosing_function_name(node, raw) or "<module>"
                        s, e = line_span(node)
                        facts.append(
                            Fact(
                                kind="ui.hook_use",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={"component": parent, "hook": fn_name},
                                snippet_sha256=snippet_hash(node_text(node, raw)),
                            )
                        )
            elif node.type == "member_expression":
                text = node_text(node, raw)
                if text.startswith("process.env.") or text.startswith("import.meta.env."):
                    env_name = text.split(".")[-1]
                    if env_name.isidentifier():
                        s, e = line_span(node)
                        facts.append(
                            Fact(
                                kind="config.env_read",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={
                                    "name": env_name,
                                    "default_present": False,
                                    "enclosing_symbol": _enclosing_function_name(node, raw) or "<module>",
                                },
                                snippet_sha256=snippet_hash(text),
                            )
                        )
        return facts

    def _emit_symbol_or_component(
        self, node: Node, name: str, raw: bytes, relpath: str
    ) -> list[Fact]:
        s, e = line_span(node)
        sha = snippet_hash(node_text(node, raw))
        is_exported = node.parent is not None and "export" in node.parent.type
        is_hook = name.startswith("use") and len(name) > 3 and name[3].isupper()
        is_component = bool(name and name[0].isupper() and _contains_jsx(node))

        sym_type = "component" if is_component else ("hook" if is_hook else "function")
        out = [
            Fact(
                kind="symbol.def",
                file=relpath,
                start_line=s,
                end_line=e,
                data={"name": name, "qualname": name, "type": sym_type, "exported": is_exported},
                snippet_sha256=sha,
            )
        ]
        if is_component:
            out.append(
                Fact(
                    kind="ui.component_def",
                    file=relpath,
                    start_line=s,
                    end_line=e,
                    data={"name": name, "is_default_export": False, "kind": "function"},
                    snippet_sha256=sha,
                )
            )
        return out

    def _extract_import(self, node: Node, raw: bytes, relpath: str) -> list[Fact]:
        s, e = line_span(node)
        sha = snippet_hash(node_text(node, raw))
        src_n = node.child_by_field_name("source")
        if src_n is None:
            return []
        source_mod = unquote(node_text(src_n, raw))
        facts: list[Fact] = []
        is_type = "import type " in node_text(node, raw)

        for child in walk_nodes(node):
            if child.type == "import_specifier":
                name_n = child.child_by_field_name("name")
                alias_n = child.child_by_field_name("alias")
                imported = node_text(name_n, raw) if name_n else ""
                local = node_text(alias_n, raw) if alias_n else imported
                if local:
                    facts.append(
                        Fact(
                            kind="symbol.import",
                            file=relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "local_name": local,
                                "source": source_mod,
                                "imported_name": imported,
                                "is_type_only": is_type,
                            },
                            snippet_sha256=sha,
                        )
                    )
            elif child.type == "identifier" and child.parent and child.parent.type == "import_clause":
                local = node_text(child, raw)
                facts.append(
                    Fact(
                        kind="symbol.import",
                        file=relpath,
                        start_line=s,
                        end_line=e,
                        data={
                            "local_name": local,
                            "source": source_mod,
                            "imported_name": "default",
                            "is_type_only": is_type,
                        },
                        snippet_sha256=sha,
                    )
                )
        return facts


register_extractor(ReactJSExtractor())
