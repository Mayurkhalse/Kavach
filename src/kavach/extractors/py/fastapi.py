"""FastAPI route, router mount, Depends/middleware, outbound HTTP, and security signal extractor."""

from __future__ import annotations

import ast
from collections.abc import Iterable

from kavach.core.models import Fact, ProjectContext, SourceFile
from kavach.extractors.base import register_extractor
from kavach.parsing.pyast import (
    expr_to_name,
    extract_url_parts_py,
    get_call_name,
    get_kwarg,
    get_str_constant,
    node_lines,
    parse_python,
)
from kavach.parsing.snippets import looks_like_secret, snippet_hash

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_OUTBOUND_CLIENTS = {"requests", "httpx"}


def _get_source_segment(lines: list[str], start: int, end: int) -> str:
    return "\n".join(lines[max(0, start - 1) : min(len(lines), end)])


class FastAPIExtractor:
    id = "py.fastapi"
    version = "0.1.0"
    languages = {"py"}

    def applies(self, file: SourceFile, ctx: ProjectContext) -> bool:
        return file.lang == "py"

    def extract(self, file: SourceFile, ctx: ProjectContext) -> Iterable[Fact]:
        source = file.abs_path.read_text(encoding="utf-8", errors="replace")
        tree = parse_python(source, file.relpath)
        if tree is None:
            return []
        lines = source.splitlines()
        facts: list[Fact] = []
        router_prefixes: dict[str, str] = {}
        mw_order = 0

        # Track imports and top-level symbols
        for node in tree.body:
            if isinstance(node, ast.Import):
                s, e = node_lines(node)
                sha = snippet_hash(_get_source_segment(lines, s, e))
                for alias in node.names:
                    facts.append(
                        Fact(
                            kind="symbol.import",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "local_name": alias.asname or alias.name,
                                "source": alias.name,
                                "imported_name": "*",
                                "is_type_only": False,
                            },
                            snippet_sha256=sha,
                        )
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                s, e = node_lines(node)
                sha = snippet_hash(_get_source_segment(lines, s, e))
                for alias in node.names:
                    facts.append(
                        Fact(
                            kind="symbol.import",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "local_name": alias.asname or alias.name,
                                "source": node.module,
                                "imported_name": alias.name,
                                "is_type_only": False,
                            },
                            snippet_sha256=sha,
                        )
                    )
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                tgt = node.targets[0]
                if isinstance(tgt, ast.Name) and isinstance(node.value, ast.Call):
                    cname = get_call_name(node.value)
                    if cname.endswith("APIRouter"):
                        pref_n = get_kwarg(node.value, "prefix")
                        pref = get_str_constant(pref_n) if pref_n else ""
                        if pref:
                            router_prefixes[tgt.id] = pref
                seg = _get_source_segment(lines, *node_lines(node))
                if looks_like_secret(seg):
                    s, e = node_lines(node)
                    facts.append(
                        Fact(
                            kind="sec.signal",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={"kind": "hardcoded_secret_candidate"},
                            snippet_sha256=snippet_hash(seg),
                        )
                    )

        # Walk functions and calls
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                s, e = node_lines(node)
                sha = snippet_hash(_get_source_segment(lines, s, e))
                facts.append(
                    Fact(
                        kind="symbol.def",
                        file=file.relpath,
                        start_line=s,
                        end_line=e,
                        data={
                            "name": node.name,
                            "qualname": node.name,
                            "type": "function",
                            "exported": not node.name.startswith("_"),
                        },
                        snippet_sha256=sha,
                    )
                )
                # Check route decorators
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call):
                        cname = get_call_name(dec)
                        if "." in cname:
                            router_ref, method_name = cname.rsplit(".", 1)
                            if method_name in _HTTP_METHODS and dec.args:
                                path_str = get_str_constant(dec.args[0])
                                if path_str is not None:
                                    full_path = router_prefixes.get(router_ref, "") + path_str
                                    ds, de = node_lines(dec)
                                    dsha = snippet_hash(_get_source_segment(lines, ds, de))
                                    facts.append(
                                        Fact(
                                            kind="http.route_def",
                                            file=file.relpath,
                                            start_line=s,
                                            end_line=e,
                                            data={
                                                "method": method_name.upper(),
                                                "path_template": full_path or "/",
                                                "handler_ref": node.name,
                                                "router_ref": router_ref,
                                                "framework": "fastapi",
                                            },
                                            snippet_sha256=dsha,
                                        )
                                    )
                                    # Extract Depends(...) from function defaults and decorator dependencies=
                                    self._extract_depends(
                                        node,
                                        dec,
                                        f"{method_name.upper()}:{router_ref}:{full_path or '/'}",
                                        file.relpath,
                                        lines,
                                        facts,
                                    )

            elif isinstance(node, ast.Call):
                cname = get_call_name(node)
                s, e = node_lines(node)
                seg = _get_source_segment(lines, s, e)
                sha = snippet_hash(seg)

                if cname.endswith(".include_router") and node.args:
                    parent_router = cname.rsplit(".", 1)[0]
                    child_router = expr_to_name(node.args[0])
                    pref_n = get_kwarg(node, "prefix")
                    pref = get_str_constant(pref_n) if pref_n else ""
                    facts.append(
                        Fact(
                            kind="http.router_mount",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "parent_router": parent_router,
                                "child_router": child_router,
                                "prefix": pref or "",
                            },
                            snippet_sha256=sha,
                        )
                    )
                elif cname.endswith(".add_middleware") and node.args:
                    mw_order += 1
                    parent_router = cname.rsplit(".", 1)[0]
                    mw_ref = expr_to_name(node.args[0])
                    facts.append(
                        Fact(
                            kind="http.middleware_use",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "scope": "global",
                                "target": parent_router,
                                "middleware_ref": mw_ref,
                                "order": mw_order,
                            },
                            snippet_sha256=sha,
                        )
                    )
                    if "CORSMiddleware" in mw_ref and '"*"' in seg or "'*'" in seg:
                        facts.append(
                            Fact(
                                kind="sec.signal",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={"kind": "cors_wildcard"},
                                snippet_sha256=sha,
                            )
                        )
                elif cname in ("os.getenv", "os.environ.get") and node.args:
                    env_name = get_str_constant(node.args[0])
                    if env_name:
                        facts.append(
                            Fact(
                                kind="config.env_read",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={
                                    "name": env_name,
                                    "default_present": len(node.args) > 1 or get_kwarg(node, "default") is not None,
                                    "enclosing_symbol": "<module>",
                                },
                                snippet_sha256=sha,
                            )
                        )
                elif "." in cname and cname.split(".", 1)[0] in _OUTBOUND_CLIENTS and node.args:
                    pkg, meth = cname.split(".", 1)
                    if meth in _HTTP_METHODS:
                        has_timeout = get_kwarg(node, "timeout") is not None
                        facts.append(
                            Fact(
                                kind="ext.outbound_call",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={
                                    "host_or_sdk": pkg,
                                    "url_template": extract_url_parts_py(node.args[0]),
                                    "has_timeout": has_timeout,
                                    "enclosing_symbol": "<module>",
                                },
                                snippet_sha256=sha,
                            )
                        )
                elif cname in ("eval", "exec", "os.system", "subprocess.run", "subprocess.Popen"):
                    sig_kind = "eval_use" if cname in ("eval", "exec") else "command_exec"
                    facts.append(
                        Fact(
                            kind="sec.signal",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={"kind": sig_kind},
                            snippet_sha256=sha,
                        )
                    )
                elif cname == "jwt.decode":
                    verify_kw = get_kwarg(node, "options")
                    if verify_kw and "verify_signature" in seg and "False" in seg:
                        facts.append(
                            Fact(
                                kind="sec.signal",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={"kind": "jwt_decode_no_verify"},
                                snippet_sha256=sha,
                            )
                        )

        return facts

    def _extract_depends(
        self,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        dec: ast.Call,
        target: str,
        relpath: str,
        lines: list[str],
        facts: list[Fact],
    ) -> None:
        order = 0
        # Parameter defaults: user=Depends(get_current_user)
        all_defaults = list(fn.args.defaults) + [d for d in fn.args.kw_defaults if d is not None]
        for default in all_defaults:
            if isinstance(default, ast.Call) and get_call_name(default) == "Depends" and default.args:
                dep_ref = expr_to_name(default.args[0])
                s, e = node_lines(default)
                facts.append(
                    Fact(
                        kind="http.middleware_use",
                        file=relpath,
                        start_line=s,
                        end_line=e,
                        data={
                            "scope": "route",
                            "target": target,
                            "middleware_ref": dep_ref,
                            "order": order,
                        },
                        snippet_sha256=snippet_hash(_get_source_segment(lines, s, e)),
                    )
                )
                order += 1
        # Decorator dependencies=[Depends(...)]
        deps_kw = get_kwarg(dec, "dependencies")
        if isinstance(deps_kw, ast.List):
            for elt in deps_kw.elts:
                if isinstance(elt, ast.Call) and get_call_name(elt) == "Depends" and elt.args:
                    dep_ref = expr_to_name(elt.args[0])
                    s, e = node_lines(elt)
                    facts.append(
                        Fact(
                            kind="http.middleware_use",
                            file=relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "scope": "route",
                                "target": target,
                                "middleware_ref": dep_ref,
                                "order": order,
                            },
                            snippet_sha256=snippet_hash(_get_source_segment(lines, s, e)),
                        )
                    )
                    order += 1


register_extractor(FastAPIExtractor())
