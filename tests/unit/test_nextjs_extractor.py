"""Unit & negative tests for Next.js App Router extractor (§6)."""

from __future__ import annotations

from pathlib import Path

import pytest

from kavach.core.config import KavachConfig
from kavach.core.discovery import discover_repo
from kavach.core.errors import PathGuardError
from kavach.core.models import ProjectContext, SourceFile
from kavach.extractors.js.http_client import JSHttpClientExtractor
from kavach.extractors.js.nextjs import NextJSExtractor, app_router_path_from_file
from kavach.mcp.guards import safe_repo_path
from kavach.resolvers.urlnorm import canonicalise_path


def _run_next(tmp_path: Path, relpath: str, code: str, lang: str = "ts") -> list[dict[str, object]]:
    f = tmp_path / relpath
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(code, encoding="utf-8")
    sf = SourceFile(relpath=relpath, abs_path=f, lang=lang, hash="h1", size=len(code))
    ctx = ProjectContext(repo_root=tmp_path, name="test", frameworks={"nextjs"})
    return [fact.model_dump() for fact in NextJSExtractor().extract(sf, ctx)]


def test_app_router_path_normalization_groups_and_catchalls() -> None:
    assert app_router_path_from_file("app/api/users/route.ts") == "/api/users"
    assert app_router_path_from_file("src/app/(auth)/api/users/[id]/route.ts") == "/api/users/[id]"
    assert app_router_path_from_file("app/@modal/api/files/[...slug]/route.js") == "/api/files/[...slug]"
    assert app_router_path_from_file("src/app/api/docs/[[...slug]]/route.ts") == "/api/docs/[[...slug]]"

    assert canonicalise_path("/api/users/[id]")[0] == "/api/users/{}"
    assert canonicalise_path("/api/files/[...slug]")[0] == "/api/files/{**}"
    assert canonicalise_path("/api/docs/[[...slug]]")[0] == "/api/docs/{**}"


def test_route_handler_methods_const_and_reexport(tmp_path: Path) -> None:
    code = """
export async function GET() { return null; }
export const POST = async () => null;
export const PUT = async () => null;
export const PATCH = async () => null;
export const DELETE = async () => null;
export const HEAD = async () => null;
export const OPTIONS = async () => null;
export const dynamic = "force-dynamic";
function myHandler() {}
export { myHandler as CUSTOM_NOT_HTTP };
"""
    facts = _run_next(tmp_path, "src/app/api/items/[id]/route.ts", code, lang="ts")
    routes = [f["data"] for f in facts if f["kind"] == "http.route_def"]
    methods = {r["method"] for r in routes}  # type: ignore[index]
    assert methods == {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def test_fetch_and_axios_extraction_in_nextjs_component(tmp_path: Path) -> None:
    code = """
import axios from "axios";
export function ClientComp() {
  fetch("/api/items/1");
  axios.post("/api/items/2", { a: 1 });
}
"""
    f = tmp_path / "src/app/comp.tsx"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(code, encoding="utf-8")
    sf = SourceFile(relpath="src/app/comp.tsx", abs_path=f, lang="tsx", hash="h", size=len(code))
    ctx = ProjectContext(repo_root=tmp_path, name="test", frameworks={"nextjs"})
    calls = [fact.data for fact in JSHttpClientExtractor().extract(sf, ctx) if fact.kind == "http.client_call"]
    assert len(calls) == 2
    assert {c["client"] for c in calls} == {"fetch", "axios"}


def test_next_config_rewrites_redirects_and_dynamic_unresolved(tmp_path: Path) -> None:
    static_cfg = """
export default {
  basePath: "/app",
  async rewrites() {
    return [{ source: "/api/py/:path*", destination: "http://localhost:8000/:path*" }];
  },
  async redirects() {
    return [{ source: "/old", destination: "/new", permanent: true }];
  },
};
"""
    facts = _run_next(tmp_path, "next.config.mjs", static_cfg, lang="config")
    proxies = [f["data"] for f in facts if f["kind"] == "infra.proxy"]
    assert len(proxies) == 2
    assert proxies[0]["kind"] == "rewrite"  # type: ignore[index]
    assert proxies[0]["base_path"] == "/app"  # type: ignore[index]
    assert proxies[1]["kind"] == "redirect"  # type: ignore[index]

    dynamic_cfg = """
export default {
  async rewrites() {
    return getDynamicRewrites();
  },
};
"""
    dfacts = _run_next(tmp_path, "next.config.js", dynamic_cfg, lang="config")
    assert any(f["kind"] == "unresolved.config" for f in dfacts)


def test_middleware_classification_does_not_assume_authn(tmp_path: Path) -> None:
    non_auth_mw = """
export function middleware(req) {
  return NextResponse.next();
}
export const config = { matcher: ["/api/:path*"] };
"""
    facts1 = _run_next(tmp_path, "src/middleware.ts", non_auth_mw, lang="ts")
    mw1 = [f["data"] for f in facts1 if f["kind"] == "http.middleware_use"][0]
    assert mw1["category_hint"] == "other"  # type: ignore[index]

    auth_mw = """
export function middleware(req) {
  const token = req.cookies.get("session");
  if (!token) return new Response("Unauthorized", { status: 401 });
}
export const config = { matcher: "/api/private/:path*" };
"""
    facts2 = _run_next(tmp_path, "middleware.js", auth_mw, lang="js")
    mw2 = [f["data"] for f in facts2 if f["kind"] == "http.middleware_use"][0]
    assert mw2["category_hint"] == "authn"  # type: ignore[index]
    assert mw2["target"] == ["/api/private/:path*"]  # type: ignore[index]


def test_server_actions_extracted_without_fake_endpoints(tmp_path: Path) -> None:
    code = """
"use server";
export async function submitOrder(formData) {
  return { ok: true };
}
"""
    facts = _run_next(tmp_path, "src/app/actions.ts", code, lang="ts")
    assert any(f["kind"] == "nextjs.server_action" for f in facts)
    assert not any(f["kind"] == "http.route_def" for f in facts)


def test_negative_invalid_route_oversized_and_outside_root(tmp_path: Path) -> None:
    # Syntax-broken route file yields no crash and no routes
    facts = _run_next(tmp_path, "src/app/api/broken/route.ts", "export function {{{", lang="ts")
    assert facts == []

    # Oversized file skipped by discovery
    big = tmp_path / "src/app/api/big/route.ts"
    big.parent.mkdir(parents=True, exist_ok=True)
    big.write_text("export async function GET() {}\n" * 1000, encoding="utf-8")
    cfg = KavachConfig()
    cfg.scan.max_file_bytes = 100
    files, _ = discover_repo(tmp_path, cfg)
    assert all(f.relpath != "src/app/api/big/route.ts" for f in files)

    # Path outside repo root rejected
    with pytest.raises(PathGuardError):
        safe_repo_path(tmp_path, "../outside.ts")
