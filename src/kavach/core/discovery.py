"""Repository file discovery, hashing, and framework detection."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pathspec

from kavach.core.config import KavachConfig
from kavach.core.models import ProjectContext, SourceFile

ALWAYS_SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".kavach",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}

EXT_TO_LANG: dict[str, str] = {
    ".ts": "ts",
    ".tsx": "tsx",
    ".js": "js",
    ".jsx": "jsx",
    ".mjs": "js",
    ".cjs": "js",
    ".py": "py",
}


def _detect_lang(path: Path) -> str | None:
    name = path.name
    if name in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "nginx.conf"):
        return "infra"
    if name.startswith(".env"):
        return "dotenv"
    if name == "package.json":
        return "manifest"
    if name in ("pyproject.toml", "requirements.txt") or (
        name.startswith("requirements") and name.endswith(".txt")
    ):
        return "manifest"
    if name in ("vite.config.ts", "vite.config.js", "next.config.js", "next.config.mjs", "next.config.ts"):
        return "config"
    if name == "tsconfig.json":
        return "tsconfig"
    ext = path.suffix.lower()
    if ext in EXT_TO_LANG:
        return EXT_TO_LANG[ext]
    if ext in (".yaml", ".yml") and "openapi" in name.lower():
        return "openapi"
    if ext == ".json" and "openapi" in name.lower():
        return "openapi"
    if ext == ".graphql" or ext == ".gql":
        return "graphql"
    return None


def _load_ignore_spec(repo_root: Path, extra_excludes: list[str]) -> pathspec.PathSpec[Any]:
    patterns: list[str] = list(extra_excludes)
    for ignore_name in (".gitignore", ".kavachignore"):
        ignore_file = repo_root / ignore_name
        if ignore_file.is_file():
            try:
                lines = ignore_file.read_text(encoding="utf-8", errors="replace").splitlines()
                patterns.extend(lines)
            except OSError:
                pass
    return pathspec.PathSpec.from_lines("gitignore", patterns)


def _blake2b_bytes(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=16).hexdigest()


def _detect_frameworks(repo_root: Path, languages: set[str]) -> set[str]:
    frameworks: set[str] = set()

    # Check package.json files (root and immediate subdirs like frontend/backend)
    pkg_candidates = [repo_root / "package.json"]
    for child in repo_root.iterdir() if repo_root.is_dir() else []:
        if child.is_dir() and child.name not in ALWAYS_SKIP_DIRS:
            pkg = child / "package.json"
            if pkg.is_file():
                pkg_candidates.append(pkg)

    for pkg_path in pkg_candidates:
        if not pkg_path.is_file():
            continue
        try:
            data = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        deps: dict[str, str] = {}
        deps.update(data.get("dependencies") or {})
        deps.update(data.get("devDependencies") or {})
        if "react" in deps:
            frameworks.add("react")
        if "next" in deps:
            frameworks.add("nextjs")
        if "express" in deps:
            frameworks.add("express")
        if "fastify" in deps:
            frameworks.add("fastify")
        if "@nestjs/core" in deps:
            frameworks.add("nestjs")
        if "prisma" in deps or "@prisma/client" in deps:
            frameworks.add("prisma")
        if "mongoose" in deps:
            frameworks.add("mongoose")

    # Check pyproject.toml & requirements*.txt
    py_candidates = [repo_root / "pyproject.toml", repo_root / "requirements.txt"]
    for child in repo_root.iterdir() if repo_root.is_dir() else []:
        if child.is_dir() and child.name not in ALWAYS_SKIP_DIRS:
            for fname in ("pyproject.toml", "requirements.txt"):
                p = child / fname
                if p.is_file():
                    py_candidates.append(p)

    for py_path in py_candidates:
        if not py_path.is_file():
            continue
        text = py_path.read_text(encoding="utf-8", errors="replace").lower()
        if "fastapi" in text:
            frameworks.add("fastapi")
        if "flask" in text:
            frameworks.add("flask")
        if "djangorestframework" in text:
            frameworks.add("drf")
        if "django" in text:
            frameworks.add("django")
        if "sqlalchemy" in text:
            frameworks.add("sqlalchemy")
        if "celery" in text:
            frameworks.add("celery")

    # Fallback inference from languages if no manifest found
    if not frameworks:
        if "py" in languages:
            frameworks.add("python")
        if languages & {"js", "ts", "jsx", "tsx"}:
            frameworks.add("js")

    return frameworks


def _is_minified_or_generated(raw: bytes) -> bool:
    head = raw[:512]
    if b"@generated" in head or b"DO NOT EDIT" in head:
        return True
    first_nl = raw.find(b"\n")
    return bool(first_nl > 2000 or (first_nl == -1 and len(raw) > 2000))


def discover_repo(repo_root: Path, config: KavachConfig) -> tuple[list[SourceFile], ProjectContext]:
    """Walk repo_root, apply ignore rules and size caps, hash files, and build ProjectContext."""
    resolved_root = repo_root.resolve()
    spec = _load_ignore_spec(resolved_root, config.scan.exclude)
    files: list[SourceFile] = []
    languages: set[str] = set()
    skipped = 0

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        # Prune skipped directories in-place
        pruned: list[str] = []
        for d in dirnames:
            if d in ALWAYS_SKIP_DIRS:
                continue
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                continue
            rel_d = full_d.relative_to(resolved_root).as_posix() + "/"
            if spec.match_file(rel_d):
                continue
            pruned.append(d)
        dirnames[:] = sorted(pruned)

        for fname in sorted(filenames):
            abs_f = Path(dirpath) / fname
            if abs_f.is_symlink():
                try:
                    target = abs_f.resolve(strict=True)
                    target.relative_to(resolved_root)
                except (OSError, ValueError):
                    skipped += 1
                    continue

            rel_f = abs_f.relative_to(resolved_root).as_posix()
            if spec.match_file(rel_f):
                skipped += 1
                continue

            lang = _detect_lang(abs_f)
            if lang is None:
                continue

            try:
                size = abs_f.stat().st_size
                if size > config.scan.max_file_bytes:
                    skipped += 1
                    continue
                raw = abs_f.read_bytes()
            except OSError:
                skipped += 1
                continue

            if lang in ("js", "ts", "jsx", "tsx") and _is_minified_or_generated(raw):
                skipped += 1
                continue

            languages.add(lang)
            files.append(
                SourceFile(
                    relpath=rel_f,
                    abs_path=abs_f,
                    lang=lang,
                    hash=_blake2b_bytes(raw),
                    size=size,
                )
            )

    frameworks = _detect_frameworks(resolved_root, languages)
    if config.project.stacks and config.project.stacks != ["auto"]:
        frameworks.update(config.project.stacks)

    proxies = [{"from": p.from_prefix, "to": p.to} for p in config.api.proxies]
    ctx = ProjectContext(
        repo_root=resolved_root,
        name=config.project.name,
        languages=languages,
        frameworks=frameworks,
        base_url_env=config.api.base_url_env,
        client_wrappers=config.api.client_wrappers,
        proxies=proxies,
    )
    return files, ctx
