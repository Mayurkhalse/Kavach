"""Dotenv key extractor (never reads or stores secret values)."""

from __future__ import annotations

from collections.abc import Iterable

from kavach.core.models import Fact, ProjectContext, SourceFile
from kavach.extractors.base import register_extractor
from kavach.parsing.snippets import snippet_hash


class DotenvExtractor:
    id = "infra.dotenv"
    version = "0.1.0"
    languages = {"dotenv"}

    def applies(self, file: SourceFile, ctx: ProjectContext) -> bool:
        return file.lang == "dotenv"

    def extract(self, file: SourceFile, ctx: ProjectContext) -> Iterable[Fact]:
        lines = file.abs_path.read_text(encoding="utf-8", errors="replace").splitlines()
        facts: list[Fact] = []
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key = stripped.split("=", 1)[0].strip()
            if key.startswith("export "):
                key = key[len("export ") :].strip()
            if key:
                # Never hash or store the value! Hash only the key name.
                facts.append(
                    Fact(
                        kind="config.env_def",
                        file=file.relpath,
                        start_line=idx,
                        end_line=idx,
                        data={"name": key, "value_kind": "literal"},
                        snippet_sha256=snippet_hash(key),
                    )
                )
        return facts


register_extractor(DotenvExtractor())
