"""Extractor protocol and registry."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from kavach.core.models import Fact, ProjectContext, SourceFile


class Extractor(Protocol):
    id: str
    version: str
    languages: set[str]

    def applies(self, file: SourceFile, ctx: ProjectContext) -> bool: ...
    def extract(self, file: SourceFile, ctx: ProjectContext) -> Iterable[Fact]: ...


_REGISTRY: list[Extractor] = []


def register_extractor(ext: Extractor) -> Extractor:
    _REGISTRY.append(ext)
    return ext


def get_extractors() -> list[Extractor]:
    # Ensure built-in extractors are imported
    import kavach.extractors.infra.dotenv  # noqa: F401
    import kavach.extractors.js.express  # noqa: F401
    import kavach.extractors.js.http_client  # noqa: F401
    import kavach.extractors.js.nextjs  # noqa: F401
    import kavach.extractors.js.react  # noqa: F401
    import kavach.extractors.py.fastapi  # noqa: F401
    import kavach.extractors.py.sqlalchemy  # noqa: F401

    return list(_REGISTRY)


def combined_extractor_version(extractors: list[Extractor]) -> str:
    parts = sorted(f"{e.id}@{e.version}" for e in extractors)
    return ";".join(parts)
