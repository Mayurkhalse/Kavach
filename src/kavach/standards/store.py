"""OpenCRE-grounded standards store and lockfile management."""

from __future__ import annotations

import gzip
import hashlib
import json
import tomllib
from importlib import resources
from pathlib import Path

from pydantic import BaseModel, Field

from kavach.core.errors import StandardsMissingError


class StandardRef(BaseModel):
    standard: str
    section_id: str
    name: str | None = None
    hyperlink: str | None = None
    version: str | None = None
    level: str | None = None


class CRE(BaseModel):
    cre_id: str
    name: str
    description: str | None = None
    links: list[StandardRef] = Field(default_factory=list)
    related: list[str] = Field(default_factory=list)


class StandardsLock(BaseModel):
    source: str = "bundled-opencre-snapshot"
    fetched_at: str = "2026-12-02T00:00:00Z"
    sha256: str = ""
    cre_count: int = 0
    asvs_pin: str = "5.0.0"
    cwe_pin: str = "latest-in-snapshot"


class StandardsStore:
    """In-memory queryable store backed by the bundled or synced OpenCRE JSON.gz snapshot."""

    def __init__(self, cres: dict[str, CRE], lock: StandardsLock) -> None:
        self._cres = cres
        self._lock = lock

    @classmethod
    def load(cls, repo_root: Path | None = None, mode: str = "bundled") -> StandardsStore:
        raw_bytes: bytes | None = None
        source = "bundled-opencre-snapshot"

        if repo_root is not None and mode == "synced":
            local_snap = repo_root / ".kavach" / "standards" / "opencre_snapshot.json.gz"
            if local_snap.is_file():
                raw_bytes = local_snap.read_bytes()
                source = "local-synced"

        if raw_bytes is None:
            try:
                raw_bytes = (
                    resources.files("kavach.standards.data")
                    .joinpath("opencre_snapshot.json.gz")
                    .read_bytes()
                )
            except Exception as exc:
                raise StandardsMissingError(f"Bundled OpenCRE snapshot missing: {exc}") from exc

        sha = hashlib.sha256(raw_bytes).hexdigest()
        data = json.loads(gzip.decompress(raw_bytes).decode("utf-8"))
        cres: dict[str, CRE] = {}
        for item in data.get("cres", []):
            c = CRE.model_validate(item)
            cres[c.cre_id] = c

        lock = StandardsLock(
            source=data.get("source", source),
            fetched_at=data.get("fetched_at", "2026-12-02T00:00:00Z"),
            sha256=sha,
            cre_count=len(cres),
        )
        if repo_root is not None:
            lock_path = repo_root / ".kavach" / "standards.lock"
            if lock_path.is_file():
                try:
                    ldata = tomllib.loads(lock_path.read_text(encoding="utf-8"))
                    pins = ldata.get("pins", {})
                    lock.asvs_pin = str(pins.get("asvs", lock.asvs_pin))
                except Exception:
                    pass
        return cls(cres, lock)

    def get_cre(self, cre_id: str) -> CRE:
        cre = self._cres.get(cre_id)
        if cre is None:
            raise StandardsMissingError(f"CRE '{cre_id}' not found in pinned snapshot")
        return cre

    def has_cre(self, cre_id: str) -> bool:
        return cre_id in self._cres

    def refs_for(self, cre_id: str, standard: str | None = None) -> list[StandardRef]:
        cre = self.get_cre(cre_id)
        if standard is None:
            return list(cre.links)
        s_low = standard.lower()
        return [r for r in cre.links if r.standard.lower() == s_low]

    def cres_for_standard(self, standard: str, section_id: str) -> list[CRE]:
        s_low = standard.lower()
        sec_low = section_id.lower()
        out: list[CRE] = []
        for cre in self._cres.values():
            for link in cre.links:
                if link.standard.lower() == s_low and sec_low in link.section_id.lower():
                    out.append(cre)
                    break
        return out

    def search(self, text: str, limit: int = 20) -> list[CRE]:
        q = text.lower()
        out: list[CRE] = []
        for cre in self._cres.values():
            if q in cre.cre_id.lower() or q in cre.name.lower() or (cre.description and q in cre.description.lower()):
                out.append(cre)
                if len(out) >= limit:
                    break
        return out

    def lock(self) -> StandardsLock:
        return self._lock

    def write_lock(self, repo_root: Path) -> Path:
        lock_path = repo_root / ".kavach" / "standards.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        content = f"""[snapshot]
source = "{self._lock.source}"
fetched_at = "{self._lock.fetched_at}"
sha256 = "{self._lock.sha256}"
cre_count = {self._lock.cre_count}

[pins]
asvs = "{self._lock.asvs_pin}"
cwe = "{self._lock.cwe_pin}"
"""
        lock_path.write_text(content, encoding="utf-8")
        return lock_path
