"""SQLite graph & fact store (`graph.sqlite`)."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from kavach import __schema_version__, __version__
from kavach.core.models import Edge, EdgeKind, Evidence, Fact, Node, NodeKind, UnresolvedItem


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class GraphStore:
    """Manages persistence of files, facts, nodes, edges, unresolved items, and audit state."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        schema_sql = resources.files("kavach.graph").joinpath("schema.sql").read_text(encoding="utf-8")
        self.conn.executescript(schema_sql)
        self.set_meta("schema_version", __schema_version__)
        self.set_meta("kavach_version", __version__)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> GraphStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    # -- Meta -----------------------------------------------------------------

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return str(row["value"]) if row else default

    # -- Files & Facts --------------------------------------------------------

    def get_indexed_files(self) -> dict[str, tuple[str, str]]:
        """Return {relpath: (hash, extractor_ver)}."""
        rows = self.conn.execute("SELECT path, hash, extractor_ver FROM files").fetchall()
        return {str(r["path"]): (str(r["hash"]), str(r["extractor_ver"])) for r in rows}

    def upsert_file(
        self, path: str, lang: str, file_hash: str, size: int, extractor_ver: str
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO files(path, lang, hash, size, extractor_ver, indexed_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
              lang=excluded.lang,
              hash=excluded.hash,
              size=excluded.size,
              extractor_ver=excluded.extractor_ver,
              indexed_at=excluded.indexed_at
            """,
            (path, lang, file_hash, size, extractor_ver, _utc_now()),
        )

    def delete_file(self, path: str) -> None:
        self.conn.execute("DELETE FROM files WHERE path=?", (path,))

    def replace_facts_for_file(self, path: str, facts: list[Fact]) -> None:
        self.conn.execute("DELETE FROM facts WHERE file=?", (path,))
        if not facts:
            return
        self.conn.executemany(
            "INSERT INTO facts(file, kind, data, start_line, end_line, snippet_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    f.file,
                    f.kind,
                    json.dumps(f.data, separators=(",", ":")),
                    f.start_line,
                    f.end_line,
                    f.snippet_sha256,
                )
                for f in facts
            ],
        )

    def get_all_facts(self, kind: str | None = None) -> list[Fact]:
        if kind:
            rows = self.conn.execute(
                "SELECT file, kind, data, start_line, end_line, snippet_sha256 "
                "FROM facts WHERE kind=?",
                (kind,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT file, kind, data, start_line, end_line, snippet_sha256 FROM facts"
            ).fetchall()
        return [
            Fact(
                file=r["file"],
                kind=r["kind"],
                data=json.loads(r["data"]),
                start_line=r["start_line"] or 1,
                end_line=r["end_line"] or 1,
                snippet_sha256=r["snippet_sha256"] or "",
            )
            for r in rows
        ]

    # -- Graph (Nodes, Edges, Unresolved) -------------------------------------

    def clear_graph(self) -> None:
        """Clear resolved nodes, edges, and open unresolved items before re-resolving."""
        self.conn.execute("DELETE FROM edges WHERE provenance != 'agent'")
        self.conn.execute("DELETE FROM unresolved WHERE status = 'open'")
        self.conn.execute("DELETE FROM nodes")

    def upsert_nodes(self, nodes: list[Node]) -> None:
        self.conn.executemany(
            """
            INSERT INTO nodes(id, kind, name, file, start_line, end_line, lang, attrs)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              kind=excluded.kind,
              name=excluded.name,
              file=excluded.file,
              start_line=excluded.start_line,
              end_line=excluded.end_line,
              lang=excluded.lang,
              attrs=excluded.attrs
            """,
            [
                (
                    n.id,
                    n.kind.value,
                    n.name,
                    n.file,
                    n.start_line,
                    n.end_line,
                    n.lang,
                    json.dumps(n.attrs, separators=(",", ":")),
                )
                for n in nodes
            ],
        )

    def upsert_edges(self, edges: list[Edge]) -> None:
        self.conn.executemany(
            """
            INSERT INTO edges(id, src, dst, kind, confidence, provenance, resolver, evidence, attrs)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              confidence=excluded.confidence,
              provenance=excluded.provenance,
              resolver=excluded.resolver,
              evidence=excluded.evidence,
              attrs=excluded.attrs
            """,
            [
                (
                    e.id,
                    e.src,
                    e.dst,
                    e.kind.value,
                    e.confidence,
                    e.provenance,
                    e.resolver,
                    json.dumps([ev.model_dump() for ev in e.evidence], separators=(",", ":")),
                    json.dumps(e.attrs, separators=(",", ":")),
                )
                for e in edges
            ],
        )

    def upsert_unresolved(self, items: list[UnresolvedItem]) -> None:
        self.conn.executemany(
            """
            INSERT INTO unresolved(id, kind, site, hint, status, resolution)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              hint=excluded.hint
            """,
            [
                (
                    u.id,
                    u.kind,
                    u.site,
                    json.dumps(u.hint, separators=(",", ":")),
                    u.status,
                    json.dumps(u.resolution) if u.resolution is not None else None,
                )
                for u in items
            ],
        )

    def get_node(self, node_id: str) -> Node | None:
        r = self.conn.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
        return self._row_to_node(r) if r else None

    def get_all_nodes(self, kind: NodeKind | str | None = None) -> list[Node]:
        if kind is not None:
            k = kind.value if isinstance(kind, NodeKind) else kind
            rows = self.conn.execute("SELECT * FROM nodes WHERE kind=?", (k,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM nodes").fetchall()
        return [self._row_to_node(r) for r in rows]

    def find_nodes(self, query: str, kind: str | None = None, limit: int = 20) -> list[Node]:
        q = f"%{query.lower()}%"
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM nodes WHERE kind=? AND (lower(name) LIKE ? OR lower(id) LIKE ? OR lower(coalesce(file,'')) LIKE ?) LIMIT ?",
                (kind, q, q, q, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM nodes WHERE lower(name) LIKE ? OR lower(id) LIKE ? OR lower(coalesce(file,'')) LIKE ? LIMIT ?",
                (q, q, q, limit),
            ).fetchall()
        return [self._row_to_node(r) for r in rows]

    def get_all_edges(self, min_confidence: float = 0.0) -> list[Edge]:
        rows = self.conn.execute(
            "SELECT * FROM edges WHERE confidence >= ?", (min_confidence,)
        ).fetchall()
        return [self._row_to_edge(r) for r in rows]

    def get_edges_from(
        self, src_id: str, kind: str | None = None, min_confidence: float = 0.0
    ) -> list[Edge]:
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM edges WHERE src=? AND kind=? AND confidence >= ?",
                (src_id, kind, min_confidence),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM edges WHERE src=? AND confidence >= ?",
                (src_id, min_confidence),
            ).fetchall()
        return [self._row_to_edge(r) for r in rows]

    def get_edges_to(
        self, dst_id: str, kind: str | None = None, min_confidence: float = 0.0
    ) -> list[Edge]:
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM edges WHERE dst=? AND kind=? AND confidence >= ?",
                (dst_id, kind, min_confidence),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM edges WHERE dst=? AND confidence >= ?",
                (dst_id, min_confidence),
            ).fetchall()
        return [self._row_to_edge(r) for r in rows]

    def get_unresolved(self, kind: str | None = None, status: str = "open", limit: int = 50) -> list[UnresolvedItem]:
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM unresolved WHERE status=? AND kind=? LIMIT ?",
                (status, kind, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM unresolved WHERE status=? LIMIT ?",
                (status, limit),
            ).fetchall()
        return [self._row_to_unresolved(r) for r in rows]

    def get_unresolved_by_id(self, item_id: str) -> UnresolvedItem | None:
        r = self.conn.execute("SELECT * FROM unresolved WHERE id=?", (item_id,)).fetchone()
        return self._row_to_unresolved(r) if r else None

    def update_unresolved_status(
        self, item_id: str, status: str, resolution: dict[str, Any]
    ) -> None:
        self.conn.execute(
            "UPDATE unresolved SET status=?, resolution=? WHERE id=?",
            (status, json.dumps(resolution), item_id),
        )

    def get_agent_edges(self) -> list[Edge]:
        rows = self.conn.execute("SELECT * FROM edges WHERE provenance='agent'").fetchall()
        return [self._row_to_edge(r) for r in rows]

    def delete_edge(self, edge_id: str) -> None:
        self.conn.execute("DELETE FROM edges WHERE id=?", (edge_id,))

    def counts_summary(self) -> dict[str, Any]:
        node_rows = self.conn.execute(
            "SELECT kind, COUNT(*) AS cnt FROM nodes GROUP BY kind"
        ).fetchall()
        nodes = {r["kind"]: int(r["cnt"]) for r in node_rows}

        edge_rows = self.conn.execute(
            """
            SELECT kind,
              SUM(CASE WHEN confidence >= 0.8 THEN 1 ELSE 0 END) AS high,
              SUM(CASE WHEN confidence >= 0.5 AND confidence < 0.8 THEN 1 ELSE 0 END) AS medium,
              SUM(CASE WHEN confidence < 0.5 THEN 1 ELSE 0 END) AS low
            FROM edges GROUP BY kind
            """
        ).fetchall()
        edges = {
            r["kind"]: {"high": int(r["high"]), "medium": int(r["medium"]), "low": int(r["low"])}
            for r in edge_rows
        }

        unr_rows = self.conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM unresolved GROUP BY status"
        ).fetchall()
        unresolved = {r["status"]: int(r["cnt"]) for r in unr_rows}
        return {"nodes": nodes, "edges": edges, "unresolved": unresolved}

    # -- Row mappers ----------------------------------------------------------

    @staticmethod
    def _row_to_node(r: sqlite3.Row) -> Node:
        return Node(
            id=r["id"],
            kind=NodeKind(r["kind"]),
            name=r["name"],
            file=r["file"],
            start_line=r["start_line"],
            end_line=r["end_line"],
            lang=r["lang"],
            attrs=json.loads(r["attrs"] or "{}"),
        )

    @staticmethod
    def _row_to_edge(r: sqlite3.Row) -> Edge:
        ev_list = [Evidence.model_validate(e) for e in json.loads(r["evidence"] or "[]")]
        return Edge(
            id=r["id"],
            src=r["src"],
            dst=r["dst"],
            kind=EdgeKind(r["kind"]),
            confidence=float(r["confidence"]),
            provenance=r["provenance"],
            resolver=r["resolver"],
            evidence=ev_list,
            attrs=json.loads(r["attrs"] or "{}"),
        )

    @staticmethod
    def _row_to_unresolved(r: sqlite3.Row) -> UnresolvedItem:
        return UnresolvedItem(
            id=r["id"],
            kind=r["kind"],
            site=r["site"],
            hint=json.loads(r["hint"] or "{}"),
            status=r["status"],
            resolution=json.loads(r["resolution"]) if r["resolution"] else None,
        )

    def commit(self) -> None:
        self.conn.commit()
