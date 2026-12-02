"""OpenCRE REST client for `kavach standards sync` (§9.2)."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

DEFAULT_OPENCRE_API = "https://www.opencre.org/rest/v1"


def fetch_cre_online(cre_id: str, *, base_url: str = DEFAULT_OPENCRE_API) -> dict[str, Any] | None:
    """Fetch a single CRE from OpenCRE REST API with timeout and retries."""
    url = f"{base_url.rstrip('/')}/id/{cre_id}"
    headers = {"User-Agent": "Kavach/0.1.0 (https://github.com/kavach)"}
    for attempt in range(3):
        try:
            with httpx.Client(timeout=10.0, headers=headers) as client:
                resp = client.get(url)
                if resp.status_code == 200:
                    return dict(resp.json())
                if resp.status_code == 404:
                    return None
        except httpx.HTTPError:
            if attempt == 2:
                raise
    return None


def import_snapshot_from_file(src_file: Path, repo_root: Path) -> Path:
    """Normalise a user-provided OpenCRE JSON export and write to `.kavach/standards/`."""
    data = json.loads(src_file.read_text(encoding="utf-8"))
    cres = data.get("cres", data if isinstance(data, list) else [])
    payload = {
        "source": f"file:{src_file.name}",
        "fetched_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cres": cres,
    }
    out_path = repo_root / ".kavach" / "standards" / "opencre_snapshot.json.gz"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(gzip.compress(json.dumps(payload).encode("utf-8")))
    return out_path
