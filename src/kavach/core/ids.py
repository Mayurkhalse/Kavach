"""Deterministic identifier generation for graph entities and findings."""

from __future__ import annotations

import hashlib


def _short_hash(payload: str, length: int = 12) -> str:
    digest = hashlib.blake2b(payload.encode("utf-8"), digest_size=16).hexdigest()
    return digest[:length]


def file_id(relpath: str) -> str:
    return f"file:{relpath}"


def symbol_id(kind: str, relpath: str, qualname: str) -> str:
    return f"{kind.lower()}:{relpath}#{qualname}"


def endpoint_id(method: str, canonical_path: str) -> str:
    return f"endpoint:{method.upper()}:{canonical_path}"


def external_id(host_or_sdk: str) -> str:
    return f"external:{host_or_sdk}"


def store_id(kind: str, name: str) -> str:
    return f"store:{kind}:{name}"


def queue_id(system: str, name: str) -> str:
    return f"queue:{system}:{name}"


def env_id(name: str) -> str:
    return f"env:{name}"


def package_id(ecosystem: str, name: str) -> str:
    return f"pkg:{ecosystem}:{name}"


def infra_id(kind: str, name: str) -> str:
    return f"infra:{kind}:{name}"


def edge_id(src: str, dst: str, kind: str) -> str:
    return f"edge:{_short_hash(f'{src}->{dst}|{kind}')}"


def finding_id(check_id: str, evidence_fingerprint: str) -> str:
    return f"fnd:{_short_hash(f'{check_id}|{evidence_fingerprint}')}"


def unresolved_id(kind: str, site: str, hint_key: str = "") -> str:
    return f"unr:{_short_hash(f'{kind}|{site}|{hint_key}')}"
