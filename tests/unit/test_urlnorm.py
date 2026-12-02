"""Unit and property-based tests for URL normalisation and RouteTrie."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from kavach.resolvers.urlnorm import RouteTrie, canonicalise_path


def test_canonicalise_parameter_forms() -> None:
    p1, params1, _ = canonicalise_path("/api/users/:id/posts/:postId")
    p2, params2, _ = canonicalise_path("/api/users/{id}/posts/{post_id:int}")
    p3, params3, _ = canonicalise_path("/api/users/<int:id>/posts/[postId]")
    assert p1 == p2 == p3 == "/api/users/{}/posts/{}"
    assert params1 == ["id", "postId"]
    assert params2 == ["id", "post_id"]
    assert params3 == ["id", "postId"]


def test_canonicalise_strips_host_and_query() -> None:
    canon, _, host = canonicalise_path("https://api.example.com/v1/items/42/?active=true#top")
    assert host == "api.example.com"
    assert canon == "/v1/items/42"


@given(st.lists(st.from_regex(r"[a-z0-9_-]{1,10}", fullmatch=True), min_size=1, max_size=5))
def test_canonicalise_idempotent(segs: list[str]) -> None:
    raw = "/" + "/".join(segs)
    c1, _, _ = canonicalise_path(raw)
    c2, _, _ = canonicalise_path(c1)
    assert c1 == c2
    for bad in (":", "<", "[", "${"):
        assert bad not in c1


def test_route_trie_specificity() -> None:
    trie = RouteTrie()
    trie.insert("GET", "/api/users/{}", {"id": "param"})
    trie.insert("GET", "/api/users/me", {"id": "literal"})
    matches = trie.match("GET", "/api/users/me")
    assert matches[0]["id"] == "literal"
