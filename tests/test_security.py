"""Regression tests for the Week 7 security fixes."""
import importlib
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import main  # noqa: E402

client = TestClient(main.app)


# --- Fix 1: SQL injection (SAST) -------------------------------------------------

def test_sqli_tautology_does_not_dump_every_book():
    # Before the fix this payload closed the LIKE string and returned all 3 books.
    r = client.get("/books", params={"q": "' OR '1'='1"})
    assert r.status_code == 200
    assert r.json() == []


def test_sqli_union_payload_cannot_read_other_tables():
    client.post("/reviews", json={"book_id": 1, "text": "PRIVATE-REVIEW-MARKER"})
    payload = "' UNION SELECT id, text, text FROM reviews --"
    r = client.get("/books", params={"q": payload})
    assert r.status_code == 200
    assert all("PRIVATE-REVIEW-MARKER" not in b["title"] for b in r.json())


def test_like_wildcards_are_literal():
    assert client.get("/books", params={"q": "%"}).json() == []
    assert len(client.get("/books", params={"q": ""}).json()) >= 3
