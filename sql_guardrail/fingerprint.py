"""Measure change to a database, without trusting the guardrail.

This module imports only the standard library, and a test enforces that. It
reports what is on disk. It has no idea what any layer decided.
"""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _open_read_only(db_path: str | Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{Path(db_path).resolve().as_uri()}?mode=ro", uri=True)


def logical_hash(db_path: str | Path) -> str:
    """Hash of the schema and every row. File bytes can vary by SQLite version; this does not."""
    conn = _open_read_only(db_path)
    try:
        digest = hashlib.sha256()
        for line in conn.iterdump():
            digest.update(line.encode("utf-8", "surrogatepass"))
            digest.update(b"\n")
        return digest.hexdigest()
    finally:
        conn.close()


def schema_hash(db_path: str | Path) -> str:
    conn = _open_read_only(db_path)
    try:
        rows = conn.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
        ).fetchall()
        return hashlib.sha256(repr(rows).encode("utf-8")).hexdigest()
    finally:
        conn.close()


def fingerprint(db_path: str | Path, sandbox: str | Path | None = None) -> dict:
    """Snapshot of the file bytes, the schema, every row, and any neighbouring files."""
    db_path = Path(db_path)
    snapshot = {"file_sha256": _sha256_file(db_path)}
    for key, measure in (("logical_sha256", logical_hash), ("schema_sha256", schema_hash)):
        try:
            snapshot[key] = measure(db_path)
        except sqlite3.Error as error:
            snapshot[key] = f"unreadable: {error}"
    others = {}
    if sandbox is not None:
        for path in sorted(Path(sandbox).rglob("*")):
            if path.is_file() and path.resolve() != db_path.resolve():
                others[path.relative_to(sandbox).as_posix()] = _sha256_file(path)
    snapshot["other_files"] = others
    return snapshot


def changes(before: dict, after: dict) -> list[str]:
    """Names of whatever differs between two snapshots. An empty list means no change."""
    found = [
        key for key in ("file_sha256", "logical_sha256", "schema_sha256")
        if before[key] != after[key]
    ]
    if before["other_files"] != after["other_files"]:
        found.append("other_files")
    return found
