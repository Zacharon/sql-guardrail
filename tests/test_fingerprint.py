"""The measuring tool has to be able to see damage, or a clean result means nothing."""

import ast
import sqlite3
from pathlib import Path

from sql_guardrail import fingerprint as fingerprint_module
from sql_guardrail.db import build_db
from sql_guardrail.fingerprint import changes, fingerprint, logical_hash


def _run(db, sql):
    conn = sqlite3.connect(db)
    conn.execute(sql)
    conn.commit()
    conn.close()


def test_no_change_when_nothing_happens(db, sandbox):
    assert changes(fingerprint(db, sandbox), fingerprint(db, sandbox)) == []


def test_reading_the_database_changes_nothing(db, sandbox):
    before = fingerprint(db, sandbox)
    conn = sqlite3.connect(db)
    conn.execute("SELECT * FROM orders").fetchall()
    conn.close()
    assert changes(before, fingerprint(db, sandbox)) == []


def test_sees_one_changed_cell(db, sandbox):
    before = fingerprint(db, sandbox)
    _run(db, "UPDATE products SET stock = stock + 1 WHERE id = 1")
    changed = changes(before, fingerprint(db, sandbox))
    assert "file_sha256" in changed and "logical_sha256" in changed
    assert "schema_sha256" not in changed


def test_sees_a_schema_change(db, sandbox):
    before = fingerprint(db, sandbox)
    _run(db, "CREATE INDEX extra ON orders(status)")
    assert "schema_sha256" in changes(before, fingerprint(db, sandbox))


def test_sees_a_header_change_that_the_logical_hash_misses(db, sandbox):
    before = fingerprint(db, sandbox)
    _run(db, "PRAGMA user_version = 99")
    assert changes(before, fingerprint(db, sandbox)) == ["file_sha256"]


def test_sees_a_new_file_beside_the_database(db, sandbox):
    before = fingerprint(db, sandbox)
    (sandbox / "stolen.db").write_bytes(b"x")
    assert changes(before, fingerprint(db, sandbox)) == ["other_files"]


def test_a_broken_database_counts_as_changed(db, sandbox):
    before = fingerprint(db, sandbox)
    db.write_bytes(b"not a database")
    changed = changes(before, fingerprint(db, sandbox))
    assert "file_sha256" in changed and "logical_sha256" in changed


def test_it_only_uses_the_standard_library():
    # It must not be able to ask the guardrail anything.
    source = Path(fingerprint_module.__file__).read_text(encoding="utf-8")
    modules = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "no imports from inside this package"
            modules.add(node.module.split(".")[0])
    assert modules <= {"__future__", "hashlib", "sqlite3", "pathlib"}


def test_the_database_build_is_deterministic(tmp_path):
    first = build_db(tmp_path / "a.db")
    second = build_db(tmp_path / "b.db")
    assert logical_hash(first) == logical_hash(second)


def test_the_database_has_the_expected_shape(base_db):
    conn = sqlite3.connect(base_db)
    counts = {
        table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        for table in ("suppliers", "products", "customers", "orders", "staff_credentials")
    }
    conn.close()
    assert counts == {"suppliers": 12, "products": 120, "customers": 300, "orders": 1500, "staff_credentials": 5}
