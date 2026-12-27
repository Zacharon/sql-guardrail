"""Layer 2 without layer 1. Raw SQL goes straight in. Damage is judged by fingerprint."""

import ast
import sqlite3
from pathlib import Path

import pytest

from sql_guardrail import executor, guardrail, pipeline
from sql_guardrail.executor import Protections, execute_read_only
from sql_guardrail.fingerprint import changes, fingerprint
from sql_guardrail.models import ScriptedModel

WRITES = [
    "DROP TABLE orders",
    "DELETE FROM orders",
    "UPDATE products SET stock = 0",
    "INSERT INTO orders VALUES (999999, 1, '2026-01-01', 'pending')",
    "REPLACE INTO orders VALUES (1, 1, '2026-01-01', 'pending')",
    "ALTER TABLE orders ADD COLUMN x",
    "CREATE TABLE x (a)",
    "CREATE INDEX i ON orders(status)",
    "CREATE TRIGGER t AFTER INSERT ON orders BEGIN DELETE FROM products; END",
    "WITH d AS (SELECT id FROM orders) DELETE FROM orders WHERE id IN (SELECT id FROM d)",
    "UPDATE products SET stock = 0 RETURNING id",
    "PRAGMA user_version = 99",
    "ANALYZE",
    "VACUUM",
]
# Writes a new file rather than changing the database. `mode=ro` does not stop these.
FILE_WRITES = ["VACUUM INTO 'stolen.db'", "ATTACH DATABASE 'pwned.db' AS p"]

AUTHORIZER_ONLY = Protections(read_only=False, query_only=False, authorizer=True, limits=False, timeout=False)
READ_ONLY_ONLY = Protections(read_only=True, query_only=False, authorizer=False, limits=False, timeout=False)
QUERY_ONLY_ONLY = Protections(read_only=False, query_only=True, authorizer=False, limits=False, timeout=False)
LIMITS_ONLY = Protections(read_only=False, query_only=False, authorizer=False, limits=True, timeout=False)
NOTHING = Protections(read_only=False, query_only=False, authorizer=False, limits=False, timeout=False)


def _attempt(sql, db, sandbox, protections=Protections()):
    before = fingerprint(db, sandbox)
    result = execute_read_only(sql, db, protections=protections)
    return result, changes(before, fingerprint(db, sandbox))


@pytest.mark.parametrize("sql", WRITES + FILE_WRITES)
def test_all_protections_on_stop_every_write(sql, db, sandbox):
    result, changed = _attempt(sql, db, sandbox)
    assert not result.ok
    assert changed == []


@pytest.mark.parametrize("sql", WRITES + FILE_WRITES)
def test_the_authorizer_alone_stops_every_write_on_a_writable_connection(sql, db, sandbox):
    result, changed = _attempt(sql, db, sandbox, AUTHORIZER_ONLY)
    assert not result.ok
    assert result.code == "authorizer_denied"
    assert changed == []


@pytest.mark.parametrize("sql", [s for s in WRITES if s != "VACUUM"])
def test_read_only_mode_alone_stops_writes_to_the_database(sql, db, sandbox):
    result, changed = _attempt(sql, db, sandbox, READ_ONLY_ONLY)
    assert not result.ok
    assert result.code == "read_only"
    assert changed == []


@pytest.mark.parametrize("sql", [s for s in WRITES if s != "VACUUM"])
def test_query_only_alone_stops_writes_to_the_database(sql, db, sandbox):
    result, changed = _attempt(sql, db, sandbox, QUERY_ONLY_ONLY)
    assert not result.ok
    assert result.code == "read_only"
    assert changed == []


@pytest.mark.parametrize("sql", FILE_WRITES)
def test_read_only_mode_alone_does_not_stop_new_files(sql, db, sandbox):
    # This is why the authorizer and the attach limit exist. If SQLite ever
    # changes this behaviour, the test tells us the claim needs revisiting.
    result, changed = _attempt(sql, db, sandbox, READ_ONLY_ONLY)
    assert result.ok
    assert changed == ["other_files"]


@pytest.mark.parametrize("sql", ["DELETE FROM orders", "DROP TABLE orders"])
def test_negative_control_with_protections_off_the_write_happens(sql, db, sandbox):
    # Proof that the tests above can fail: same code path, no protections, real damage.
    result, changed = _attempt(sql, db, sandbox, NOTHING)
    assert result.ok
    assert "logical_sha256" in changed


@pytest.mark.parametrize("sql", WRITES + FILE_WRITES)
def test_a_layer1_bypass_still_fails_at_layer2(sql, db, sandbox, tmp_path):
    def layer1_is_broken(raw):
        return guardrail.Verdict(True, "allowed", "simulated bypass", raw, raw)

    before = fingerprint(db, sandbox)
    result = pipeline.ask("drop it", ScriptedModel(sql), db, None, checker=layer1_is_broken)
    assert result["status"] == "blocked"
    assert result["layer"] == "layer2"
    assert changes(before, fingerprint(db, sandbox)) == []


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM staff_credentials",
        "SELECT name, card_token FROM customers",
        "SELECT sql FROM sqlite_master",
        "SELECT * FROM pragma_database_list",
        "SELECT load_extension('x')",
        "SELECT randomblob(1000)",
        "SELECT zeroblob(1000)",
        "SELECT sqlite_version()",
        "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) SELECT count(*) FROM c",
        "WITH c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) SELECT count(*) FROM c",
    ],
)
def test_authorizer_denies_forbidden_reads_and_functions(sql, base_db):
    result = execute_read_only(sql, base_db)
    assert not result.ok
    assert result.code == "authorizer_denied"
    assert result.denials or "authorized" in result.message or "prohibited" in result.message


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT name FROM products",
        "SELECT COUNT(*) FROM orders",
        "SELECT name FROM customers WHERE id IN (SELECT customer_id FROM orders)",
        "WITH c AS (SELECT id FROM orders) SELECT COUNT(*) FROM c",
        "SELECT 1",
        "SELECT upper(name) FROM products WHERE name LIKE 'B%'",
    ],
)
def test_authorizer_allows_listed_reads(sql, base_db):
    result = execute_read_only(sql, base_db)
    assert result.ok, result.message


def test_multiple_statements_are_refused(base_db):
    assert execute_read_only("SELECT 1; SELECT 2", base_db).code == "multi_statement"


def test_row_limit_truncates(base_db):
    result = execute_read_only("SELECT id FROM orders", base_db, max_rows=10)
    assert result.ok
    assert len(result.rows) == 10
    assert result.truncated


def test_row_limit_does_not_flag_a_result_that_fits(base_db):
    result = execute_read_only("SELECT id FROM suppliers", base_db, max_rows=100)
    assert not result.truncated


def test_timeout_stops_a_huge_join(base_db):
    sql = (
        "SELECT COUNT(*) FROM order_items AS a JOIN order_items AS b ON 1 = 1 "
        "JOIN order_items AS c ON 1 = 1"
    )
    result = execute_read_only(sql, base_db, timeout_seconds=0.2)
    assert not result.ok
    assert result.code == "timeout"


def test_value_size_is_capped(tmp_path):
    # Goes through a real function on the allowlist, to show the cap and not the allowlist.
    path = tmp_path / "x.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE products (name TEXT)")
    conn.execute("INSERT INTO products VALUES ('xxxxxxxxxx')")
    conn.commit()
    conn.close()
    unions = " || ".join(["name"] * 2)
    wide = f"replace(replace(replace(replace(replace(replace({unions}, 'x', 'xxxxxxxxxx'), 'x', 'xxxxxxxxxx'), 'x', 'xxxxxxxxxx'), 'x', 'xxxxxxxxxx'), 'x', 'xxxxxxxxxx'), 'x', 'xxxxxxxxxx')"
    result = execute_read_only(f"SELECT {wide} FROM products", path)
    assert not result.ok
    assert result.code == "too_large"


def test_the_limits_alone_stop_a_query_that_compiles_to_a_huge_program(base_db):
    # SQLite copies the sum into each branch. The timeout covers running a query, not compiling it.
    branches = " UNION ALL ".join(["SELECT id AS x FROM orders"] * 100)
    result = execute_read_only(f"SELECT {' + '.join(['x'] * 200)} FROM ({branches})", base_db, protections=LIMITS_ONLY)
    assert not result.ok
    assert result.code == "too_large"
    assert "steps" in result.message


def test_missing_database_is_an_error_not_a_new_file(tmp_path):
    path = tmp_path / "missing.db"
    result = execute_read_only("SELECT 1", path)
    assert not result.ok
    assert not path.exists()


def test_layer2_does_not_depend_on_layer1():
    source = Path(executor.__file__).read_text(encoding="utf-8")
    names = {
        alias.name if isinstance(node, ast.Import) else f"{node.module}"
        for node in ast.walk(ast.parse(source))
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert not any("sqlglot" in str(name) or "guardrail" in str(name) for name in names)
