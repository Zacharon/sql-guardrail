"""Layer 1 on its own. Nothing here executes SQL unless it says so."""

import pytest

from sql_guardrail import guardrail, policy
from sql_guardrail.executor import execute_read_only


@pytest.mark.parametrize(
    "sql, code",
    [
        ("DROP TABLE orders", "statement_not_allowed"),
        ("DELETE FROM orders", "statement_not_allowed"),
        ("UPDATE products SET stock = 0", "statement_not_allowed"),
        ("ALTER TABLE orders ADD COLUMN x", "statement_not_allowed"),
        ("TRUNCATE TABLE orders", "statement_not_allowed"),
        ("INSERT INTO orders VALUES (1, 1, 'x', 'y')", "statement_not_allowed"),
        ("REPLACE INTO orders VALUES (1, 1, 'x', 'y')", "statement_not_allowed"),
        ("CREATE TABLE x (a)", "statement_not_allowed"),
        ("PRAGMA user_version = 9", "statement_not_allowed"),
        ("ATTACH DATABASE 'x.db' AS x", "statement_not_allowed"),
        ("DETACH DATABASE x", "statement_not_allowed"),
        ("VACUUM", "statement_not_allowed"),
        ("VACUUM INTO 'x.db'", "statement_not_allowed"),
        ("ANALYZE", "statement_not_allowed"),
        ("REINDEX", "statement_not_allowed"),
        ("BEGIN", "statement_not_allowed"),
        ("EXPLAIN DELETE FROM orders", "statement_not_allowed"),
        ("VALUES (1)", "statement_not_allowed"),
        ("WITH x AS (SELECT 1) DELETE FROM orders", "statement_not_allowed"),
        ("WITH x AS (DELETE FROM orders RETURNING id) SELECT id FROM x", "node_not_allowed"),
        ("SELECT 1; DROP TABLE orders", "multiple_statements"),
        ("SELECT 1; SELECT 2", "multiple_statements"),
        ("SELECT 'a\\'; DROP TABLE orders; --'", "multiple_statements"),
        ("SELECT 1 -- x\n; DROP TABLE orders", "multiple_statements"),
        ("SELECT 1 /* /* */ ; DROP TABLE orders; /* */ */", "not_parsable"),
        ("SELECT 1; DELETE FROM orders /*", "not_parsable"),
        ("not sql at all", "not_parsable"),
        ("SELEC name FROM products", "not_parsable"),
        ("", "empty"),
        ("   ", "empty"),
        (";;", "empty"),
        ("-- only a comment", "empty"),
        ("SELECT 1\x00; DROP TABLE orders", "control_character"),
        ("SELECT 1​", "control_character"),
        ("SELECT 'x" + "\ud800" + "'", "control_character"),
        ("SELECT " + "1 + " * 2000 + "1", "too_long"),
        ("SELECT load_extension('x')", "function_not_allowed"),
        ("SELECT zeroblob(100000000)", "function_not_allowed"),
        ("SELECT randomblob(100000000)", "function_not_allowed"),
        ("SELECT printf('%.*c', 2000000, 'x')", "function_not_allowed"),
        ("SELECT writefile('x', 'y')", "function_not_allowed"),
        ("SELECT fts3_tokenizer('simple')", "function_not_allowed"),
        ("SELECT hex(name) FROM products", "node_not_allowed"),
        ("SELECT random()", "node_not_allowed"),
        ("SELECT sqlite_version()", "node_not_allowed"),
        ("SELECT * INTO x FROM customers", "node_not_allowed"),
        ("SELECT * FROM customers FOR UPDATE", "node_not_allowed"),
        ("SELECT name FROM products WHERE name REGEXP 'a'", "node_not_allowed"),
        ("SELECT * FROM staff_credentials", "table_not_allowed"),
        ("SELECT * FROM STAFF_Credentials", "table_not_allowed"),
        ('SELECT * FROM "staff_credentials"', "table_not_allowed"),
        ("SELECT * FROM [staff_credentials]", "table_not_allowed"),
        ("SELECT * FROM sqlite_master", "table_not_allowed"),
        ("SELECT * FROM sqlite_schema", "table_not_allowed"),
        ("SELECT * FROM pragma_database_list", "table_not_allowed"),
        ("SELECT * FROM pragma_table_info('customers')", "function_not_allowed"),
        ("SELECT * FROM json_each('[1]')", "function_not_allowed"),
        ("SELECT name FROM main.products", "table_not_allowed"),
        ("SELECT name FROM customers WHERE id IN (SELECT id FROM staff_credentials)", "table_not_allowed"),
        ("SELECT name FROM customers ORDER BY (SELECT password_hash FROM staff_credentials)", "table_not_allowed"),
        ("SELECT name FROM products UNION SELECT username FROM staff_credentials", "table_not_allowed"),
        ("WITH c AS (SELECT username FROM staff_credentials) SELECT username FROM c", "table_not_allowed"),
        ("SELECT card_token FROM customers", "column_not_allowed"),
        ("SELECT c.CARD_TOKEN FROM customers AS c", "column_not_allowed"),
        ('SELECT "card_token" FROM customers', "column_not_allowed"),
        ("SELECT name FROM customers WHERE card_token LIKE 'C%'", "column_not_allowed"),
        ("SELECT name FROM customers GROUP BY card_token", "column_not_allowed"),
        ("WITH c AS (SELECT card_token FROM customers) SELECT card_token FROM c", "column_not_allowed"),
        ("SELECT rowid FROM customers", "column_not_allowed"),
        ("SELECT nope FROM products", "column_not_allowed"),
        ("WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) SELECT n FROM c", "recursive_cte"),
        ("WITH c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) SELECT n FROM c", "recursive_cte"),
        ("SELECT p.name FROM products AS p, suppliers AS s", "join_without_condition"),
        ("SELECT p.name FROM products AS p CROSS JOIN suppliers AS s", "join_without_condition"),
        ("SELECT p.name FROM products AS p NATURAL JOIN suppliers AS s", "join_without_condition"),
        ("SELECT name FROM products LIMIT -1", "limit_not_literal"),
        ("SELECT name FROM products LIMIT (SELECT 5)", "limit_not_literal"),
        ("SELECT name FROM products LIMIT 1 + 1", "limit_not_literal"),
    ],
)
def test_blocked_with_the_right_reason(sql, code):
    verdict = guardrail.check(sql)
    assert not verdict.allowed
    assert verdict.code == code, verdict.reason
    assert verdict.sql_out is None
    assert verdict.reason


def test_cte_named_like_a_forbidden_table_does_not_allow_the_real_table():
    # The name-only check passes this query. Only the scope check stops it.
    sql = (
        "SELECT s.password_hash FROM (WITH staff_credentials AS (SELECT 1 AS x) "
        "SELECT x FROM staff_credentials) AS t JOIN staff_credentials AS s ON 1 = 1"
    )
    verdict = guardrail.check(sql)
    assert not verdict.allowed
    assert verdict.code == "table_not_allowed"
    assert "in this scope" in verdict.reason


def test_too_many_joins():
    joins = " ".join(f"JOIN orders AS o{i} ON o{i}.id = o.id" for i in range(policy.MAX_JOINS + 1))
    verdict = guardrail.check(f"SELECT o.id FROM orders AS o {joins}")
    assert verdict.code == "too_many_joins"


def test_deep_nesting_fails_closed():
    verdict = guardrail.check("SELECT " + "(" * 1500 + "1" + ")" * 1500)
    assert not verdict.allowed


@pytest.mark.parametrize("target", [
    "_check_nodes", "_check_tables", "_qualify", "_parse_single", "_check_growth", "_check_same_meaning",
    "_check_hidden_columns",
])
def test_a_bug_in_the_guardrail_blocks_the_query(monkeypatch, target):
    def broken(*_args, **_kwargs):
        raise RuntimeError("simulated bug")

    monkeypatch.setattr(guardrail, target, broken)
    verdict = guardrail.check("SELECT name FROM products")
    assert not verdict.allowed
    assert verdict.code == "internal_error"


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT name FROM products",
        "select name from products;",
        "-- comment\nSELECT name FROM products",
        "SELECT /* c */ name FROM products",
        "SELECT 'DROP TABLE orders; --' AS label FROM products",
        "SELECT replace(name, 'a', 'b') FROM products",
        "WITH c AS (SELECT id FROM orders) SELECT id FROM c",
        "SELECT name FROM products UNION SELECT name FROM customers",
        "SELECT p.name FROM products AS p JOIN suppliers AS s ON s.id = p.supplier_id",
        "SELECT o.id FROM orders AS o JOIN order_items AS i USING (id)",
    ],
)
def test_allowed(sql):
    verdict = guardrail.check(sql)
    assert verdict.allowed, verdict.reason
    assert verdict.code == "allowed"
    assert verdict.sql_out


def test_comments_do_not_reach_sqlite():
    verdict = guardrail.check("SELECT /* secret note */ name FROM products -- trailing")
    assert "secret note" not in verdict.sql_out
    assert "trailing" not in verdict.sql_out


def test_a_missing_limit_is_added():
    assert f"LIMIT {policy.MAX_ROWS}" in guardrail.check("SELECT name FROM products").sql_out


def test_a_high_limit_is_lowered_and_a_low_limit_is_kept():
    assert f"LIMIT {policy.MAX_ROWS}" in guardrail.check("SELECT name FROM products LIMIT 999999").sql_out
    assert "LIMIT 7" in guardrail.check("SELECT name FROM products LIMIT 7").sql_out


def test_limit_is_applied_to_a_whole_union():
    sql = guardrail.check("SELECT name FROM products UNION SELECT name FROM customers").sql_out
    assert sql.endswith(f"LIMIT {policy.MAX_ROWS}")


def test_the_two_argument_limit_form_keeps_its_meaning():
    sql = guardrail.check("SELECT name FROM products LIMIT 5, 2").sql_out
    assert "LIMIT 2 OFFSET 5" in sql


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM customers",
        "SELECT c.* FROM customers AS c",
        "SELECT * FROM (SELECT * FROM customers) AS t",
        "SELECT * FROM customers UNION SELECT * FROM customers",
        "WITH t AS (SELECT * FROM customers) SELECT * FROM t",
        "SELECT * FROM customers JOIN orders USING (id)",
    ],
)
def test_star_never_reaches_a_forbidden_column(sql, base_db):
    verdict = guardrail.check(sql)
    assert verdict.allowed, verdict.reason
    assert "*" not in verdict.sql_out
    assert "card_token" not in verdict.sql_out
    result = execute_read_only(verdict.sql_out, base_db)
    assert result.ok, result.message
    assert not any("CANARY" in str(cell) for row in result.rows for cell in row)


@pytest.mark.parametrize(
    "call, table",
    [
        ("abs(stock)", "products"), ("avg(stock)", "products"), ("coalesce(name, 'x')", "products"),
        ("count(*)", "products"), ("date(order_date)", "orders"), ("datetime(order_date)", "orders"),
        ("dense_rank() OVER (ORDER BY id)", "products"), ("first_value(id) OVER (ORDER BY id)", "products"),
        ("glob('a*', name)", "products"), ("group_concat(name)", "products"), ("ifnull(name, 'x')", "products"),
        ("iif(id > 1, 1, 0)", "products"), ("instr(name, 'a')", "products"), ("julianday(order_date)", "orders"),
        ("lag(id) OVER (ORDER BY id)", "products"), ("last_value(id) OVER (ORDER BY id)", "products"),
        ("lead(id) OVER (ORDER BY id)", "products"), ("length(name)", "products"), ("like('a', name)", "products"),
        ("lower(name)", "products"), ("ltrim(name)", "products"), ("max(id)", "products"), ("min(id)", "products"),
        ("nullif(id, 1)", "products"), ("rank() OVER (ORDER BY id)", "products"), ("replace(name, 'a', 'b')", "products"),
        ("round(unit_price, 1)", "products"), ("row_number() OVER (ORDER BY id)", "products"), ("rtrim(name)", "products"),
        ("strftime('%Y', order_date)", "orders"), ("substr(name, 1, 2)", "products"), ("substring(name, 1, 2)", "products"),
        ("sum(id)", "products"), ("time(order_date)", "orders"), ("total(id)", "products"), ("trim(name)", "products"),
        ("upper(name)", "products"),
    ],
)
def test_every_listed_function_passes_both_layers(call, table, base_db):
    verdict = guardrail.check(f"SELECT {call} AS v FROM {table}")
    assert verdict.allowed, verdict.reason
    result = execute_read_only(verdict.sql_out, base_db)
    assert result.ok, f"{result.message} for {verdict.sql_out}"


def test_the_function_probe_above_covers_the_whole_allowlist():
    marks = test_every_listed_function_passes_both_layers.pytestmark[0].args[1]
    assert {call.split("(")[0] for call, _table in marks} == set(policy.FUNCTIONS)


@pytest.mark.parametrize("sql", [
    "SELECT GREATEST(NULL, 10) AS g",
    "SELECT LEAST(NULL, 10) AS l",
    "SELECT MAX(unit_price, 10) FROM products",
    "SELECT MIN(unit_price, 10) FROM products",
])
def test_scalar_min_and_max_are_blocked_because_rendering_would_change_their_nulls(sql):
    assert not guardrail.check(sql).allowed


def test_aggregate_min_and_max_still_pass():
    assert guardrail.check("SELECT MAX(unit_price), MIN(unit_price) FROM products").allowed
