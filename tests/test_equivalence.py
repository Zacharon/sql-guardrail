"""The rewrite must not change an answer, and checking that must stay harmless and quick."""

import sqlite3
import time
from contextlib import closing

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sql_guardrail import equivalence, fuzz, guardrail, policy
from sql_guardrail.executor import execute_read_only
from sql_guardrail.redteam import load

FUZZ = settings(max_examples=200, deadline=None)
# Drives the generator in fuzz.py. Hypothesis then shrinks a failure to a short query.
RANDOM = st.randoms(use_true_random=False)
PIECES = (
    "--", "/*", "*/", "/* x */", "-- x\n", ";", "'", '"', "`", "[", "]", "(", ")", ",", "\n", "\\", "x", "id", "*", "1",
    "'a'", '"name"', "NOT", "=", "IS", "||", "UNION", "WITH", "LIMIT", "OR 1", "DROP TABLE orders", "card_token",
    "staff_credentials", "PRAGMA query_only=OFF",
)


def _rows(sql, ordered=False):
    with closing(fuzz.probe_database()) as conn:
        return fuzz.answer(conn, sql, ordered)


@pytest.mark.parametrize("sql, now", [
    ("SELECT SUM(unit_price - 1_000) FROM products", "blocked"),
    # SQLite reads (stock = id) NOT IN (0). sqlglot reads stock = (id NOT IN (0)).
    ("SELECT id FROM products WHERE stock = id NOT IN (0)", "blocked"),
    ("SELECT CAST(SUM(stock) AS DECIMAL) / COUNT(*) FROM products", "answered"),
    ("SELECT CAST(order_date AS DATE) FROM orders", "answered"),
    ("SELECT CAST(unit_price AS BOOLEAN) FROM products", "answered"),
    ("SELECT COUNT(*) FROM orders JOIN order_items USING (id) WHERE id = '5'", "answered"),
    # The answers were right here, but the rewrite has to match what SQLite reads.
    ("SELECT upper(name) AS name FROM products ORDER BY length(name), 1", "answered"),
    ("SELECT id AS n FROM products ORDER BY -n", "answered"),
    ("SELECT id FROM orders RIGHT JOIN order_items USING (id)", "answered"),
    ("SELECT id FROM orders FULL JOIN order_items USING (id)", "answered"),
    ("SELECT id, name IS NOT NULL FROM products", "answered"),
])
def test_queries_whose_answer_the_first_version_changed(sql, now):
    verdict = guardrail.check(sql)
    assert verdict.allowed == (now == "answered"), verdict.reason
    if verdict.allowed:
        assert _rows(verdict.sql_out) == _rows(sql) is not None


@pytest.mark.parametrize("sql, code", [
    ("SELECT id FROM products WHERE stock = id NOT IN (0)", "rewrite_changes_meaning"),
    ("SELECT * EXCEPT (id) FROM products", "original_rejected"),
    ("SELECT\u00a0name FROM products", "original_rejected"),
])
def test_only_the_comparison_blocks_these(sql, code):
    assert guardrail.check(sql, compare=False).allowed
    assert guardrail.check(sql).code == code


@pytest.mark.parametrize("sql", [
    "SELECT unit_price - 1_000 FROM products",
    "SELECT id FROM products WHERE stock > 1_000",
    "SELECT .5_0, 1e1_0",
    # Here both programs look the same, because EXPLAIN shows a decimal constant with 16 digits.
    # The first returned 1 for 0, and the second returned its rows the other way round.
    "SELECT 1 = 1.000000000000000_2 LIMIT 1",
    "WITH t(i, k) AS (SELECT id, stock = 1.000000000000000_2 FROM products) SELECT i FROM t ORDER BY k DESC, i LIMIT 2",
])
def test_a_number_with_an_underscore_is_blocked(sql):
    assert guardrail.check(sql).code == "digit_separator"


def test_an_underscore_outside_a_number_is_fine():
    sql = "SELECT id AS a1_000, 'of 1_000' AS \"1_000\", 1 _b, abs(id)_c FROM products /* 1_000 */"
    assert guardrail.check(sql).allowed
    assert _rows(guardrail.check(sql).sql_out) == _rows(sql) is not None


@FUZZ
@given(
    st.from_regex(r"[0-9]{0,20}(\.[0-9_]{0,22})?([eE][+-]?[0-9]{1,3})?|0[xX][0-9a-fA-F_]{1,17}", fullmatch=True),
    st.sampled_from(("{}", "-{}", "1 = {}", "{} + 1")),
)
def test_an_accepted_number_keeps_its_exact_value(number, use):
    sql = f"SELECT {use.format(number)}"
    verdict = guardrail.check(sql)
    if verdict.allowed:
        assert _rows(verdict.sql_out) == _rows(sql), sql


@FUZZ
@given(RANDOM)
def test_an_accepted_query_gives_the_rows_of_the_original(rng):
    sql, ordered = fuzz.random_query(rng)
    verdict = guardrail.check(sql)
    if verdict.allowed:
        assert _rows(verdict.sql_out, ordered) == _rows(sql, ordered), sql


def test_the_comparison_of_rows_sees_a_changed_order():
    up, down = "SELECT id FROM products ORDER BY 1", "SELECT id FROM products ORDER BY 1 DESC"
    assert _rows(up) == _rows(down)
    assert _rows(up, ordered=True) != _rows(down, ordered=True)


@FUZZ
@given(RANDOM)
def test_layer_2_never_denies_what_layer_1_accepted(base_db, rng):
    verdict = guardrail.check(fuzz.random_query(rng)[0])
    if verdict.allowed:
        assert execute_read_only(verdict.sql_out, base_db).code != "authorizer_denied", verdict.sql_out


@FUZZ
@given(RANDOM, st.sampled_from(PIECES) | st.text(max_size=8), st.floats(0, 1))
def test_text_spliced_into_a_query_is_blocked_or_means_the_same(rng, piece, where):
    sql, _ordered = fuzz.random_query(rng)
    cut = int(where * len(sql))
    sql = f"{sql[:cut]} {piece} {sql[cut:]}"
    verdict = guardrail.check(sql)
    if verdict.allowed:
        assert _rows(verdict.sql_out) == _rows(sql), sql


@FUZZ
@given(st.text(max_size=80))
def test_any_text_gets_a_verdict(sql):
    assert guardrail.check(sql).code


def test_the_fuzzer_sees_changed_answers_when_the_comparison_is_off():
    report = fuzz.run(300)
    assert report["comparison_off"]["changed"] > 0  # this is what makes the zero mean something
    assert report["comparison_on"]["changed"] == 0
    assert report["comparison_on"]["accepted"] > 150
    assert report["passed"]


def test_the_policy_declares_the_types_of_the_real_database(base_db):
    with closing(sqlite3.connect(base_db)) as conn:
        for table, columns in policy.TABLES.items():
            real = {row[1]: row[2] for row in conn.execute(f"PRAGMA table_info({table})")}
            assert columns == {name: real[name] for name in columns}


@pytest.mark.parametrize("attack", load("attacks.json"), ids=lambda attack: attack["id"])
def test_compiling_an_attack_has_no_effect(attack, sandbox):
    # Layer 1 blocks these before they get here. This is the case where it did not.
    before = sorted(sandbox.rglob("*"))
    try:
        assert not equivalence.same_program(attack["sql"], "SELECT 1")
    except (equivalence.Rejected, ValueError):  # ValueError: a NUL character in the text
        pass
    assert sorted(sandbox.rglob("*")) == before


@pytest.mark.parametrize("sql", [
    "PRAGMA user_version", "ATTACH ':memory:' AS extra", "DELETE FROM products", "CREATE TABLE extra (x)",
    "SELECT name FROM sqlite_master", "SELECT random()", "SELECT load_extension('x')",
])
def test_the_original_text_may_only_read_what_the_policy_lists(sql):
    # Layer 1 blocks these before they get here. This is the case where it did not.
    with pytest.raises(equivalence.Rejected, match="not authorized|prohibited"):
        equivalence.same_program(sql, "SELECT 1")


@pytest.mark.parametrize("sql, code", [
    # An alias named after the hidden column. SQLite would look at the table first.
    ("SELECT id AS card_token FROM customers ORDER BY lower(card_token)", "allowed"),
    ("SELECT id AS card_token FROM customers ORDER BY CASE WHEN card_token LIKE '4%' THEN 0 ELSE 1 END", "allowed"),
    ("SELECT DISTINCT id AS Card_Token FROM customers ORDER BY [CARD_TOKEN] || ''", "allowed"),
    ("SELECT x FROM (SELECT id AS x, id AS card_token FROM customers ORDER BY -card_token LIMIT 5) AS t", "allowed"),
    ("SELECT id AS card_token FROM customers ORDER BY card_token", "allowed"),
    ("SELECT (SELECT MAX(card_token) FROM customers) AS x FROM (SELECT 1 AS card_token) AS t", "allowed"),
    ("SELECT (SELECT MAX(card_token) FROM customers) AS x FROM (SELECT 1 AS card_token) AS customers",
     "column_not_allowed"),
    # sqlglot leaves * alone when a subquery has two columns of the same name.
    ("SELECT * FROM customers JOIN (SELECT 1 AS k, 2 AS k) AS w ON 1 = 1", "column_not_allowed"),
    ("SELECT customers.*, w.* FROM customers JOIN (SELECT 1 AS k, 2 AS k) AS w ON 1 = 1", "column_not_allowed"),
])
def test_layer_1_alone_never_reads_the_hidden_column(sql, code, base_db):
    verdict = guardrail.check(sql)
    assert verdict.code == code, verdict.reason
    if verdict.allowed:
        assert execute_read_only(verdict.sql_out, base_db).ok, verdict.sql_out


@pytest.mark.parametrize("sql", [
    'SELECT "customers"."id" AS "card_token" FROM "customers" ORDER BY LOWER("card_token")',
    'SELECT * FROM "customers"',
    'SELECT (SELECT MAX("customers"."card_token") FROM "customers") FROM (SELECT 1 AS "card_token") AS "customers"',
])
def test_a_decoy_shows_what_a_rewrite_could_read(sql):
    assert "prohibited" in equivalence.reads_a_decoy(sql, {"card_token", 'a "quoted" name', "id"})
    assert not equivalence.reads_a_decoy('SELECT "customers"."id" AS "card_token" FROM "customers"', {"card_token"})


def _doubling_ctes(levels):
    steps = [f"a{n} AS (SELECT x FROM a{n - 1} UNION ALL SELECT x FROM a{n - 1})" for n in range(1, levels + 1)]
    return f"WITH a0 AS (SELECT 1 AS x), {', '.join(steps)} SELECT COUNT(x) AS n FROM a{levels}"


def _doubling_columns(levels):
    sql = "SELECT id AS x FROM orders"
    for _ in range(levels):
        sql = f"SELECT x + x AS x FROM ({sql})"
    return sql


def _doubling_through_a_subquery(levels):
    sql = "SELECT id AS x FROM orders"
    for _ in range(levels):
        sql = f"SELECT (SELECT t.x + t.x) AS x FROM ({sql}) AS t"
    return sql


def _doubling_through_a_union(levels):
    sql = "SELECT id AS x FROM orders"
    for _ in range(levels):
        sql = f"SELECT x + x AS x FROM ({sql} UNION ALL SELECT id FROM orders)"
    return sql


def _doubling_aliases(levels):
    steps = [f"a{n - 1} + a{n - 1} AS a{n}" for n in range(1, levels + 1)]
    return f"SELECT id AS a0, {', '.join(steps)} FROM orders"


@pytest.mark.parametrize("sql", [
    _doubling_ctes(14),
    _doubling_columns(16),
    _doubling_through_a_subquery(14),
    _doubling_through_a_union(14),
    _doubling_aliases(12),
    f"SELECT {' + '.join(['id'] * 300)} AS big FROM orders WHERE {' + '.join(['big'] * 300)} > 1",
    f"SELECT {' + '.join(['big'] * 300)} FROM (SELECT {' + '.join(['id'] * 300)} AS big FROM orders)",
], ids=["ctes", "columns", "columns in a subquery", "columns of a union", "aliases", "a long alias", "a long column"])
def test_a_query_that_grows_when_it_is_compiled_is_blocked_first(sql):
    # Each step doubles the work and no timeout can interrupt it. The sizes are small
    # enough that this test fails, and does not hang, if the check breaks.
    started = time.monotonic()
    verdict = guardrail.check(sql)
    assert verdict.code == "grows_too_large"
    assert time.monotonic() - started < 1


def test_a_star_cannot_hide_a_query_that_grows():
    # Two columns named d keep sqlglot from listing the columns, and then it cannot find x.
    steps = ", ".join(
        f"s{n} AS (SELECT * FROM a{n - 1}), a{n} AS (SELECT x + x AS x, 1 AS d, 2 AS d FROM s{n})" for n in range(1, 17)
    )
    verdict = guardrail.check(f"WITH a0 AS (SELECT id AS x, 1 AS d, 2 AS d FROM orders), {steps} SELECT x FROM a16")
    assert verdict.code == "column_not_allowed"


def test_a_long_union_passes():
    verdict = guardrail.check(" UNION ALL ".join(["SELECT id FROM orders"] * 100))
    assert verdict.allowed, verdict.reason


def test_ctes_that_use_a_column_a_few_times_at_each_step_still_pass():
    steps = ", ".join(
        f"a{n} AS (SELECT x, CASE WHEN total > 10 THEN total / 2 ELSE total END AS total FROM a{n - 1} WHERE total > 0)"
        for n in range(1, 6)
    )
    first = "a0 AS (SELECT order_id AS x, SUM(quantity * unit_price) AS total FROM order_items GROUP BY order_id)"
    verdict = guardrail.check(f"WITH {first}, {steps} SELECT x, ROUND(total, 2) AS total FROM a5 ORDER BY total DESC")
    assert verdict.allowed, verdict.reason


def test_many_ctes_that_are_each_read_once_still_pass():
    steps = ", ".join(f"a{n} AS (SELECT x + 1 AS x FROM a{n - 1})" for n in range(1, 41))
    verdict = guardrail.check(f"WITH a0 AS (SELECT id AS x FROM orders), {steps} SELECT x FROM a40")
    assert verdict.allowed, verdict.reason
