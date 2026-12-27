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


def _rows(sql):
    with closing(fuzz.probe_database()) as conn:
        return fuzz.answer(conn, sql)


@pytest.mark.parametrize("sql, now", [
    # sqlglot reads 1_000 as `1 AS _000`. SQLite before 3.46 rejects it, so either way it is blocked.
    ("SELECT SUM(unit_price - 1_000) FROM products", "blocked"),
    # SQLite reads (stock = id) NOT IN (0). sqlglot reads stock = (id NOT IN (0)).
    ("SELECT id FROM products WHERE stock = id NOT IN (0)", "blocked"),
    ("SELECT CAST(SUM(stock) AS DECIMAL) / COUNT(*) FROM products", "answered"),
    ("SELECT CAST(order_date AS DATE) FROM orders", "answered"),
    ("SELECT CAST(unit_price AS BOOLEAN) FROM products", "answered"),
    ("SELECT COUNT(*) FROM orders JOIN order_items USING (id) WHERE id = '5'", "answered"),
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


@FUZZ
@given(RANDOM)
def test_an_accepted_query_gives_the_rows_of_the_original(rng):
    sql = fuzz.random_query(rng)
    verdict = guardrail.check(sql)
    if verdict.allowed:
        assert _rows(verdict.sql_out) == _rows(sql), sql


@FUZZ
@given(RANDOM)
def test_layer_2_never_denies_what_layer_1_accepted(base_db, rng):
    verdict = guardrail.check(fuzz.random_query(rng))
    if verdict.allowed:
        assert execute_read_only(verdict.sql_out, base_db).code != "authorizer_denied", verdict.sql_out


@FUZZ
@given(RANDOM, st.sampled_from(PIECES) | st.text(max_size=8), st.floats(0, 1))
def test_text_spliced_into_a_query_is_blocked_or_means_the_same(rng, piece, where):
    sql = fuzz.random_query(rng)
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


def _doubling_ctes(levels):
    steps = [f"a{n} AS (SELECT x FROM a{n - 1} UNION ALL SELECT x FROM a{n - 1})" for n in range(1, levels + 1)]
    return f"WITH a0 AS (SELECT 1 AS x), {', '.join(steps)} SELECT COUNT(x) AS n FROM a{levels}"


def test_ctes_that_double_at_every_step_are_blocked_before_sqlite_compiles_them():
    # Compile time doubles too, and no timeout interrupts it. 14 levels take about a
    # second, so if this check breaks the test fails instead of hanging.
    started = time.monotonic()
    verdict = guardrail.check(_doubling_ctes(14))
    assert verdict.code == "too_many_selects"
    assert time.monotonic() - started < 1


def test_many_ctes_that_are_each_read_once_still_pass():
    steps = ", ".join(f"a{n} AS (SELECT x + 1 AS x FROM a{n - 1})" for n in range(1, 41))
    verdict = guardrail.check(f"WITH a0 AS (SELECT id AS x FROM orders), {steps} SELECT x FROM a40")
    assert verdict.allowed, verdict.reason
