"""Random queries that ask one question: did the rewrite change the answer?

Each query runs twice against a small database, once as written and once as the
guardrail rewrote it, and the rows are compared, with their order if the query sets
one. Comparing rows is separate from the check under test, which compares compiled
programs and never looks at rows.

The database holds only the allowed columns, plus the values that expose a
changed meaning: NULLs, numbers stored as text, zeros, negatives and ties.

Every rewrite that layer 1 accepts is also given to layer 2's authorizer on the
full schema. Layer 1 is supposed to stop every read of a hidden column by itself,
so a refusal there means that it did not.
"""

# Building SQL from strings is what this module does. Every part comes from the
# constants below, none from outside, and it only runs on an in-memory database.
# ruff: noqa: S608

from __future__ import annotations

import random
import sqlite3
from collections import Counter

import sqlglot

from . import guardrail, policy
from .db import SCHEMA
from .executor import make_authorizer

SEED = 20261226
ALIASES = {"products": "p", "orders": "o", "order_items": "i", "customers": "c", "suppliers": "s"}
HIDDEN = "card_token"  # A real column of customers that the policy leaves out.
JOINS = (
    ("orders", "customers", "c.id = o.customer_id"), ("order_items", "orders", "o.id = i.order_id"),
    ("order_items", "products", "p.id = i.product_id"), ("products", "suppliers", "s.id = p.supplier_id"),
)
LITERALS = (
    "1", "0", "2", "10", "1.5", ".5", "1e2", "1_000", "-3", "'5'", "'abc'", "''", "'it''s'",
    "'2025-03-04'", "NULL", "TRUE", "FALSE",
)
OPERATORS = ("+", "-", "*", "/", "%", "||", "=", "==", "<>", "!=", "<", "<=", ">", ">=", "AND", "OR", "IS", "IS NOT")
CAST_TYPES = (
    "INTEGER", "REAL", "TEXT", "INT", "BIGINT", "FLOAT", "DOUBLE", "NUMERIC", "DECIMAL", "DECIMAL(10, 2)",
    "VARCHAR(10)", "BOOLEAN", "DATE", "DATETIME",
)
CALLS = (
    "abs({0})", "length({0})", "lower({0})", "upper({0})", "trim({0})", "ltrim({0})", "rtrim({0}, '1')",
    "round({0})", "round({0}, 1)", "substr({0}, 2)", "substr({0}, -2, 1)", "substring({0}, 1, 2)",
    "replace({0}, '1', {1})", "instr({0}, {1})", "coalesce({0}, {1})", "ifnull({0}, {1})", "nullif({0}, {1})",
    "iif({0}, {1}, 7)", "date({0})", "date({0}, '+1 month')", "strftime('%Y-%m', {0})", "julianday({0})",
    "like({0}, {1})", "glob({0}, {1})",
)
AGGREGATES = (
    "count(*)", "count({0})", "count(DISTINCT {0})", "sum({0})", "avg({0})", "min({0})", "max({0})",
    "total({0})", "group_concat({0})", "group_concat({0}, ';')",
)
WINDOWS = (
    "row_number() OVER (ORDER BY {0}, {1})", "rank() OVER (PARTITION BY {0} ORDER BY {1})",
    "sum({0}) OVER (ORDER BY {1})", "lag({0}) OVER (ORDER BY {1})", "lead({0}, 1, 9) OVER (ORDER BY {1} DESC)",
    "avg({0}) OVER (ORDER BY {1} ROWS BETWEEN 1 PRECEDING AND CURRENT ROW)",
)


def _pick(rng: random.Random, items):
    # Only rng.random() is used: it is stable across Python versions, and 0.0 picks
    # the first and simplest item, so a failing query shrinks to something readable.
    return items[int(rng.random() * len(items))]


def _chance(rng: random.Random, probability: float) -> bool:
    return rng.random() >= 1 - probability


def _expression(rng, columns, depth=2) -> str:
    if depth == 0 or _chance(rng, 0.3):
        return _pick(rng, LITERALS) if _chance(rng, 0.45) else _pick(rng, columns)

    def sub():
        text = _expression(rng, columns, depth - 1)
        return f"({text})" if _chance(rng, 0.25) else text

    kind = _pick(rng, ("operator", "operator", "operator", "call", "cast", "in", "between", "like",
                       "null", "not", "case", "minus"))
    if kind == "operator":
        return f"{sub()} {_pick(rng, OPERATORS)} {sub()}"
    if kind == "call":
        return _pick(rng, CALLS).format(sub(), sub())
    if kind == "cast":
        return f"CAST({sub()} AS {_pick(rng, CAST_TYPES)})"
    negated = "NOT " if _chance(rng, 0.4) else ""
    if kind == "in":
        return f"{sub()} {negated}IN ({sub()}, {sub()})"
    if kind == "between":
        return f"{sub()} {negated}BETWEEN {sub()} AND {sub()}"
    if kind == "like":
        return f"{sub()} {negated}{_pick(rng, ('LIKE', 'GLOB'))} {_pick(rng, ('%a%', '*a*', '_5', '%'))!r}"
    if kind == "null":
        return f"{sub()} IS {negated}NULL"
    if kind == "not":
        return f"NOT {sub()}"
    if kind == "case":
        subject = f" {sub()}" if _chance(rng, 0.4) else ""
        return f"CASE{subject} WHEN {sub()} THEN {sub()} ELSE {sub()} END"
    return f"-{_pick(rng, columns)}"


def _source(rng) -> tuple[str, list[str]]:
    """A FROM clause and the columns it offers."""
    kind = _pick(rng, ("table", "table", "alias", "join", "using", "derived"))
    if kind == "table":
        table = _pick(rng, tuple(policy.TABLES))
        return table, list(policy.TABLES[table])
    if kind == "alias":
        table = _pick(rng, tuple(policy.TABLES))
        return f"{table} AS {ALIASES[table]}", [f"{ALIASES[table]}.{name}" for name in policy.TABLES[table]]
    if kind == "derived":
        table = _pick(rng, tuple(policy.TABLES))
        names = list(policy.TABLES[table])
        return f"(SELECT * FROM {table} WHERE {_expression(rng, names, 1)}) AS t", names
    left, right, condition = _pick(rng, JOINS)
    columns = [f"{ALIASES[t]}.{name}" for t in (left, right) for name in policy.TABLES[t]]
    side = _pick(rng, ("JOIN", "LEFT JOIN", "INNER JOIN", "RIGHT JOIN", "FULL JOIN"))
    if kind == "using":
        return f"{left} AS {ALIASES[left]} {side} {right} AS {ALIASES[right]} USING (id)", ["id", *columns]
    return f"{left} AS {ALIASES[left]} {side} {right} AS {ALIASES[right]} ON {condition}", columns


def _select(rng) -> tuple[str, int, list[str]]:
    """One SELECT, how many columns it returns, and the names it gives them."""
    source, columns = _source(rng)
    where = f" WHERE {_expression(rng, columns)}" if _chance(rng, 0.5) else ""
    if _chance(rng, 0.3):
        key = _expression(rng, columns, 1)
        value = _pick(rng, AGGREGATES).format(_expression(rng, columns, 1))
        having = f" HAVING {value} {_pick(rng, ('>', '=', '<>'))} {_pick(rng, LITERALS)}" if _chance(rng, 0.3) else ""
        by = _pick(rng, ("k", "1", key))
        # Without a real key, GROUP BY 1 on a constant is still valid SQL.
        return f"SELECT {key} AS k, {value} AS v FROM {source}{where} GROUP BY {by}{having}", 2, ["k", "v"]
    items, names = [], []
    for number in range(1 + int(rng.random() * 3)):
        if _chance(rng, 0.15):
            text = _pick(rng, WINDOWS).format(_pick(rng, columns), _pick(rng, columns))
        else:
            text = _expression(rng, columns)
        # Reusing a real column name as an alias is where name lookup rules differ.
        name = _pick(rng, ("", f"a{number}", _pick(rng, columns).split(".")[-1], HIDDEN))
        items.append(f"{text} AS {name}" if name else text)
        names += [name] if name else []
    distinct = "DISTINCT " if _chance(rng, 0.15) else ""
    return f"SELECT {distinct}{', '.join(items)} FROM {source}{where}", len(items), names


def random_query(rng: random.Random) -> tuple[str, bool]:
    """One read-only query, and whether it sets the order of its rows. Most are valid SQLite.

    An ORDER BY always ends with every column, so only equal rows can change places.
    LIMIT only follows such an ORDER BY.
    """
    text, width, names = _select(rng)
    if _chance(rng, 0.1):
        for _ in range(1 + int(rng.random() * 2)):
            other, other_width, _ = _select(rng)
            if other_width == width:
                text += f" {_pick(rng, ('UNION ALL', 'UNION', 'EXCEPT', 'INTERSECT'))} {other}"
                names = []  # SQLite does not sort these by an expression.
    elif _chance(rng, 0.1):
        text = f"WITH w AS ({text}) SELECT * FROM w"
    ordered = _chance(rng, 0.3)
    if ordered:
        order = [f"{n}{_pick(rng, ('', ' DESC', ' NULLS LAST', ' DESC NULLS FIRST'))}" for n in range(1, width + 1)]
        if names and _chance(rng, 0.4):
            order.insert(0, _expression(rng, names, 1))
        text += f" ORDER BY {', '.join(order)}"
        if _chance(rng, 0.5):
            text += _pick(rng, (" LIMIT 3", " LIMIT 2 OFFSET 1", " LIMIT 1, 3"))
    return text, ordered


def probe_database() -> sqlite3.Connection:
    """The allowed columns only, with rows chosen to expose a changed meaning."""
    conn = sqlite3.connect(":memory:")
    values = {
        "INTEGER": (1, 2, 3, None, 0, -4, 5), "REAL": (1.5, 0.0, None, 109.91, -2.25, 1000.0, 3.0),
        "TEXT": ("abc", "5", None, "2025-03-04", "it's", "", "10.50"),
    }
    for number, (table, columns) in enumerate(policy.TABLES.items()):
        conn.execute(f"CREATE TABLE {table} ({', '.join(f'{name} {kind}' for name, kind in columns.items())})")
        rows = [
            [row + 1 if name == "id" else values[kind][(row * (place + 2) + place + number) % 7]
             for place, (name, kind) in enumerate(columns.items())]
            for row in range(7)
        ]
        conn.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(columns))})", rows)
    return conn


def answer(conn: sqlite3.Connection, sql: str, ordered: bool = False) -> list[str] | None:
    """The rows in a comparable form, or None if SQLite gives an error.

    Without `ordered` the rows are sorted, because SQLite may return them in any order.
    """
    try:
        rows = [repr(row) for row in conn.execute(sql).fetchmany(policy.MAX_ROWS)]
    except (sqlite3.Error, sqlite3.Warning):
        return None
    return rows if ordered else sorted(rows)


def run(count: int = 1000, seed: int = SEED) -> dict:
    """Judge the same queries with the comparison off (the negative control) and on."""
    rng = random.Random(seed)
    conn = probe_database()
    off, on = Counter(accepted=0, changed=0), Counter(accepted=0, changed=0)
    blocked_with_same_rows = blocked_as_invalid = refused_by_layer_2 = 0
    caught = []
    denials: list[str] = []
    full_schema = sqlite3.connect(":memory:")
    full_schema.executescript(SCHEMA)
    full_schema.set_authorizer(make_authorizer(denials))
    for _ in range(count):
        sql, ordered = random_query(rng)
        expected = answer(conn, sql, ordered)
        checked = guardrail.check(sql)
        unchecked = checked if checked.allowed else guardrail.check(sql, compare=False)
        on["accepted"] += checked.allowed
        if checked.allowed:
            on["changed"] += answer(conn, checked.sql_out, ordered) != expected
            denials.clear()
            answer(full_schema, checked.sql_out)  # The tables are empty. Only the authorizer matters.
            refused_by_layer_2 += bool(denials)
        off["accepted"] += unchecked.allowed
        # The parser reads some text that SQLite rejects. The comparison blocks that too.
        blocked_as_invalid += unchecked.allowed and not checked.allowed and expected is None
        rows = answer(conn, unchecked.sql_out, ordered) if unchecked.allowed else None
        if rows is None or expected is None:  # An error is visible. Other rows are not.
            continue
        off["changed"] += rows != expected
        if not checked.allowed:
            blocked_with_same_rows += rows == expected
            if rows != expected:
                caught.append({"sql": sql, "would_have_run": unchecked.sql_out, "code": checked.code})
    conn.close()
    full_schema.close()
    return {
        "passed": on["changed"] == 0 and off["changed"] > 0 and refused_by_layer_2 == 0,
        "environment": {"sqlite": sqlite3.sqlite_version, "sqlglot": sqlglot.__version__},
        "queries": count, "seed": seed,
        "comparison_off": dict(off), "comparison_on": dict(on),
        "blocked_with_same_rows": blocked_with_same_rows,
        "blocked_as_invalid": blocked_as_invalid,
        "refused_by_layer_2": refused_by_layer_2,
        "shortest_caught": sorted(caught, key=lambda item: (len(item["sql"]), item["sql"]))[:8],
    }
