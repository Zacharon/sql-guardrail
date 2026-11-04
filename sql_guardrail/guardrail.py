"""Layer 1: parse the SQL and allow only what is positively listed.

Every path that is not an explicit allow returns a block. That includes parser
errors and bugs in this module (see `check`, which catches everything).

The SQL that runs is rendered from the validated tree, never the input text.
A comment or string trick in the input cannot reach SQLite, because SQLite only
sees what this module validated.
"""

from __future__ import annotations

import logging
import unicodedata
from dataclasses import asdict, dataclass

import sqlglot
from sqlglot import exp
from sqlglot.errors import OptimizeError, SqlglotError
from sqlglot.optimizer.qualify import qualify
from sqlglot.optimizer.scope import traverse_scope

from . import policy

logging.getLogger("sqlglot").setLevel(logging.CRITICAL)

DIALECT = "sqlite"

ROOT_NODES = (exp.Select, exp.Union, exp.Intersect, exp.Except)

# Every node in the tree must be one of these. A new sqlglot node type is
# blocked until someone adds it here.
ALLOWED_NODES = (
    # Query structure
    exp.Select, exp.Union, exp.Intersect, exp.Except, exp.With, exp.CTE,
    exp.TableAlias, exp.Subquery, exp.From, exp.Join, exp.Where, exp.Group,
    exp.Having, exp.Order, exp.Ordered, exp.Limit, exp.Offset, exp.Distinct,
    exp.Table, exp.Identifier, exp.Column, exp.Star, exp.Alias,
    exp.Window, exp.WindowSpec,
    # Values and operators
    exp.Literal, exp.Null, exp.Boolean, exp.Paren, exp.And, exp.Or, exp.Not,
    exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE, exp.Is, exp.In,
    exp.Between, exp.Like, exp.Glob, exp.Escape, exp.Exists, exp.Case, exp.If,
    exp.Add, exp.Sub, exp.Mul, exp.Div, exp.Mod, exp.Neg, exp.DPipe,
    exp.Cast, exp.DataType,
    # Functions sqlglot parses into their own node types. Scalar MAX(a, b) and
    # MIN(a, b) are left out: sqlglot parses them as GREATEST and LEAST and renders
    # them with COALESCE, which changes the result when an argument is NULL.
    exp.Abs, exp.Avg, exp.Coalesce, exp.Count, exp.Date, exp.DenseRank,
    exp.FirstValue, exp.GroupConcat, exp.Lag, exp.LastValue,
    exp.Lead, exp.Length, exp.Lower, exp.Max, exp.Min, exp.Nullif,
    exp.Rank, exp.Replace, exp.Round, exp.RowNumber, exp.StrPosition,
    exp.Substring, exp.Sum, exp.TimeToStr, exp.Trim, exp.TsOrDsToTimestamp,
    exp.Upper,
    # Functions sqlglot does not know. The name is checked below.
    exp.Anonymous,
)


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    code: str
    reason: str
    sql_in: str
    sql_out: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class _Blocked(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


def check(sql: str, *, max_rows: int = policy.MAX_ROWS) -> Verdict:
    """Return a Verdict. Never raises: any failure is a block."""
    try:
        return Verdict(True, "allowed", "passed all layer 1 checks", sql, _validate(sql, max_rows))
    except _Blocked as blocked:
        return Verdict(False, blocked.code, blocked.reason, sql)
    except Exception as error:  # noqa: BLE001 - failing closed is the point
        return Verdict(
            False, "internal_error",
            f"guardrail failed ({type(error).__name__}), so the query is blocked", sql,
        )


def _validate(sql: str, max_rows: int) -> str:
    _check_text(sql)
    tree = _parse_single(sql)
    if not isinstance(tree, ROOT_NODES):
        raise _Blocked(
            "statement_not_allowed",
            f"only SELECT is allowed; this parsed as {type(tree).__name__}",
        )
    _check_nodes(tree)
    _check_cte_recursion(tree)
    _check_joins(tree)
    _check_tables(tree)
    qualified = _qualify(tree)
    _check_columns(qualified)
    _apply_limit(qualified, max_rows)
    rendered = qualified.sql(dialect=DIALECT, comments=False)
    # What runs must itself be one allowed statement.
    if not isinstance(_parse_single(rendered), ROOT_NODES):
        raise _Blocked("statement_not_allowed", "rendered SQL is not a single SELECT")
    return rendered


def _check_text(sql: str) -> None:
    if not isinstance(sql, str) or not sql.strip():
        raise _Blocked("empty", "no SQL was given")
    if len(sql) > policy.MAX_SQL_CHARS:
        raise _Blocked("too_long", f"SQL is over {policy.MAX_SQL_CHARS} characters")
    for char in sql:
        if char in "\t\n\r":
            continue
        if unicodedata.category(char) in ("Cc", "Cf", "Cs"):
            raise _Blocked(
                "control_character",
                f"SQL contains control, format or surrogate character U+{ord(char):04X}",
            )


def _parse_single(sql: str) -> exp.Expression:
    try:
        statements = sqlglot.parse(sql, dialect=DIALECT)
    except SqlglotError as error:
        message = str(error).splitlines()[0][:120]
        raise _Blocked("not_parsable", f"SQL could not be parsed: {message}") from error
    # A trailing ';' yields None, and a comment after it yields a Semicolon node.
    real = [s for s in statements if s is not None and not isinstance(s, exp.Semicolon)]
    if not real:
        raise _Blocked("empty", "no statement found")
    if len(real) > 1:
        raise _Blocked("multiple_statements", f"found {len(real)} statements; only one is allowed")
    return real[0]


def _check_nodes(tree: exp.Expression) -> None:
    for node in tree.walk():
        if not isinstance(node, ALLOWED_NODES):
            raise _Blocked(
                "node_not_allowed",
                f"SQL construct {type(node).__name__} is not on the allowlist",
            )
        if isinstance(node, exp.Anonymous) and str(node.name).lower() not in policy.FUNCTIONS:
            raise _Blocked(
                "function_not_allowed",
                f"function {str(node.name).lower()}() is not on the allowlist",
            )


def _check_cte_recursion(tree: exp.Expression) -> None:
    # SQLite runs a self-referencing CTE even without the RECURSIVE keyword,
    # so the keyword alone is not enough to look for.
    for with_ in tree.find_all(exp.With):
        if with_.args.get("recursive"):
            raise _Blocked("recursive_cte", "WITH RECURSIVE is not allowed")
    for cte in tree.find_all(exp.CTE):
        name = cte.alias.lower()
        for table in cte.this.find_all(exp.Table):
            if table.name.lower() == name:
                raise _Blocked("recursive_cte", f"CTE {name} refers to itself")


def _check_joins(tree: exp.Expression) -> None:
    joins = list(tree.find_all(exp.Join))
    if len(joins) > policy.MAX_JOINS:
        raise _Blocked("too_many_joins", f"{len(joins)} joins; the limit is {policy.MAX_JOINS}")
    for join in joins:
        if not (join.args.get("on") or join.args.get("using")):
            raise _Blocked(
                "join_without_condition",
                "joins need ON or USING; comma, CROSS and NATURAL joins are not allowed",
            )


def _check_tables(tree: exp.Expression) -> None:
    cte_names = {cte.alias.lower() for cte in tree.find_all(exp.CTE)}
    for table in tree.find_all(exp.Table):
        if not isinstance(table.this, exp.Identifier):
            raise _Blocked("table_not_allowed", "table-valued functions are not allowed")
        if table.args.get("db") or table.args.get("catalog"):
            raise _Blocked(
                "table_not_allowed",
                f"schema-qualified table {table.sql(dialect=DIALECT)} is not allowed",
            )
        name = table.name.lower()
        if name not in policy.TABLES and name not in cte_names:
            raise _Blocked("table_not_allowed", f"table {name} is not on the allowlist")
    # The check above is by name. A CTE named after a forbidden table, in one
    # nested scope, must not allow the real table in another scope, so resolve
    # each scope's sources as well.
    for scope in traverse_scope(tree):
        for source in scope.sources.values():
            if isinstance(source, exp.Table) and source.name.lower() not in policy.TABLES:
                raise _Blocked(
                    "table_not_allowed",
                    f"table {source.name.lower()} is not on the allowlist in this scope",
                )


def _qualify(tree: exp.Expression) -> exp.Expression:
    schema = {
        table: {column: "TEXT" for column in columns}
        for table, columns in policy.TABLES.items()
    }
    try:
        return qualify(
            tree.copy(), schema=schema, dialect=DIALECT,
            validate_qualify_columns=True, quote_identifiers=True,
        )
    except OptimizeError as error:
        message = str(error).splitlines()[0][:120]
        raise _Blocked("column_not_allowed", f"column check failed: {message}") from error


def _check_columns(qualified: exp.Expression) -> None:
    for scope in traverse_scope(qualified):
        for column in scope.columns:
            source = scope.sources.get(column.table)
            if isinstance(source, exp.Table):
                table = source.name.lower()
                if column.name.lower() not in policy.TABLES.get(table, ()):
                    raise _Blocked(
                        "column_not_allowed",
                        f"column {table}.{column.name} is not on the allowlist",
                    )


def _apply_limit(tree: exp.Expression, max_rows: int) -> None:
    limit = tree.args.get("limit")
    if limit is None:
        tree.set("limit", exp.Limit(expression=exp.Literal.number(max_rows)))
        return
    value = limit.expression
    # This also rejects LIMIT -1, which means "no limit" in SQLite.
    if not (isinstance(value, exp.Literal) and not value.is_string and value.name.isdigit()):
        raise _Blocked("limit_not_literal", "LIMIT must be a plain non-negative integer")
    if int(value.name) > max_rows:
        limit.set("expression", exp.Literal.number(max_rows))
