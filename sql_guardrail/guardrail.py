"""Layer 1: parse the SQL and allow only what is positively listed.

Every path that is not an explicit allow returns a block. That includes parser
errors and bugs in this module (see `check`, which catches everything).

The SQL that runs is rendered from the validated tree, never the input text.
A comment or string trick in the input cannot reach the data, because only what
this module validated ever runs. SQLite then has to confirm that the two mean the
same (equivalence.py), so that a rewrite with another answer is blocked.
"""

from __future__ import annotations

import logging
import unicodedata
from dataclasses import asdict, dataclass
from itertools import zip_longest

import sqlglot
from sqlglot import exp
from sqlglot.dialects.sqlite import SQLite
from sqlglot.errors import OptimizeError, SqlglotError
from sqlglot.generator import Generator
from sqlglot.optimizer.qualify import qualify
from sqlglot.optimizer.scope import Scope, traverse_scope
from sqlglot.tokens import TokenType

from . import equivalence, policy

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


def check(sql: str, *, max_rows: int = policy.MAX_ROWS, compare: bool = True) -> Verdict:
    """Return a Verdict. Never raises: any failure is a block.

    `compare=False` skips the check that the rewrite kept the meaning. It exists
    for the negative control in the fuzz test and nothing else uses it.
    """
    try:
        return Verdict(True, "allowed", "passed all layer 1 checks", sql, _validate(sql, max_rows, compare))
    except _Blocked as blocked:
        return Verdict(False, blocked.code, blocked.reason, sql)
    except equivalence.TooLong:
        reason = f"SQLite needs more than {policy.MAX_PROGRAM_STEPS} steps for this query, or too much memory"
        return Verdict(False, "grows_too_large", reason, sql)
    except Exception as error:  # noqa: BLE001 - failing closed is the point
        return Verdict(
            False, "internal_error",
            f"guardrail failed ({type(error).__name__}), so the query is blocked", sql,
        )


def _validate(sql: str, max_rows: int, compare: bool) -> str:
    _check_text(sql)
    _check_numbers(sql)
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
    rewritten = _render(qualified)
    if compare:
        _check_same_meaning(sql, rewritten)
    _check_hidden_columns(qualified, rewritten)
    _apply_limit(qualified, max_rows)
    rendered = _render(qualified)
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


def _check_numbers(sql: str) -> None:
    # SQLite reads 1_000 as 1000, sqlglot as 1 AS _000. Comparing the two programs shows
    # that, unless the lost digits are tiny: EXPLAIN writes a decimal constant with 16
    # digits, so 1.000000000000000_2 looks the same as 1.
    try:
        tokens = sqlglot.tokenize(sql, read=DIALECT)
    except SqlglotError:
        return  # _parse_single says what is wrong with the text
    for token in tokens:
        if token.token_type == TokenType.NUMBER and sql[token.end + 1 : token.end + 2] == "_":
            raise _Blocked("digit_separator", "write numbers without underscores: 1000, not 1_000")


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
    tree = tree.copy()
    for node in tree.find_all(exp.Coalesce):
        node.meta["original"] = True
    try:
        # Two passes, because sqlglot replaces an alias with a copy of what it stands
        # for. The first pass finds the table of every column without copying, so that
        # the size can be checked before the second pass, or SQLite, copies anything.
        tree = qualify(
            tree, schema=policy.TABLES, dialect=DIALECT, expand_alias_refs=False,
            validate_qualify_columns=False, quote_identifiers=False,
        )
        _check_growth(tree)
        qualified = qualify(
            tree, schema=policy.TABLES, dialect=DIALECT,
            validate_qualify_columns=True, quote_identifiers=True,
        )
    except OptimizeError as error:
        message = str(error).splitlines()[0][:120]
        raise _Blocked("column_not_allowed", f"column check failed: {message}") from error
    # For a column named in USING, sqlglot writes COALESCE(a.id, b.id). SQLite does that
    # for FULL JOIN only. It reads b.id for RIGHT JOIN and a.id for the others, and the
    # difference shows: a.id = '5' compares as numbers, COALESCE does not.
    for node in list(qualified.find_all(exp.Coalesce)):
        if "original" in node.meta:
            continue
        sides = {join.side for join in node.parent_select.args.get("joins") or ()}
        if "FULL" not in sides:
            node.replace(node.expressions[-1] if "RIGHT" in sides else node.this)
    for scope in traverse_scope(qualified):
        _write_out_order_by(scope)
    return qualified


def _write_out_order_by(scope: Scope) -> None:
    # sqlglot leaves a bare name in ORDER BY if the query returns a column of that name.
    # On its own, ORDER BY name means that result. Inside an expression SQLite looks for
    # a column of the tables first, so a name shared with a hidden column would sort by
    # it. Write out what the name means for the columns the policy lists.
    order = scope.expression.args.get("order")
    if not order or not isinstance(scope.expression, exp.Select):
        return
    meaning = {column.alias_or_name: column.unalias() for column in reversed(scope.expression.expressions)}
    for name, (_node, source) in scope.selected_sources.items():
        listed = policy.TABLES[source.name.lower()] if isinstance(source, exp.Table) else source.expression.named_selects
        meaning.update({column: exp.column(column, table=name, quoted=True) for column in listed})
    for column in list(order.find_all(exp.Column)):
        if not column.table and column.parent.parent is not order and column.name in meaning:
            column.replace(exp.paren(meaning[column.name]))


class _Writer(SQLite.Generator):
    """Writes SQL the way it came in, where sqlglot would translate it.

    By default CAST(x AS DECIMAL) becomes CAST(x AS REAL), CAST(x AS DATE) becomes
    DATE(x), and x IS NOT NULL becomes NOT x IS NULL. The first two give other answers.
    """

    TYPE_MAPPING = {exp.DType.VARBINARY: "BLOB"}  # sqlglot reads BLOB as VARBINARY
    cast_sql = Generator.cast_sql

    def not_sql(self, expression: exp.Not) -> str:
        test = expression.this
        if isinstance(test, exp.Is) and isinstance(test.expression, exp.Null):
            return f"{self.sql(test, 'this')} IS NOT NULL"
        return super().not_sql(expression)


def _render(tree: exp.Expression) -> str:
    return _Writer(dialect=DIALECT, comments=False).generate(tree)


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


def _check_growth(tree: exp.Expression) -> None:
    """Block a query that becomes huge once everything is copied to where it is used.

    sqlglot writes out the expression behind each alias. SQLite then copies a CTE to
    each place that reads it, and the expression behind a column to each place that
    uses it. If every step uses the step before it twice, the size doubles each time,
    and a few hundred characters become millions of parts. The executor's timeout
    is no help, because SQLite hardly checks it while it compiles. So the parts are
    counted here, without making the copies.

    This is an estimate. SQLite makes other copies too, such as the outer query for each
    branch of a UNION ALL that it reads. Those lengthen the program, and SQLite stops at
    policy.MAX_PROGRAM_STEPS. The copies counted here come first, before there is a program.
    """
    written = 0  # parts in the whole query as sqlglot will write it
    sizes: dict[int, int] = {}  # parts SQLite compiles for each query, by the query's id()
    returned: dict[int, list[tuple[str, int]]] = {}  # name and size of each column it returns

    def behind(column: exp.Column, scope: Scope | None) -> int:
        while scope:
            source = scope.sources.get(column.table)
            if source:
                # A source that has not been counted is a table further on in the same FROM.
                # SQL has no way to use its columns here, and the next step blocks the query.
                columns = returned.get(id(source.expression), []) if isinstance(source, Scope) else []
                return max((size for name, size in columns if name == column.name), default=1)
            scope = scope.parent  # a subquery can use the columns of the query around it
        return 1

    def count(part: exp.Expression, scope: Scope, aliases: dict[str, tuple[int, int]]) -> tuple[int, int]:
        def nested(node: exp.Expression) -> bool:
            return node is not part and isinstance(node, (exp.With, *ROOT_NODES))

        text = compiled = 0
        for node in part.walk(prune=nested):
            if isinstance(node, exp.With):
                continue  # a CTE counts where it is read, not where it is written
            here, there = 1, 1
            if nested(node):
                here, there = 0, sizes[id(node)]
            elif isinstance(node, exp.Column) and node.table:
                there = behind(node, scope)
            elif isinstance(node, exp.Column):
                here, there = aliases.get(node.name, (1, 1))
            elif isinstance(node, exp.Table):
                source = scope.sources.get(node.alias_or_name)
                there += sizes[id(source.expression)] if isinstance(source, Scope) else 0
            text += here
            compiled += there
        return text, compiled

    for scope in traverse_scope(tree):  # a scope comes after the scopes it reads
        query = scope.expression
        aliases: dict[str, tuple[int, int]] = {}
        if isinstance(query, exp.Select):
            columns = []
            for column in query.expressions:
                name, (text, size) = column.alias_or_name, count(column, scope, aliases)
                columns.append((name, size))
                known = aliases.get(name, (0, 0))
                aliases[name] = (max(text, known[0]), max(size, known[1]))
        else:  # UNION and the like match columns by position and take the names on the left
            left, right = (returned[id(side.expression)] for side in scope.set_operation_scopes)
            pairs = zip_longest(left, right, fillvalue=("", 1))
            columns = [(name, max(size, other)) for (name, size), (_name, other) in pairs]
        returned[id(query)] = columns
        text, sizes[id(query)] = count(query, scope, aliases)
        written += text
        if written > policy.MAX_PARTS_WRITTEN or sizes[id(query)] > policy.MAX_PARTS_COMPILED:
            raise _Blocked(
                "grows_too_large",
                "this query becomes too large once each CTE, alias and column is copied to where it is used",
            )


def _check_same_meaning(original: str, rewritten: str) -> None:
    try:
        same = equivalence.same_program(original, rewritten)
    except equivalence.Rejected as error:
        raise _Blocked("original_rejected", f"SQLite will not compile this query: {error}") from error
    if not same:
        raise _Blocked(
            "rewrite_changes_meaning",
            "SQLite reads this query differently from the parser, so the checked version could give a wrong answer",
        )


def _check_hidden_columns(qualified: exp.Expression, rewritten: str) -> None:
    # The check above needs a column to be spelled out. Two things are not. SQLite reads
    # a bare name as a column first and an alias second. And sqlglot leaves * alone when
    # a subquery has two columns of the same name, so SQLite would fill in everything.
    names = {name.name.lower() for name in qualified.find_all(exp.Identifier)}
    refused = equivalence.reads_a_decoy(rewritten, names)
    if refused:
        raise _Blocked("column_not_allowed", f"this could read a column that is not on the allowlist: {refused}")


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
