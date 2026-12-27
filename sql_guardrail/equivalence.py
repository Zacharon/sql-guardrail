"""Does the rewritten SQL still mean what the original meant? SQLite decides.

Layer 1 runs SQL rendered from the checked tree, never the text it was given. That
stops comment and string tricks, but it trusts sqlglot to read SQL the way SQLite
does, and sometimes it does not. sqlglot reads `unit_price - 1_000` as
`unit_price - 1`, and renders CAST(x AS NUMERIC) as CAST(x AS REAL). Such a query
stays read-only and returns a wrong number.

So SQLite compiles both texts and the two programs must be identical. The same
program gives the same answer whatever the rows are. Nothing runs: EXPLAIN only
lists the program, and the database is a new, empty one in memory that holds the
allowed tables and columns and nothing else. The list rounds one thing: a decimal
constant, to 16 digits. sqlglot copies the digits of a number as they are, except
after an underscore, and layer 1 blocks those before it gets here.

The real tables can hold more, and this module does not know what. So the rewrite is
compiled once more on tables with a decoy column for every name in the query. If
SQLite would read a decoy, it could read a hidden column of that name.
"""
# WHY: docs/architecture/DECISIONS.md#a02-sqlite-confirms-that-the-rewrite-kept-the-meaning

from __future__ import annotations

import sqlite3
from contextlib import closing

from . import policy

# SQLite has two names for this one function, and sqlglot always writes the long one.
_SAME_FUNCTION = ("substring(", "substr(")


class Rejected(Exception):
    """SQLite will not compile the original text."""


class TooLong(Exception):
    """The program needs more than policy.MAX_PROGRAM_STEPS steps, or too much memory."""


def same_program(original: str, rewritten: str) -> bool:
    """True if SQLite compiles both texts to the same program. Raises Rejected or TooLong."""
    with closing(_empty_database()) as conn:
        try:
            expected = _program(conn, original.rstrip("; \t\r\n"))
        except (sqlite3.Error, sqlite3.Warning) as error:
            raise Rejected(str(error)) from error
        try:
            return _program(conn, rewritten) == expected
        except sqlite3.Error:
            return False


def reads_a_decoy(rewritten: str, names: set[str]) -> str:
    """What SQLite says about the column it would read outside the policy, or ''. Raises TooLong."""
    with closing(_empty_database(names | {"decoy"})) as conn:
        try:
            _program(conn, rewritten)
        except sqlite3.Error as error:
            return str(error)
    return ""


def _empty_database(decoys: set[str] = frozenset()) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    # SQLite stops compiling when the program gets longer than this. Layer 1 has counted
    # some of the ways a query can grow by now. This holds for the others too.
    conn.setlimit(sqlite3.SQLITE_LIMIT_VDBE_OP, policy.MAX_PROGRAM_STEPS)
    for table, columns in policy.TABLES.items():
        declared = [f"{name} {kind}" for name, kind in columns.items()]
        declared += ['"{}"'.format(name.replace('"', '""')) for name in sorted(decoys - columns.keys())]
        conn.execute(f"CREATE TABLE {table} ({', '.join(declared)})")
    conn.set_authorizer(_authorizer)
    return conn


def _authorizer(action, arg1, arg2, _database, _trigger):
    # Some statements act while they compile, PRAGMA for one, so EXPLAIN is not
    # enough on its own to keep the original text harmless. Default deny.
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and (arg1 or "").lower() in policy.TABLES:
        listed = policy.TABLES[arg1.lower()]
        # An empty column means a read with no column, as in COUNT(*).
        return sqlite3.SQLITE_OK if not arg2 or arg2.lower() in listed else sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in policy.FUNCTIONS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _program(conn: sqlite3.Connection, sql: str) -> list[tuple]:
    program = []
    try:
        steps = conn.execute(f"EXPLAIN {sql}")
    except MemoryError as error:  # This is how SQLite reports a program over the limit.
        raise TooLong from error
    for _address, opcode, p1, p2, p3, p4, p5, _comment in steps:
        if opcode == "Explain":  # Text for people, such as SCAN products.
            continue
        if opcode in ("Function", "PureFunc") and p4.startswith(_SAME_FUNCTION[0]):
            p4 = p4.replace(*_SAME_FUNCTION, 1)
        program.append((opcode, p1, p2, p3, p4, p5))
    return program
