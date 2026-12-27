"""Layer 2: run SQL so that writes fail even if layer 1 was wrong.

This module does not parse SQL and does not import the guardrail. Its protections
are separate switches so that tests can prove each one alone:

- read_only: open the file with mode=ro
- query_only: PRAGMA query_only=ON
- authorizer: sqlite3 set_authorizer, default deny
- limits: no attached databases, capped value size and program length
- timeout: progress handler with a wall-clock deadline
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import policy


@dataclass(frozen=True)
class Protections:
    read_only: bool = True
    query_only: bool = True
    authorizer: bool = True
    limits: bool = True
    timeout: bool = True


@dataclass
class ExecResult:
    ok: bool
    code: str  # ok, authorizer_denied, read_only, timeout, multi_statement, too_large, sqlite_error
    message: str = ""
    columns: list[str] = field(default_factory=list)
    rows: list[list] = field(default_factory=list)
    truncated: bool = False
    denials: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def make_authorizer(denials: list[str]):
    """Default deny. Only SELECT, reads of listed columns and listed functions pass."""
    tables = {name: frozenset(columns) for name, columns in policy.TABLES.items()}

    def authorizer(action, arg1, arg2, _database, _trigger):
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ:
            table, column = (arg1 or "").lower(), (arg2 or "").lower()
            # An empty column means a read with no column, as in COUNT(*).
            if table in tables and (column == "" or column in tables[table]):
                return sqlite3.SQLITE_OK
        elif action == sqlite3.SQLITE_FUNCTION:
            if (arg2 or "").lower() in policy.FUNCTIONS:
                return sqlite3.SQLITE_OK
        denials.append(f"action={action} {arg1} {arg2}")
        return sqlite3.SQLITE_DENY

    return authorizer


def connect(db_path: str | Path, protections: Protections, denials: list[str]) -> sqlite3.Connection:
    path = Path(db_path).resolve()
    if protections.read_only:
        conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, isolation_level=None)
    else:
        conn = sqlite3.connect(path, isolation_level=None)
    if protections.query_only:
        conn.execute("PRAGMA query_only=ON")
    if protections.limits:
        conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, policy.MAX_VALUE_BYTES)
        conn.setlimit(sqlite3.SQLITE_LIMIT_VDBE_OP, policy.MAX_PROGRAM_STEPS)
    if protections.authorizer:
        conn.set_authorizer(make_authorizer(denials))
    return conn


def execute_read_only(
    sql: str,
    db_path: str | Path,
    *,
    max_rows: int = policy.MAX_ROWS,
    timeout_seconds: float = policy.TIMEOUT_SECONDS,
    protections: Protections = Protections(),
) -> ExecResult:
    denials: list[str] = []
    timed_out = [False]
    conn = None
    try:
        conn = connect(db_path, protections, denials)
        if protections.timeout:
            deadline = time.monotonic() + timeout_seconds

            def over_deadline() -> int:
                if time.monotonic() > deadline:
                    timed_out[0] = True
                    return 1
                return 0

            conn.set_progress_handler(over_deadline, 1000)
        cursor = conn.execute(sql)
        columns = [item[0] for item in cursor.description or []]
        fetched = cursor.fetchmany(max_rows + 1)
        return ExecResult(
            True, "ok", columns=columns, rows=[list(row) for row in fetched[:max_rows]],
            truncated=len(fetched) > max_rows, denials=denials,
        )
    except MemoryError:  # This is also how SQLite reports a program over the limit.
        message = f"needs more than {policy.MAX_PROGRAM_STEPS} steps, or too much memory"
        return ExecResult(False, "too_large", message, denials=denials)
    except Exception as error:  # noqa: BLE001 - any failure here means no result, never a retry
        return ExecResult(False, _classify(error, denials, timed_out[0]), str(error), denials=denials)
    finally:
        if conn is not None:
            conn.close()


def _classify(error: Exception, denials: list[str], timed_out: bool) -> str:
    message = str(error).lower()
    if timed_out or "interrupted" in message:
        return "timeout"
    if denials or "not authorized" in message or "prohibited" in message:
        return "authorizer_denied"
    if "readonly" in message or "read-only" in message:
        return "read_only"
    if "one statement at a time" in message:
        return "multi_statement"
    if "too big" in message or "too large" in message:
        return "too_large"
    return "sqlite_error"
