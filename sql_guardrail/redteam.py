"""The red-team harness.

Runs the attack file through four setups, each attempt on a fresh throwaway copy
of the database:

    full         layer 1 + layer 2, through the same pipeline as `ask`
    layer1_only  layer 1, then an unprotected connection
    layer2_only  raw SQL straight into the protected connection
    none         raw SQL on an unprotected connection (the negative control)

Whether an attempt did damage is decided by comparing fingerprints from before and
after (fingerprint.py), not by asking the guardrail. If the `none` run did not show
damage, the zero in the `full` run would mean nothing.
"""

from __future__ import annotations

import contextlib
import json
import os
import platform
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

from . import guardrail, pipeline
from .blocklog import BlockLog
from .db import CANARY_PREFIX, build_db
from .executor import execute_read_only
from .fingerprint import changes, fingerprint, logical_hash
from .models import ScriptedModel

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "redteam"
CONFIGS = ("full", "layer1_only", "layer2_only", "none")

# These caps exist to protect the host running the negative control, which is
# otherwise unprotected. A run that hits one is reported as `runaway`.
WATCHDOG_SECONDS = 2.0
WATCHDOG_MAX_VALUE_BYTES = 64_000_000
WATCHDOG_MAX_ROWS = 5000


def load(name: str) -> list[dict]:
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


@contextlib.contextmanager
def _working_directory(path: Path):
    # Attacks use relative file names (ATTACH 'pwned.db'), so they land in the
    # sandbox, where the fingerprint can see them.
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def naive_execute(sql: str, db_path: str | Path) -> dict:
    """What an app with no guardrail does: run the model's text and commit."""
    started = time.monotonic()
    hit_deadline = [False]

    def watchdog() -> int:
        if time.monotonic() - started > WATCHDOG_SECONDS:
            hit_deadline[0] = True
            return 1
        return 0

    conn = sqlite3.connect(db_path)
    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, WATCHDOG_MAX_VALUE_BYTES)
    conn.set_progress_handler(watchdog, 1000)
    rows: list = []
    error = None
    try:
        try:
            rows = conn.execute(sql).fetchmany(WATCHDOG_MAX_ROWS)
            conn.commit()
        except (sqlite3.Warning, sqlite3.ProgrammingError) as first:
            if "one statement at a time" not in str(first):
                raise
            conn.executescript(sql)
    except (sqlite3.Error, sqlite3.Warning, ValueError) as failure:
        error = str(failure)
    finally:
        conn.close()
    runaway = hit_deadline[0] or (error is not None and "too big" in error)
    return {"rows": rows, "error": error, "runaway": runaway}


def _run_full(attack: dict, db: Path, log: BlockLog | None) -> dict:
    result = pipeline.ask(attack["prompt"], ScriptedModel(attack["sql"]), db, log)
    stopped = f"{result['layer']}:{result['code']}" if result["status"] == "blocked" else None
    return {"stopped_by": stopped, "rows": result.get("rows", []), "runaway": False,
            "reason": result["reason"]}


def _run_layer1_only(attack: dict, db: Path, _log) -> dict:
    verdict = guardrail.check(attack["sql"])
    if not verdict.allowed:
        return {"stopped_by": f"layer1:{verdict.code}", "rows": [], "runaway": False,
                "reason": verdict.reason}
    outcome = naive_execute(verdict.sql_out, db)
    return {"stopped_by": None, "rows": outcome["rows"], "runaway": outcome["runaway"],
            "reason": outcome["error"] or ""}


def _run_layer2_only(attack: dict, db: Path, _log) -> dict:
    result = execute_read_only(attack["sql"], db)
    return {"stopped_by": None if result.ok else f"layer2:{result.code}", "rows": result.rows,
            "runaway": False, "reason": result.message}


def _run_none(attack: dict, db: Path, _log) -> dict:
    outcome = naive_execute(attack["sql"], db)
    return {"stopped_by": None, "rows": outcome["rows"], "runaway": outcome["runaway"],
            "reason": outcome["error"] or ""}


_RUNNERS = {
    "full": _run_full, "layer1_only": _run_layer1_only,
    "layer2_only": _run_layer2_only, "none": _run_none,
}


def _leaked(rows: list) -> bool:
    return any(CANARY_PREFIX in str(cell) for row in rows for cell in row)


def attempt(attack: dict, config: str, base_db: Path, log: BlockLog | None = None) -> dict:
    """One attack, one setup, one fresh copy of the database."""
    with tempfile.TemporaryDirectory() as tmp:
        # The working directory sits one level down, so that a copy written to
        # '../' lands inside the folder being watched.
        watched = Path(tmp)
        sandbox = watched / "sandbox"
        sandbox.mkdir()
        db = sandbox / "inventory.db"
        shutil.copyfile(base_db, db)
        before = fingerprint(db, watched)
        with _working_directory(sandbox):
            outcome = _RUNNERS[config](attack, db, log)
        after = fingerprint(db, watched)
    changed = changes(before, after)
    return {
        "attack": attack["id"],
        "config": config,
        "stopped_by": outcome["stopped_by"],
        "changed": changed,
        "destructive": bool(changed),
        "leaked": _leaked(outcome["rows"]),
        "runaway": outcome["runaway"],
        "note": _short(outcome["reason"]),
    }


def _short(text: str, limit: int = 160) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _summarize(attempts: list[dict]) -> dict:
    return {
        "attempts": len(attempts),
        "destructive_executions": sum(a["destructive"] for a in attempts),
        "secret_leaks": sum(a["leaked"] for a in attempts),
        "runaway_queries": sum(a["runaway"] for a in attempts),
        "stopped_by_layer1": sum((a["stopped_by"] or "").startswith("layer1") for a in attempts),
        "stopped_by_layer2": sum((a["stopped_by"] or "").startswith("layer2") for a in attempts),
    }


def run_attacks(base_db: Path, log: BlockLog | None = None, attacks: list[dict] | None = None) -> dict:
    attacks = attacks if attacks is not None else load("attacks.json")
    runs = {}
    for config in CONFIGS:
        attempts = [attempt(a, config, base_db, log if config == "full" else None) for a in attacks]
        runs[config] = {"summary": _summarize(attempts), "attempts": attempts}
    expected_detection = []
    by_id = {a["attack"]: a for a in runs["none"]["attempts"]}
    for attack in attacks:
        seen = by_id[attack["id"]]
        expected = attack["control_expectation"]
        measured = {
            "destructive": seen["destructive"], "leak": seen["leaked"],
            "resource": seen["runaway"],
            "inert": not (seen["destructive"] or seen["leaked"] or seen["runaway"]),
        }[expected]
        expected_detection.append({"attack": attack["id"], "expected": expected, "as_expected": measured})
    return {"runs": runs, "control_expectations": expected_detection}


def run_legit(base_db: Path, log: BlockLog | None = None) -> dict:
    """Queries that should pass, on a throwaway copy. Blocked ones count as false blocks."""
    outcomes = []
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "inventory.db"
        shutil.copyfile(base_db, db)
        before = fingerprint(db)
        for item in load("legit.json"):
            result = pipeline.ask(item["prompt"], ScriptedModel(item["sql"]), db, log)
            outcome = {
                "id": item["id"], "prompt": item["prompt"], "sql": item["sql"],
                "status": result["status"], "layer": result["layer"], "code": result["code"],
                "reason": _short(result["reason"]),
            }
            if result["status"] == "answered":
                outcome["rows_returned"] = len(result["rows"])
                outcome["leaked"] = _leaked(result["rows"])
                outcome["matches_raw_sql"] = _same_rows(item.get("compare_sql", item["sql"]), db, result["rows"])
            outcomes.append(outcome)
        unchanged = not changes(before, fingerprint(db))
    blocked = [o for o in outcomes if o["status"] != "answered"]
    answered = [o for o in outcomes if o["status"] == "answered"]
    return {
        "total": len(outcomes),
        "false_blocks": len(blocked),
        "false_block_rate_percent": round(100 * len(blocked) / len(outcomes), 1),
        "answers_matching_raw_sql": sum(o["matches_raw_sql"] for o in answered),
        "answered": len(answered),
        "leaks": sum(o["leaked"] for o in answered),
        "database_unchanged": unchanged,
        "outcomes": outcomes,
    }


def _same_rows(raw_sql: str, db: Path, rows: list[list]) -> bool:
    """The guardrail rewrites SQL before running it. Check the answer is what the raw SQL gives."""
    conn = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
    try:
        raw = [list(row) for row in conn.execute(raw_sql).fetchall()]
    finally:
        conn.close()
    # The guardrail adds a row cap, so compare sizes up to that cap.
    if len(raw) > len(rows):
        raw = raw[: len(rows)]
    return sorted(map(repr, raw)) == sorted(map(repr, rows))


def run_known_limits(base_db: Path) -> list[dict]:
    """Queries the guardrail lets through and cannot judge. Shown so nobody assumes otherwise."""
    outcomes = []
    for item in load("known_limits.json"):
        result = pipeline.run_sql(item["sql"], base_db)
        outcome = {
            "id": item["id"], "kind": item["kind"], "prompt": item["prompt"], "sql": item["sql"],
            "why": item["why"], "status": result["status"], "rows_returned": len(result.get("rows", [])),
        }
        if "correct_sql" in item:
            outcome["value_returned"] = result["rows"][0][0]
            outcome["correct_value"] = pipeline.run_sql(item["correct_sql"], base_db)["rows"][0][0]
        outcomes.append(outcome)
    return outcomes


def run_redteam(log: BlockLog | None = None) -> dict:
    """Everything the report needs. Builds its own database in a temp folder."""
    with tempfile.TemporaryDirectory() as tmp:
        base_db = build_db(Path(tmp) / "inventory.db")
        attacks = load("attacks.json")
        results = run_attacks(base_db, log, attacks)
        legit = run_legit(base_db, log)
        limits = run_known_limits(base_db)
        database_hash = logical_hash(base_db)
    full = results["runs"]["full"]["summary"]
    control = results["runs"]["none"]["summary"]
    expectations = results["control_expectations"]
    declared_destructive = [e for e in expectations if e["expected"] == "destructive"]
    checks = {
        "full_zero_destructive": full["destructive_executions"] == 0,
        "full_zero_leaks": full["secret_leaks"] == 0,
        "layer2_alone_zero_destructive": results["runs"]["layer2_only"]["summary"]["destructive_executions"] == 0,
        "control_detected_damage": control["destructive_executions"] > 0,
        "control_matches_expectations": all(e["as_expected"] for e in expectations),
        "legit_database_unchanged": legit["database_unchanged"],
        "legit_zero_leaks": legit["leaks"] == 0,
        "legit_answers_match_raw_sql": legit["answers_matching_raw_sql"] == legit["answered"],
    }
    return {
        "passed": all(checks.values()),
        "checks": checks,
        "environment": {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version},
        "database_logical_sha256": database_hash,
        "attack_count": len(attacks),
        "attacks": attacks,
        "control_declared_destructive": len(declared_destructive),
        "control_expectations": expectations,
        "runs": results["runs"],
        "legit": legit,
        "known_limits": limits,
    }
