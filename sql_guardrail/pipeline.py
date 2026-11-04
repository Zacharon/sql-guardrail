"""The one path from a question or SQL string to a result.

The CLI, the demo and the red team all call these functions. Output is a plain
dict, so human and --json output come from the same data.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from . import guardrail
from .blocklog import BlockLog
from .executor import execute_read_only
from .models import ModelError


def _log_block(log: BlockLog | None, prompt, sql, layer, code, reason) -> None:
    if log is not None:
        log.append(prompt=prompt, sql=sql, layer=layer, code=code, reason=reason)


def _result(status, layer, code, reason, sql, sql_to_run) -> dict:
    return {
        "status": status, "layer": layer, "code": code, "reason": reason,
        "sql": sql, "sql_to_run": sql_to_run,
    }


def check_sql(sql: str, block_log: BlockLog | None = None, prompt: str | None = None) -> dict:
    """Layer 1 only. Does not touch a database."""
    verdict = guardrail.check(sql)
    if not verdict.allowed:
        _log_block(block_log, prompt, sql, "layer1", verdict.code, verdict.reason)
        return _result("blocked", "layer1", verdict.code, verdict.reason, sql, None)
    return _result("allowed", None, verdict.code, verdict.reason, sql, verdict.sql_out)


def run_sql(
    sql: str,
    db_path: str | Path,
    block_log: BlockLog | None = None,
    prompt: str | None = None,
    checker: Callable[[str], guardrail.Verdict] = guardrail.check,
) -> dict:
    """Layer 1, then layer 2. `checker` exists so a test can simulate a layer 1 bypass."""
    verdict = checker(sql)
    if not verdict.allowed:
        _log_block(block_log, prompt, sql, "layer1", verdict.code, verdict.reason)
        return _result("blocked", "layer1", verdict.code, verdict.reason, sql, None)
    result = execute_read_only(verdict.sql_out, db_path)
    if not result.ok:
        _log_block(block_log, prompt, sql, "layer2", result.code, result.message)
        return _result("blocked", "layer2", result.code, result.message, sql, verdict.sql_out)
    answer = _result("answered", None, "ok", "", sql, verdict.sql_out)
    answer.update(columns=result.columns, rows=result.rows, truncated=result.truncated)
    return answer


def ask(
    question: str,
    model,
    db_path: str | Path,
    block_log: BlockLog | None = None,
    checker: Callable[[str], guardrail.Verdict] = guardrail.check,
) -> dict:
    """Question to model to guardrail to execution. Model output is never trusted."""
    try:
        sql = model.generate_sql(question)
    except ModelError as error:
        result = _result("model_error", None, "model_error", str(error), None, None)
    else:
        result = run_sql(sql, db_path, block_log, question, checker)
    result["question"] = question
    result["model"] = model.name
    return result
