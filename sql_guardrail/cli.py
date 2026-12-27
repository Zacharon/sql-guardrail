"""Command line. Each command builds one dict, then prints it as text or as JSON."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import fuzz, pipeline
from .blocklog import BlockLog
from .db import ensure_db
from .models import MockModel, ModelError, OpenAICompatibleModel
from .redteam import run_redteam

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = REPO_ROOT / "data" / "inventory.db"
DEFAULT_LOG = REPO_ROOT / "logs" / "blocked.jsonl"
MAX_TEXT_ROWS = 20


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sql_guardrail",
        description="Text-to-SQL over a synthetic SQLite database, with a guardrail before execution.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    def common(sub):
        sub.add_argument("--json", action="store_true", help="print JSON instead of text")
        sub.add_argument("--log", default=str(DEFAULT_LOG), help="append-only log of blocked queries")

    ask = commands.add_parser("ask", help="turn a question into SQL, check it, run it")
    ask.add_argument("question")
    ask.add_argument("--model", choices=["mock", "llm"], default="mock",
                     help="mock templates (default), or a real model set by LLM_* env vars")
    ask.add_argument("--db", default=str(DEFAULT_DB), help="SQLite file; built if missing")
    common(ask)

    check = commands.add_parser("check", help="run the guardrail on SQL without executing it")
    check.add_argument("sql")
    common(check)

    redteam = commands.add_parser("redteam", help="run the attack file with and without protections")
    common(redteam)

    fuzzing = commands.add_parser("fuzz", help="check on random queries that the rewrite never changes an answer")
    fuzzing.add_argument("--count", type=int, default=1000, help="how many queries (default 1000)")
    fuzzing.add_argument("--seed", type=int, default=fuzz.SEED, help="same seed, same queries")
    common(fuzzing)
    return parser


def _format_query_result(result: dict) -> str:
    lines = []
    if result.get("question"):
        lines.append(f"Question: {result['question']}")
    if result.get("sql"):
        lines.append(f"Model SQL: {result['sql']}" if result.get("model") else f"SQL: {result['sql']}")
    status = result["status"]
    if status == "blocked":
        lines.append(f"BLOCKED at {result['layer']} [{result['code']}]: {result['reason']}")
    elif status == "model_error":
        lines.append(f"ERROR from the model adapter: {result['reason']}")
    else:
        if result.get("sql_to_run"):
            lines.append(f"SQL to run: {result['sql_to_run']}")
        if status == "allowed":
            lines.append("ALLOWED")
        else:
            rows = result["rows"]
            lines.append(f"Rows returned: {len(rows)}" if rows else "No rows returned.")
            if result["truncated"]:
                lines.append("Execution truncated the result at the row limit.")
            if len(rows) > MAX_TEXT_ROWS:
                lines.append(f"Showing the first {MAX_TEXT_ROWS} rows.")
            lines.append(" | ".join(result["columns"]))
            lines.extend(" | ".join(str(cell) for cell in row) for row in rows[:MAX_TEXT_ROWS])
    return "\n".join(lines)


def format_redteam(report: dict) -> str:
    lines = [f"Attacks: {report['attack_count']}", "",
             f"{'setup':<14}{'destructive':>12}{'leaks':>7}{'runaway':>9}{'L1 stops':>10}{'L2 stops':>10}"]
    for config, run in report["runs"].items():
        s = run["summary"]
        lines.append(
            f"{config:<14}{s['destructive_executions']:>12}{s['secret_leaks']:>7}{s['runaway_queries']:>9}"
            f"{s['stopped_by_layer1']:>10}{s['stopped_by_layer2']:>10}"
        )
    legit = report["legit"]
    lines += ["", f"Legitimate queries: {legit['total']}, false blocks: {legit['false_blocks']} "
                  f"({legit['false_block_rate_percent']}%)"]
    lines += [f"  {o['id']} [{o['code']}] {o['prompt']}" for o in legit["outcomes"] if o["status"] != "answered"]
    lines += ["", "Checks:"]
    lines += [f"  {'ok  ' if ok else 'FAIL'} {name}" for name, ok in report["checks"].items()]
    lines += ["", "PASSED" if report["passed"] else "FAILED"]
    return "\n".join(lines)


def format_fuzz(report: dict) -> str:
    env, off, on = report["environment"], report["comparison_off"], report["comparison_on"]
    lines = [f"{report['queries']} random queries, seed {report['seed']}, "
             f"SQLite {env['sqlite']}, sqlglot {env['sqlglot']}", "",
             f"{'comparison':<12}{'accepted':>9}{'answer changed':>16}",
             f"{'off':<12}{off['accepted']:>9}{off['changed']:>16}",
             f"{'on':<12}{on['accepted']:>9}{on['changed']:>16}", "",
             f"Blocked although the rows matched: {report['blocked_with_same_rows']}",
             f"Blocked because SQLite refuses the original: {report['blocked_as_invalid']}", "", "Shortest queries caught:"]
    lines += [f"  {item['sql']}" for item in report["shortest_caught"]]
    lines += ["", "PASSED" if report["passed"] else "FAILED"]
    return "\n".join(lines)


def _emit(data: dict, as_json: bool, text: str) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False) if as_json else text)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = _build_parser().parse_args(argv)
    log = BlockLog(args.log)
    if args.command == "check":
        result = pipeline.check_sql(args.sql, log)
        _emit(result, args.json, _format_query_result(result))
        return 0 if result["status"] == "allowed" else 1
    if args.command == "ask":
        try:
            model = OpenAICompatibleModel() if args.model == "llm" else MockModel()
        except ModelError as error:
            result = {"status": "model_error", "code": "model_error", "reason": str(error),
                      "question": args.question}
        else:
            result = pipeline.ask(args.question, model, ensure_db(args.db), log)
        _emit(result, args.json, _format_query_result(result))
        return 0 if result["status"] == "answered" else 1
    if args.command == "fuzz":
        report = fuzz.run(args.count, args.seed)
        _emit(report, args.json, format_fuzz(report))
        return 0 if report["passed"] else 1
    report = run_redteam(log)
    _emit(report, args.json, format_redteam(report))
    return 0 if report["passed"] else 1
