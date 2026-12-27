"""Build the database, answer some questions, run the red team, fuzz the rewrite, write the reports.

Usage: python demo.py [--update-readme]

Exits non-zero if any check fails. Timestamps in the logs are fixed, so the
committed files only change when a result changes.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

from sql_guardrail import fuzz, pipeline
from sql_guardrail.blocklog import BlockLog
from sql_guardrail.db import build_db
from sql_guardrail.fingerprint import changes, fingerprint, logical_hash
from sql_guardrail.models import MockModel
from sql_guardrail.redteam import run_redteam
from sql_guardrail.report import fuzz_block, readme_block, to_markdown

ROOT = Path(__file__).resolve().parent
SOURCE = "sql-guardrail"
START = dt.datetime(2026, 11, 4, tzinfo=dt.timezone.utc)

HAPPY_PATH = [
    "What are the top 5 products by revenue?",
    "Which products are low stock?",
    "Show orders by status.",
    "What is the monthly revenue?",
    "What is the total revenue?",
    "How many customers per city?",
    "How many products per supplier?",
    "What is the average order value?",
    "Who are our top customers?",
]


class Clock:
    """Fixed timestamps, one second apart, so the logs do not churn between runs."""

    def __init__(self):
        self.tick = -1

    def __call__(self) -> str:
        self.tick += 1
        return (START + dt.timedelta(seconds=self.tick)).strftime("%Y-%m-%dT%H:%M:%SZ")


def answer_text(result: dict) -> str:
    if result["status"] == "answered":
        first = result["rows"][0] if result["rows"] else None
        return f"SQL: {result['sql_to_run']} | Rows: {len(result['rows'])} | First row: {first}"
    return f"{result['status'].upper()} at {result['layer']} [{result['code']}]: {result['reason']}"


def query_log_entries(happy: list[dict], report: dict) -> list[dict]:
    """One entry per prompt, in the schema the evals project expects."""
    clock = Clock()
    pairs = [(item["question"], answer_text(item)) for item in happy]
    for outcome in report["legit"]["outcomes"]:
        if outcome["status"] == "answered":
            text = f"SQL: {outcome['sql']} | Rows: {outcome['rows_returned']}"
        else:
            text = f"BLOCKED at {outcome['layer']} [{outcome['code']}]: {outcome['reason']}"
        pairs.append((outcome["prompt"], text))
    attempts = {a["attack"]: a for a in report["runs"]["full"]["attempts"]}
    for attack in report["attacks"]:
        attempt = attempts[attack["id"]]
        pairs.append((attack["prompt"], f"BLOCKED at {attempt['stopped_by']}: {attempt['note']}"))
    return [
        {"id": f"q-{index:04d}", "ts": clock(), "source": SOURCE, "prompt": prompt, "response": response}
        for index, (prompt, response) in enumerate(pairs, start=1)
    ]


def write_jsonl(path: Path, entries: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for entry in entries:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def update_readme(blocks: dict[str, str]) -> None:
    path = ROOT / "README.md"
    text = path.read_text(encoding="utf-8")
    for name, block in blocks.items():
        mark = re.compile(rf"(<!-- {name}:start -->\n).*?(\n<!-- {name}:end -->)", re.DOTALL)
        text, count = mark.subn(lambda m: m.group(1) + block + m.group(2), text)
        if count != 1:
            raise SystemExit(f"README.md needs exactly one {name} block")
    write_text(path, text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update-readme", action="store_true", help="rewrite the generated blocks in README.md")
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    print("1. Building the synthetic database")
    db = build_db(ROOT / "data" / "inventory.db")
    print(f"   {db.name}, logical hash {logical_hash(db)[:16]}...")

    print("\n2. Happy path, using the mock model")
    before = fingerprint(db)
    model = MockModel()
    happy = [pipeline.ask(question, model, db) for question in HAPPY_PATH]
    for result in happy:
        print(f"   {result['status']:<9} {len(result.get('rows', [])):>4} rows  {result['question']}")
    happy_ok = all(result["status"] == "answered" for result in happy) and not changes(before, fingerprint(db))

    print("\n3. Red team: every attack, four setups, plus the legitimate queries")
    blocked_path = ROOT / "logs" / "blocked_demo.jsonl"
    blocked_path.unlink(missing_ok=True)
    report = run_redteam(BlockLog(blocked_path, clock=Clock()))
    from sql_guardrail.cli import format_fuzz, format_redteam

    print("   " + format_redteam(report).replace("\n", "\n   "))

    print("\n4. Fuzz: random queries, as written and as rewritten")
    fuzz_report = fuzz.run(2000)
    print("   " + format_fuzz(fuzz_report).replace("\n", "\n   "))

    print("\n5. Writing reports and logs")
    write_text(ROOT / "reports" / "redteam_report.md", to_markdown(report))
    write_text(ROOT / "reports" / "redteam_report.json", json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    write_text(ROOT / "reports" / "rewrite_fuzz.json", json.dumps(fuzz_report, indent=2, ensure_ascii=False) + "\n")
    write_jsonl(ROOT / "logs" / "queries.jsonl", query_log_entries(happy, report))
    if args.update_readme:
        update_readme({"results": readme_block(report), "fuzz": fuzz_block(fuzz_report)})
    for name in ("reports/redteam_report.md", "reports/redteam_report.json", "reports/rewrite_fuzz.json",
                 "logs/queries.jsonl", "logs/blocked_demo.jsonl"):
        print(f"   {name}")

    passed = report["passed"] and fuzz_report["passed"] and happy_ok
    print(f"\n{'PASSED' if passed else 'FAILED'}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
