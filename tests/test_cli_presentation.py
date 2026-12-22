"""Disconnected analytics presentation checks."""

import json
import subprocess
import sys
from pathlib import Path

from sql_guardrail.cli import _format_query_result


def test_ask_labels_text_preview_and_keeps_all_returned_rows_in_json(base_db, tmp_path):
    root = Path(__file__).resolve().parent.parent
    log = tmp_path / "blocked.jsonl"
    before = base_db.read_bytes()
    command = [
        sys.executable, "-B", "-m", "sql_guardrail", "ask", "top 21 products by revenue",
        "--db", str(base_db), "--log", str(log),
    ]
    human = subprocess.run(command, cwd=root, capture_output=True, encoding="utf-8", timeout=10)
    agent = subprocess.run(
        [*command, "--json"], cwd=root, capture_output=True, encoding="utf-8", timeout=10,
    )

    assert human.returncode == agent.returncode == 0, (human.stderr, agent.stderr)
    result = json.loads(agent.stdout)
    assert result["status"] == "answered"
    assert len(result["rows"]) == 21
    assert result["truncated"] is False
    lines = human.stdout.splitlines()
    assert lines[3:6] == ["Rows returned: 21", "Showing the first 20 rows.", "name | revenue"]
    assert lines[6:] == [" | ".join(map(str, row)) for row in result["rows"][:20]]
    assert base_db.read_bytes() == before
    assert not log.exists()


def test_empty_answer_keeps_the_column_header():
    result = {"status": "answered", "columns": ["name"], "rows": [], "truncated": False}

    assert _format_query_result(result).splitlines() == ["No rows returned.", "name"]


def test_executor_truncation_is_independent_of_text_preview():
    result = {"status": "answered", "columns": ["stock"], "rows": [[5]], "truncated": True}

    assert _format_query_result(result).splitlines() == [
        "Rows returned: 1",
        "Execution truncated the result at the row limit.",
        "stock",
        "5",
    ]
