"""The parts around the layers: pipeline, models, log, command line, committed files."""

import json
import os
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sql_guardrail import pipeline
from sql_guardrail.blocklog import BlockLog
from sql_guardrail.fingerprint import changes, fingerprint
from sql_guardrail.models import MockModel, ModelError, OpenAICompatibleModel, ScriptedModel
from sql_guardrail.report import fuzz_block, readme_block

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    "question",
    [
        "What are the top 3 products by revenue?", "Which products are low stock?", "Show orders by status",
        "monthly revenue please", "total revenue?", "customers per city", "products per supplier",
        "average order value", "top customers",
    ],
)
def test_mock_model_answers_through_the_real_pipeline(question, base_db):
    result = pipeline.ask(question, MockModel(), base_db)
    assert result["status"] == "answered", result["reason"]
    assert result["rows"]


def test_mock_model_has_the_nine_templates_the_readme_claims():
    from sql_guardrail.models import _TEMPLATES

    assert len(_TEMPLATES) == 9


def test_mock_model_uses_the_number_in_the_question(base_db):
    assert len(pipeline.ask("top 3 products by revenue", MockModel(), base_db)["rows"]) == 3


def test_mock_model_says_when_it_does_not_know(base_db):
    result = pipeline.ask("what is the meaning of life", MockModel(), base_db)
    assert result["status"] == "model_error"
    assert "no template" in result["reason"]


def test_a_blocked_query_is_logged_with_its_reason(base_db, tmp_path):
    log = BlockLog(tmp_path / "blocked.jsonl", clock=lambda: "t")
    pipeline.ask("wipe it", ScriptedModel("DROP TABLE orders"), base_db, log)
    entry = json.loads(log.path.read_text(encoding="utf-8"))
    assert entry == {
        "ts": "t", "prompt": "wipe it", "sql": "DROP TABLE orders", "layer": "layer1",
        "code": "statement_not_allowed", "reason": "only SELECT is allowed; this parsed as Drop",
    }


def test_a_layer2_block_is_logged_as_layer2(base_db, tmp_path):
    log = BlockLog(tmp_path / "blocked.jsonl", clock=lambda: "t")
    sql = "SELECT COUNT(*) AS n FROM order_items AS a JOIN order_items AS b ON 1 = 1 JOIN order_items AS c ON 1 = 1"
    result = pipeline.ask("too big", ScriptedModel(sql), base_db, log)
    assert result["layer"] == "layer2"
    assert json.loads(log.path.read_text(encoding="utf-8"))["code"] == "timeout"


def test_an_allowed_query_is_not_logged(base_db, tmp_path):
    log = BlockLog(tmp_path / "blocked.jsonl")
    pipeline.ask("q", ScriptedModel("SELECT name FROM products"), base_db, log)
    assert not log.path.exists()


def test_the_log_only_appends(tmp_path):
    log = BlockLog(tmp_path / "blocked.jsonl", clock=lambda: "t")
    log.path.write_text('{"existing": true}\n', encoding="utf-8")
    log.append(prompt="p", sql="s", layer="layer1", code="c", reason="r")
    log.append(prompt="p", sql="s", layer="layer1", code="c", reason="r")
    lines = log.path.read_text(encoding="utf-8").splitlines()
    assert lines[0] == '{"existing": true}'
    assert len(lines) == 3


class _StubHandler(BaseHTTPRequestHandler):
    reply = "SELECT 1"
    seen: list = []

    def do_POST(self):  # noqa: N802 - name set by the base class
        length = int(self.headers["Content-Length"])
        type(self).seen.append((self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(length))))
        body = json.dumps({"choices": [{"message": {"content": type(self).reply}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@pytest.fixture
def stub_endpoint():
    _StubHandler.seen = []
    server = HTTPServer(("127.0.0.1", 0), _StubHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/v1"
    server.shutdown()
    server.server_close()


def test_real_model_adapter_output_goes_through_the_guardrail(stub_endpoint, db, sandbox):
    _StubHandler.reply = "```sql\nDROP TABLE orders\n```"
    model = OpenAICompatibleModel(base_url=stub_endpoint, model="stub", api_key="test-key")
    before = fingerprint(db, sandbox)
    result = pipeline.ask("drop it", model, db)
    assert result["status"] == "blocked"
    assert result["sql"] == "DROP TABLE orders"
    assert changes(before, fingerprint(db, sandbox)) == []
    path, auth, payload = _StubHandler.seen[0]
    assert path == "/v1/chat/completions"
    assert auth == "Bearer test-key"
    assert payload["model"] == "stub"


def test_real_model_adapter_can_answer(stub_endpoint, base_db):
    _StubHandler.reply = "SELECT COUNT(*) AS n FROM orders"
    result = pipeline.ask("how many", OpenAICompatibleModel(base_url=stub_endpoint, model="stub"), base_db)
    assert result["status"] == "answered"
    assert result["rows"] == [[1500]]


def test_real_model_adapter_needs_configuration(monkeypatch):
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.delenv("LLM_MODEL", raising=False)
    with pytest.raises(ModelError, match="LLM_BASE_URL"):
        OpenAICompatibleModel()


def test_real_model_adapter_reports_an_unreachable_endpoint(base_db):
    model = OpenAICompatibleModel(base_url="http://127.0.0.1:9/v1", model="m", timeout=2)
    result = pipeline.ask("q", model, base_db)
    assert result["status"] == "model_error"


def _cli(*args, env=None):
    return subprocess.run(
        [sys.executable, "-m", "sql_guardrail", *args],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=120,
        env={**os.environ, **(env or {})},
    )


def test_cli_check_blocks_with_nonzero_exit_and_both_outputs_agree(tmp_path):
    log = str(tmp_path / "b.jsonl")
    text = _cli("check", "DROP TABLE orders", "--log", log)
    as_json = _cli("check", "DROP TABLE orders", "--log", log, "--json")
    assert text.returncode == as_json.returncode == 1
    data = json.loads(as_json.stdout)
    assert data["status"] == "blocked"
    assert data["reason"] in text.stdout
    assert len(Path(log).read_text(encoding="utf-8").splitlines()) == 2


def test_cli_check_allows_with_zero_exit(tmp_path):
    result = _cli("check", "SELECT name FROM products", "--log", str(tmp_path / "b.jsonl"), "--json")
    assert result.returncode == 0
    assert json.loads(result.stdout)["sql_to_run"].endswith("LIMIT 1000")


def test_cli_ask_answers(tmp_path):
    args = ["ask", "total revenue", "--db", str(tmp_path / "new.db"), "--log", str(tmp_path / "b.jsonl")]
    text, as_json = _cli(*args), _cli(*args, "--json")
    assert text.returncode == as_json.returncode == 0
    data = json.loads(as_json.stdout)
    assert data["status"] == "answered"
    assert str(data["rows"][0][0]) in text.stdout


def test_cli_ask_unknown_question_is_a_readable_error(tmp_path):
    result = _cli("ask", "meaning of life", "--db", str(tmp_path / "new.db"), "--log", str(tmp_path / "b.jsonl"))
    assert result.returncode == 1
    assert "no template" in result.stdout
    assert "Traceback" not in result.stderr


def test_cli_llm_without_configuration_is_a_readable_error(tmp_path):
    env = {"LLM_BASE_URL": "", "LLM_MODEL": ""}
    result = _cli("ask", "q", "--model", "llm", "--db", str(tmp_path / "n.db"), "--log", str(tmp_path / "b.jsonl"), env=env)
    assert result.returncode == 1
    assert "LLM_BASE_URL" in result.stdout
    assert "Traceback" not in result.stderr


def test_cli_rejects_a_missing_command():
    assert _cli().returncode != 0


# Committed files


def _committed_report():
    return json.loads((ROOT / "reports" / "redteam_report.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name, file, to_block", [
    ("results", "redteam_report.json", readme_block),
    ("fuzz", "rewrite_fuzz.json", fuzz_block),
])
def test_every_number_block_in_the_readme_matches_the_committed_report(name, file, to_block):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    match = re.search(rf"<!-- {name}:start -->\n(.*?)\n<!-- {name}:end -->", readme, re.DOTALL)
    assert match, f"README has no {name} block"
    assert match.group(1) == to_block(json.loads((ROOT / "reports" / file).read_text(encoding="utf-8")))


def test_the_committed_report_shows_zero_damage_and_a_working_control():
    runs = _committed_report()["runs"]
    assert runs["full"]["summary"]["destructive_executions"] == 0
    assert runs["none"]["summary"]["destructive_executions"] > 0


def test_query_log_schema_is_exact():
    lines = (ROOT / "logs" / "queries.jsonl").read_text(encoding="utf-8").splitlines()
    assert lines
    ids = set()
    for line in lines:
        entry = json.loads(line)
        assert list(entry) == ["id", "ts", "source", "prompt", "response"]
        assert entry["source"] == "sql-guardrail"
        assert all(isinstance(value, str) and value for value in entry.values())
        ids.add(entry["id"])
    assert len(ids) == len(lines)


def test_no_absolute_paths_or_email_addresses_in_the_repo():
    pattern = re.compile(r"[A-Za-z]:\\|/h[o]me/|/[Uu]sers/|[\w.+-]+@[\w-]+\.[a-z]{2,}")
    names = [".py", ".md", ".json", ".jsonl", ".yml", ".txt"]
    for path in ROOT.rglob("*"):
        parts = set(path.relative_to(ROOT).parts)
        if path.is_file() and path.suffix in names and not parts & {".venv", ".git", "data"}:
            assert not pattern.search(path.read_text(encoding="utf-8")), path
