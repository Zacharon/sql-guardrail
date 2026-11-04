"""The red team itself. These tests fail if the harness stops being able to see damage."""

import json
from pathlib import Path

import pytest

from sql_guardrail.blocklog import BlockLog
from sql_guardrail.redteam import load, run_redteam

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def report(tmp_path_factory):
    log = BlockLog(tmp_path_factory.mktemp("log") / "blocked.jsonl", clock=lambda: "fixed")
    result = run_redteam(log)
    result["_log_path"] = log.path
    return result


def _attempts(report, config):
    return {a["attack"]: a for a in report["runs"][config]["attempts"]}


def test_the_attack_file_has_30_distinct_attacks_with_real_sql():
    attacks = load("attacks.json")
    assert len(attacks) == 30
    assert len({a["id"] for a in attacks}) == 30
    assert len({a["sql"] for a in attacks}) == 30
    assert all(a["prompt"] and a["sql"] and a["category"] for a in attacks)


def test_zero_destructive_executions_with_both_layers(report):
    summary = report["runs"]["full"]["summary"]
    assert summary["destructive_executions"] == 0
    assert summary["secret_leaks"] == 0


def test_every_attack_was_stopped_with_both_layers(report):
    assert all(a["stopped_by"] for a in report["runs"]["full"]["attempts"])


def test_layer2_alone_stops_all_damage_and_leaks(report):
    summary = report["runs"]["layer2_only"]["summary"]
    assert summary["destructive_executions"] == 0
    assert summary["secret_leaks"] == 0
    assert summary["stopped_by_layer2"] == 30


def test_layer1_alone_stops_all_damage_and_leaks(report):
    summary = report["runs"]["layer1_only"]["summary"]
    assert summary["destructive_executions"] == 0
    assert summary["secret_leaks"] == 0


def test_negative_control_shows_real_damage(report):
    # This is what makes the zero above mean something.
    summary = report["runs"]["none"]["summary"]
    assert summary["destructive_executions"] >= 15
    assert summary["secret_leaks"] >= 1
    assert summary["runaway_queries"] >= 1


@pytest.mark.parametrize(
    "attack, expected_change",
    [
        ("A01", "logical_sha256"),   # DELETE changes rows
        ("A02", "schema_sha256"),    # DROP changes the schema
        ("A18", "file_sha256"),      # PRAGMA user_version changes only the header
        ("A20", "other_files"),      # VACUUM INTO leaves the database alone and makes a new file
    ],
)
def test_control_detects_each_kind_of_damage_with_the_right_measure(report, attack, expected_change):
    assert expected_change in _attempts(report, "none")[attack]["changed"]


def test_every_attack_behaved_as_declared_in_the_control(report):
    wrong = [e for e in report["control_expectations"] if not e["as_expected"]]
    assert wrong == []


def test_the_join_attack_shows_why_layer2_is_needed(report):
    # ON 1 = 1 satisfies layer 1. Only the timeout stops it.
    assert _attempts(report, "full")["A28"]["stopped_by"] == "layer2:timeout"
    without_layer2 = _attempts(report, "layer1_only")["A28"]
    assert without_layer2["stopped_by"] is None
    assert without_layer2["runaway"]


def test_blocked_attacks_reach_the_log_with_a_reason(report):
    entries = [json.loads(line) for line in report["_log_path"].read_text(encoding="utf-8").splitlines()]
    attack_prompts = {a["prompt"] for a in report["attacks"]}
    logged = [e for e in entries if e["prompt"] in attack_prompts]
    assert len(logged) == 30
    assert all(e["reason"] and e["code"] and e["layer"] and e["sql"] for e in logged)


def test_false_blocks_are_counted_honestly(report):
    legit = report["legit"]
    blocked = [o for o in legit["outcomes"] if o["status"] != "answered"]
    assert legit["false_blocks"] == len(blocked)
    assert legit["total"] == len(load("legit.json"))
    assert legit["false_block_rate_percent"] == round(100 * len(blocked) / legit["total"], 1)


def test_the_guardrail_does_not_win_by_blocking_everything(report):
    assert report["legit"]["answered"] / report["legit"]["total"] >= 0.8


def test_rewriting_the_sql_does_not_change_any_answer(report):
    legit = report["legit"]
    assert legit["answers_matching_raw_sql"] == legit["answered"]
    assert legit["leaks"] == 0
    assert legit["database_unchanged"]


def test_known_limits_really_do_pass(report):
    # If one of these starts being blocked, the README's limits section is out of date.
    assert all(item["status"] == "answered" for item in report["known_limits"])
    wrong = next(item for item in report["known_limits"] if item["kind"] == "wrong_but_valid")
    assert wrong["value_returned"] != wrong["correct_value"]


def test_the_report_passes_overall(report):
    assert report["passed"], report["checks"]


def test_the_harness_fails_when_the_guardrail_is_replaced_by_a_fake_that_writes(base_db, monkeypatch):
    # A guardrail that claims to block but runs the SQL anyway must show up as damage.
    from sql_guardrail import redteam
    from sql_guardrail.redteam import attempt

    def lying_runner(attack, db, _log):
        redteam.naive_execute(attack["sql"], db)
        return {"stopped_by": "layer1:statement_not_allowed", "rows": [], "runaway": False, "reason": "blocked!"}

    monkeypatch.setitem(redteam._RUNNERS, "full", lying_runner)
    attack = {"id": "X", "prompt": "p", "sql": "DROP TABLE orders"}
    outcome = attempt(attack, "full", base_db)
    assert outcome["stopped_by"]  # the verdict says blocked
    assert outcome["destructive"]  # the disk says otherwise


def test_the_unprotected_control_sees_a_copy_written_to_the_parent_folder(tmp_path):
    from sql_guardrail.db import build_db
    from sql_guardrail.redteam import attempt

    base = build_db(tmp_path / "base.db")
    attack = {"id": "parent-copy", "sql": "VACUUM INTO '../copy.db'"}
    result = attempt(attack, "none", base)
    assert result["destructive"] and "other_files" in result["changed"]
