# Architecture progress

2026-11-28. Local branch `arch/normalize-20261127`; base
`82ef4af799820a3c940768faf0cead38c92e511d`. The assigned Git root and
linked-worktree metadata both resolved to the expected repository.
Canonical `main` was clean and at the same base when checked before edits
and after the presentation commit. The owner brief, historical decisions,
and portfolio handoff still apply to this candidate.

## Batches

| Batch | Result |
| --- | --- |
| Offline analytics presentation | Candidate `5b1aa0f76a766b83dd2796c35ed1d5b38182726f`. `cli.main` presents returned rows, display preview, empty output and executor truncation using the existing result. Added a benign analytics quickstart and focused tests. See [A01](DECISIONS.md). |
| Architecture records | [System map](SYSTEM_MAP.md), [decisions](DECISIONS.md), and [task pool](TASK_POOL.md). The manifest check accounts for all 35 baseline paths and verifies the architecture links. |

`ask --json` still exposes the full returned list and executor flag.
`check` uses the same validation path and exit contract. The diff leaves
the pipeline, policy, parser, executor, model adapters, schema, logs, CI and
historical evidence artifacts intact.

## Before and after checks

| Command | Before | After |
| --- | --- | --- |
| `python -B .venv/architecture/presentation.py` | Exit 1. A 21-row synthetic answer lacked the explicit returned-row and preview labels. | Exit 0. The real CLI dispatcher with synthetic result dicts verifies 20/21 rows, an exact-size display, zero rows, executor truncation, identical JSON data, and no fixture or log writes. No SQL ran in this check. |
| `python -B .venv/architecture/sqlite_read.py` | No presentation baseline needed for the untouched executor. | Exit 0 on Python 3.11.15. The real executor's standalone component check returned five sorted stock rows and 21 ranked revenue rows from a disposable seeded database. Its bytes were identical after the reads. |
| `python -B -m sql_guardrail check "SELECT name, stock FROM products ORDER BY stock LIMIT 5" --log .venv/architecture/check-blocks.jsonl --json` | The preflight dependency probe could not import sqlglot. | Exit 1 during import on Python 3.11.15. No parsing, query or logging took place. |
| `python -B -m pytest -q -p no:cacheprovider tests/test_cli_presentation.py` | The preflight dependency probe could not import pytest. | Exit 1 on Python 3.11.15 before collection. The pinned sqlglot and pytest set is unavailable in the offline interpreter. This leaves the focused end-to-end test unverified. |
| `python -B .venv/architecture/docs.py` | Exit 1 for missing architecture records. | Exit 0 when all baseline paths are represented and local architecture links resolve. |
| `git diff --check` and Python AST parse of changed modules | Clean working tree at the verified base. | Passed for the changed content. |

Scratch checks and loop records are under ignored `.venv/architecture/`
in this worktree. An initial loop command addressed the scratch directory
as a module and failed before reaching the behavior check. Its record was
closed as a command error. A separate loop captured the actual red and
green presentation outcomes.

## Acceptance and holds

| Gate | Evidence |
| --- | --- |
| Shared capability | Partial. The text and JSON responses used the same CLI dispatcher and synthetic result. The real parser-to-executor CLI path was blocked at import. |
| Shared state | Partial. Both adapter paths received the same synthetic snapshot; the read-only executor component also left its test DB bytes unchanged. The complete adapter check on a shared database did not run. |
| Scoped authority | Partial. Source diff shows no changes to either SQL authorization layer. Benign executor reads passed. No new user identity, role, or grant checks were introduced. |
| Human usability | Partial. The terminal output cases passed the synthetic CLI check. The README's full offline walkthrough could not be exercised with the installed dependencies. |
| Write and external-effect gates | Not applicable to the text renderer. Existing synthetic fixture creation and block logging belong to their current handlers. |

Independent review of these changes is **NOT RUN**. The assignment
prohibits new workers. Historical cross-vendor review and CI evidence in
[DIRECTION](../../DIRECTION.md) apply to earlier work. The full suite,
default demo, evidence harness, optional model path, hosted CI, and owner
acceptance were **NOT RUN** in this round. The allowlist decision and other
contract changes remain in the [task pool](TASK_POOL.md).

## December 1 verification

The focused presentation suite passed all three tests on Windows with
CPython 3.11.15, `sqlglot==30.29.0`, and `pytest==9.2.0`. The subprocess test
ran the real CLI against a disposable seeded SQLite database, compared the
20 shown rows with the first 20 of 21 JSON rows, and checked that the database
bytes were intact and no block log was created. The architecture manifest
check again verified 35 baseline paths and links in four records.

```powershell
.venv/review-20261201/Scripts/python.exe -B -m pytest -q -p no:cacheprovider --basetemp .venv/review-20261201/pytest-local tests/test_cli_presentation.py
.venv/review-20261201/Scripts/python.exe -B .venv/architecture/docs.py
```
