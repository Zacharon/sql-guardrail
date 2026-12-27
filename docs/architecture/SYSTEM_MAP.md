# System map

Baseline `82ef4af799820a3c940768faf0cead38c92e511d`. The owner brief and
historical implementation and verification decisions are recorded in
[README](../../README.md) and [DIRECTION](../../DIRECTION.md). The deliverable
is a standalone, CPU-only Python CLI and evidence report for synthetic
inventory and order analytics. The following inventory covers all 35 paths
tracked at that baseline. The evidence harness and its fixtures and generated
outputs are recorded by ownership and callers.

## Runtime modules

| File | Responsibility and contract | In-repo callers and dependencies |
| --- | --- | --- |
| `sql_guardrail/__init__.py` | Package identity and version. | Package consumers. |
| `sql_guardrail/__main__.py` | Module invocation and process exit status. | `python -m sql_guardrail` calls `cli.main`. |
| `sql_guardrail/cli.py` | Argparse commands and options, default paths rooted at this checkout, stdout text and JSON, exit codes. Its text preview limits displayed rows independently of execution. | Module entry point and app subprocess tests. Imports pipeline, models, database setup, block log, and the evidence harness. The demo calls its report formatter. |
| `sql_guardrail/pipeline.py` | Orchestrates model generation, validation, execution, status assembly, and block logging. Owns the shared result dict. | CLI, demo, evidence harness and app tests. Invokes the guardrail and executor, takes model and log objects. |
| `sql_guardrail/models.py` | Mock question templates, fixed-output evidence adapter, and optional HTTP model adapter. The common interface is `name` and `generate_sql(question)`, with `ModelError` for expected model failures. | CLI, pipeline, demo, and evidence tests. Shares the policy's schema description. The optional adapter uses standard-library HTTP. |
| `sql_guardrail/db.py` | Owns the physical SQLite schema, deterministic seed, and fixture creation. `ensure_db` returns an existing path or builds the fixture. | CLI `ask`, demo, evidence harness and pytest fixtures. Uses standard-library SQLite and seed generation. |
| `sql_guardrail/policy.py` | Owns application table, column and function grants, and query limits. | Guardrail, executor and model prompt. Plain data with no dependency on those modules. |
| `sql_guardrail/guardrail.py` | Checks SQL against the policy, produces `Verdict` with the outcome and reason, and supplies rendered SQL on approval. | Pipeline, evidence harness and guardrail tests. Uses policy and pinned sqlglot. |
| `sql_guardrail/equivalence.py` | Added after the baseline. Part of layer 1. Compiles the original and the rendered SQL on an empty in-memory database, and reports whether the programs match and whether the rendered SQL could read an unlisted column. Runs neither, and stops when a program gets longer than the policy allows. | Guardrail and its tests. Uses policy and standard-library SQLite. |
| `sql_guardrail/executor.py` | Executes against SQLite with read-only protections and bounded results. Owns `ExecResult` and execution failure classification. | Pipeline, evidence harness and executor tests. Uses policy and standard-library SQLite. |
| `sql_guardrail/blocklog.py` | Appends UTF-8 JSONL records with timestamp, prompt, SQL, layer, code and reason. Application convention allows append; filesystem access governs who can edit the file. | CLI creates the log adapter. Pipeline and evidence paths pass it through. Tests and demo can supply a deterministic clock. |
| `sql_guardrail/fingerprint.py` | Produces read-only evidence measurements of database bytes, logical data, schema and files in the selected observation folder. | Demo, evidence harness and tests. Standard library only. |
| `sql_guardrail/redteam.py` | Owns the historical evaluation harness and report data shape. | CLI evaluation command, demo and evaluation tests. Depends on pipeline, model, storage, executor, block log and fingerprint APIs. Static inventory only in this round. |
| `sql_guardrail/fuzz.py` | Added after the baseline. Generates random queries from a seed and compares the rows of the original with the rows of the rewrite. | CLI `fuzz`, demo and equivalence tests. Uses the guardrail and policy, layer 2's authorizer on the empty schema, and its own in-memory rows. |
| `sql_guardrail/report.py` | Renders evaluation data for Markdown and the generated README results block. | Demo and app test for README consistency. Consumes the evaluation report dict. |
| `demo.py` | Orchestrates the bundled fixture, sample questions, evaluation, generated reports and log artifacts. | Makefile and CI invoke it. Uses the shared pipeline and evidence modules. Owns deterministic demo query-log formatting and optional README results regeneration. |

The runtime import direction is `__main__ → cli → pipeline → guardrail /
executor → policy`, with `equivalence` between guardrail and policy. Both adapters report the same pipeline outcome. The
guardrail and executor have separate implementations and no direct imports of
each other. The CLI has an eager import of the evaluation harness, whose
dependencies point inward to the shared runtime. The demo uses the CLI report
formatter without a CLI import of the demo. No cycle was observed in the
first-party runtime import graph.

## State, permissions and failure contracts

| Surface | Owner and behavior |
| --- | --- |
| Interaction and API | The CLI is the only interactive interface. Human text and agent JSON share the handler. `ask` generates SQL, checks it and executes if approved. `check` validates without opening a DB. There is no HTTP server, GUI, SDK protocol or interactive session state in this repo. |
| Query result | Pipeline outcomes include `status`, `layer`, `code`, `reason`, `sql`, and `sql_to_run`. Answers add `columns`, `rows`, and `truncated`; model calls add context. A CLI model-construction error has a shorter existing payload. Exit 0 means answered or allowed for the respective command. Expected failures exit 1; argparse errors are handled by argparse. |
| Storage and cache | The synthetic database is a local SQLite file. CLI `ask` ensures the fixture before asking the mock model, so a fresh path can be initialized even on a model refusal. Initialization writes only its supplied fixture location under ordinary use. Query execution reads the resulting file. The application has no result cache. |
| Configuration | `--db`, `--log` and `--model` route the CLI. The default model is the local mock. `LLM_BASE_URL`, `LLM_MODEL` and optional `LLM_API_KEY` belong to the opt-in adapter. This round used no real-model or host paths. |
| Authorization | A shared application allowlist defines read scope. Validation and SQLite authorization are distinct layers. Filesystem access controls scenario files and the process that opens them. There is no user, role, tenant or grant expiry model. |
| Errors and retries | Validation, execution and model failures have their own codes/statuses at the pipeline boundary. SQLite execution uses a deadline and returns failures without automatic query retries. A file creation or log I/O failure can propagate as a Python exception because those calls have no CLI error adapter. |
| Logging | Blocked-query records are appended to the selected log. Accepted queries do not append to that log. Demo evidence uses deterministic timestamps and a stable downstream query-log schema named in the portfolio brief. |

## Tests, artifacts and repository tooling

| File | Purpose and coverage in this round |
| --- | --- |
| `tests/conftest.py` | Seeded disposable database and pytest sandbox fixtures. Read for side effects. |
| `tests/test_app.py` | Mock and optional adapter, pipeline/CLI status, block log, artifact and portability contracts. Source-level routing only. |
| `tests/test_guardrail.py` | Parser and policy verdicts and prepared query behavior. Source-level routing only. |
| `tests/test_executor.py` | SQLite read-only execution and error/limit contracts. Source-level routing only. |
| `tests/test_fingerprint.py` | Evidence measurement and deterministic fixture creation. Source-level routing only. |
| `tests/test_redteam.py` | Evaluation harness tests. Source-level routing only. |
| `tests/test_equivalence.py` | Added after the baseline. Property-based and seeded comparison of original and rewritten queries, the size limits, hidden columns, and policy types against the real schema. |
| `reports/rewrite_fuzz.json` | Added after the baseline. Result of the seeded run in the demo, and the source of the README's fuzz block. |
| `tests/test_cli_presentation.py` | Added after the baseline. Uses one allowlisted analytics query and synthetic result dicts for preview, empty output and executor status. See [progress](PROGRESS.md) for run status. |
| `redteam/attacks.json`, `redteam/known_limits.json`, `redteam/legit.json` | Versioned evaluation inputs owned by the harness. Manifest coverage only. |
| `reports/redteam_report.json`, `reports/redteam_report.md` | Versioned machine and human outputs owned by the demo/report path. Manifest coverage only. |
| `logs/blocked_demo.jsonl`, `logs/queries.jsonl` | Versioned demo evidence. The latter has the portfolio-wide query-log contract. Manifest coverage only. |
| `.github/workflows/ci.yml` | Ubuntu matrix runs the complete project checks and demo. Historical result is recorded in DIRECTION. |
| `Makefile` | Convenience wrappers for the complete demo and tests. |
| `requirements.txt` | Pins sqlglot for parsing, and pytest and hypothesis for test tooling. Python 3.11+ is the project baseline. |
| `.gitattributes`, `.gitignore` | Repository line endings and exclusions for runtime data, environments, caches and the default block log. |
| `README.md`, `DIRECTION.md`, `LICENSE` | Operator commands and results, owner brief and decision history, MIT terms. |

## Duplicate representations and deviations

- `db.SCHEMA` describes stored columns and `policy.TABLES` describes granted
  columns with their types. A test compares the types. The fixture generator, executor, guardrail and model use these
  for distinct purposes. Deriving grants from SQLite schema would change the
  authorization contract.
- The guardrail and executor enforce query limits at different stages. The
  pipeline result relays the executor flag. The CLI uses the returned list
  length for its own preview display. A count provenance change would affect
  consumers of the result dict.
- `cli._format_query_result` serves current terminal calls through
  `cli.main`. `demo.answer_text` serves persisted `query_log_entries`.
  The compact evidence response has its own callers and schema, so the task
  keeps it separate from terminal presentation.
- `cli.format_redteam` and `report.results_table` repeat parts of the
  evaluation summary for terminal and Markdown audiences. Their real callers
  are the CLI/demos and the report/README generator respectively. Consolidation
  would touch the excluded evidence surfaces.
- Model-generation and model-construction failures are formatted by the same
  CLI renderer, but their JSON shapes differ. Existing shape parity for
  identical calls was preserved, including that distinction.

See [decisions](DECISIONS.md) and [task pool](TASK_POOL.md) for alternatives
and evidence needed before changing these boundaries.
