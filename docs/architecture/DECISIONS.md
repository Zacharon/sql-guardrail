# Architecture decisions

## A01. Render result counts at the CLI boundary

**Scope.** The existing `ask` capability returns read-only analytics over a
synthetic SQLite file. A person uses `python -m sql_guardrail ask QUESTION`.
An agent adds `--json`. Both call `pipeline.ask`; the result dict carries query
status, column names, rows, and the executor's truncation flag. The SQLite path
is supplied by the caller or selected by the CLI. The local process has
filesystem permissions, and the SQL layers enforce a shared allowlist. This
capability has no user accounts, delegated grants, or revisions.

**Evidence before editing.** For a 21-row result, the text renderer printed a
row count and 20 rows, then a trailing omission message. The coverage check
requires the returned count and the preview boundary to be clear before the
rows. It also distinguishes zero returned rows and explicit executor
truncation. JSON is compared against the complete synthetic result dict.

| Option | Trade-off |
| --- | --- |
| Print every returned row in text | Deletes the preview logic and can flood a terminal with up to the existing query cap. |
| Introduce separate table layout, summary object or format dependency | Can support richer display, but gives two representations of result metadata to keep in sync. |
| Render the existing result in `cli._format_query_result` | Keeps the preview limit and uses the count and flag the CLI already receives. |

**Decision.** Keep the change in the existing text renderer. Replace the trailing
omission message with a preview label before the table. Give zero rows and
executor truncation explicit text. The JSON schema, exit codes, query limits,
prepared SQL, storage, and authorization remain as defined by the existing
capability. A false `truncated` flag supplies no row-count evidence beyond
what the executed query returned.

**Callers.** `cli.main` uses the renderer for `ask` and `check`. The
`answered` rendering path is exercised by `ask`; `check` retains its
`allowed` text path. `demo.answer_text` is a separate persisted evidence
format, and its consumers rely on the existing log records.

**Change boundary.** A presentation change has no application write or
external effect of its own. It does not add retries, cancellation, approvals,
or receipts. Existing synthetic initialization and blocked-query logging are
covered in the [system map](SYSTEM_MAP.md).

## A02. SQLite confirms that the rewrite kept the meaning

2026-12-26. `guardrail.check` renders the SQL that runs, so a difference between
`sqlglot` and SQLite could change an answer without a block or an error. After its
other checks, layer 1 now calls `equivalence.same_program`, which compiles both
texts on an empty in-memory database and compares the programs. Then
`equivalence.reads_a_decoy` compiles the rewrite on tables with an extra column for
every name in the query, to see whether SQLite would read a column the policy does
not list. The reasons and alternatives are in [DIRECTION](../../DIRECTION.md).

SQLite lists a decimal constant with 16 digits, so the comparison cannot see a change
after those. `sqlglot` can make one: it reads what follows an underscore in a number as
a name. A decimal number with an underscore is therefore blocked before the comparison.

SQLite can make a very long program from a short query. Both layers therefore set its own
limit on program length (`policy.MAX_PROGRAM_STEPS`). Layer 1 reports it as
`grows_too_large`, layer 2 as `too_large`.

**Contract.** `Verdict` and the pipeline result keep their shape. There are four new
block codes: `rewrite_changes_meaning`, `original_rejected`, `grows_too_large` and
`digit_separator`.
`policy.TABLES` now maps each column to its declared type. Code that iterates over
columns or tests membership is unaffected. No table, column, function or syntax node
was added to the allowlist, so that decision stays with the owner.

## Held decisions

- The portfolio handoff leaves the allowlist expansion decision with the owner.
  Keep policy, parser, executor, and fixture corpora outside this round.
- Row-cap provenance, query timeout semantics, and block-log I/O errors would
  touch the result or execution contracts. See the [task pool](TASK_POOL.md).
- The project brief specifies a CLI and a report. A server, graphical UI,
  additional database, and real-model measurement are outside this round.
