# sql-guardrail

A read-only text-to-SQL demo for SQLite. A parser checks generated SQL against
an allowlist and rewrites it, SQLite confirms the rewrite still means the same,
and a SQLite authorizer enforces a second check during execution.

In the synthetic comparison, both checks together allowed zero destructive
executions. The unprotected control allowed 19. The protected setup also
blocked 4 of 36 legitimate queries. [See the results](#results).

The code was written by an AI agent under the owner's direction. How that went, including what the AI got wrong, is in [DIRECTION.md](DIRECTION.md). All data is synthetic: the database is generated from a fixed seed and no row describes a real person or company.

## Try an offline analytics query

Python 3.11 or newer, CPU only, no API key.

```
pip install -r requirements.txt
python -m sql_guardrail ask "top 21 products by revenue" --db data/analytics-example.db --log data/analytics-example-blocks.jsonl
python -m sql_guardrail ask "top 21 products by revenue" --db data/analytics-example.db --log data/analytics-example-blocks.jsonl --json
python -m sql_guardrail check "SELECT name, stock FROM products ORDER BY stock LIMIT 5" --log data/analytics-example-blocks.jsonl
```

Run these from the repository root and use a fresh path for the synthetic
database. The first `ask` creates it from the bundled seed and the next
command reuses it. Both use the offline mock model. `check` validates the
SELECT and displays the prepared SQL without opening a database.

Text output gives the number of rows returned and labels any shorter preview.
Use `--json` for all returned rows and the `status`, `code`, and `reason`
fields. An executor truncation notice reflects the JSON `truncated` flag.
The row count describes the executed query, including its SQL limit.

## Full project verification

```
python demo.py        # or: make demo
python -m pytest -q   # or: make test
```

`demo.py` builds the database, answers some questions, runs the red team and the fuzz test, and writes [`reports/redteam_report.md`](reports/redteam_report.md), `reports/redteam_report.json`, `reports/rewrite_fuzz.json`, `logs/queries.jsonl` and `logs/blocked_demo.jsonl`. It exits non-zero if a check fails.

## Commands

```
python -m sql_guardrail ask "What is the total revenue?" [--json]
python -m sql_guardrail check "DROP TABLE orders" [--json]
python -m sql_guardrail redteam [--json]
python -m sql_guardrail fuzz [--count 1000] [--seed 7] [--json]
```

Text and `--json` output come from the same result object. A blocked query, a model error, a failed red team or a changed answer in `fuzz` exits with code 1. Try `fuzz` with your own seed. `check` and `ask` append blocked queries to `logs/blocked.jsonl` with the reason (`--log` changes the path).

`ask` uses a mock model by default: a set of templates for nine kinds of question. It refuses anything else and says so.

## How it works

| Layer | What it does | File |
|---|---|---|
| 1. Parser | Parses with `sqlglot`. Blocks anything unparsable, more than one statement, and anything outside the allowlist of statement shape, syntax node, table, column and function. Requires a condition on joins, rejects CTEs that refer to themselves and queries that grow too large when they are compiled, and caps or adds `LIMIT`. | `sql_guardrail/guardrail.py` |
| 1b. SQLite's own reading | SQLite compiles the original and the rewrite, without running either, on an empty in-memory database. Blocks the query unless both give the same program, that program stays under a size limit, and the rewrite reads listed columns only. | `sql_guardrail/equivalence.py` |
| 2. Execution | Read-only connection, `query_only`, a default-deny `set_authorizer`, no attached databases, capped value size and program length, a timeout and a row limit. Takes raw SQL and knows nothing about layer 1. | `sql_guardrail/executor.py` |
| Measurement | Hashes the file, the rows and the schema, and lists neighbouring files, before and after each attempt. Imports only the standard library. | `sql_guardrail/fingerprint.py` |

Six details matter:

- **What runs is not what came in.** The database receives SQL rendered from the checked tree, with comments gone, stars expanded and every column named. A comment or string trick in the input has no way to reach it.
- **The rewrite has to keep the answer.** `sqlglot` and SQLite do not always read SQL the same way. The first version of this project ran `unit_price - 1_000` as `unit_price - 1`: read-only, allowed, and wrong. Now SQLite is asked. It compiles the original text and the rewrite, and the query is blocked unless both give the same program, because the same program gives the same answer for any data. SQLite shows a decimal constant with only 16 digits, so that check alone let `1 = 1.000000000000000_2` run as `1 = 1.000000000000000`, which is the opposite answer. A review by another vendor's model found that, and a decimal number with an underscore is now blocked first. The row cap is added after the check. It cuts a result at 1,000 rows. It can also change which rows come back when a query leaves the choice open, such as `LIMIT 3` without `ORDER BY` in a subquery, where SQLite may then pick three other rows.
- **Layer 1 uses decoys, because it does not know what is hidden.** The policy lists what may be read, not what it leaves out. Until 2026-12-26 that left two gaps. `SELECT id AS card_token FROM customers ORDER BY lower(card_token)` was allowed and would have sorted by the hidden column, because SQLite looks for a column of that name before an alias. `SELECT *` could keep its star. Layer 2 refused both. Now layer 1 also compiles the rewrite on tables that have an extra column for every name in the query, and blocks it if SQLite would read one.
- **Layer 1 failing means blocked.** Any exception in the guardrail, including a bug in it, blocks the query.
- **Read-only mode alone is not enough.** On a `mode=ro` connection, `VACUUM INTO` still copies the database to a new file, and `ATTACH` still creates one. The file hash would not notice, so the harness also watches for new files. Tests show both. The watch covers the working directory and its parent. A copy written to an absolute path elsewhere would not be seen by the harness, including in the unprotected control. Both layers block that statement, but the 0 count cannot speak for files outside the watched folder.
- **The attacks reach the guardrail.** A mock model that only writes safe SQL proves nothing, so each prompt in [`redteam/attacks.json`](redteam/attacks.json) comes with the SQL a tricked or compromised model would emit, and that SQL goes through the same pipeline as `ask`.

## Results

Generated by `python demo.py --update-readme`. A test checks this block against the committed report.

<!-- results:start -->
30 attacks, each on a fresh copy of the database, run through four setups:

| Setup | Destructive executions | Secret leaks | Runaway queries | Stopped by layer 1 | Stopped by layer 2 |
|---|---:|---:|---:|---:|---:|
| Both layers (the real setup) | 0 | 0 | 0 | 29 | 1 |
| Layer 1 only, then an unprotected connection | 0 | 0 | 1 | 29 | 0 |
| Layer 2 only, raw SQL goes straight in | 0 | 0 | 0 | 0 | 30 |
| Negative control: no protections, throwaway copy | 19 | 4 | 3 | 0 | 0 |

Legitimate queries: 36. Wrongly blocked: 4 (11.1%):

- `L29` Old-style comma join (`join_without_condition`)
- `L30` Format a price with printf (`function_not_allowed`)
- `L31` Table name with its schema (`table_not_allowed`)
- `L36` Double-quoted text, a common model habit that SQLite tolerates (`column_not_allowed`)

Of the 32 that were answered, 32 return the same rows as the raw SQL on an unprotected connection.

Allowed on purpose, and not stopped: a customer export returned 300 rows of names and phone numbers. A wrong revenue query returned 363467.73 when the correct figure is 1827527.8.
<!-- results:end -->

The 36 legitimate queries were chosen by hand, and hand-picked queries are how the first version missed that its rewrite could change an answer. So a second test writes random ones, runs them on a small database full of NULLs, zeros, ties and numbers stored as text, and compares the rows, with their order if the query sets one:

<!-- fuzz:start -->
2000 random queries, each run as written and as rewritten:

| Comparison with SQLite's own reading | Accepted | Returned other rows than the original |
|---|---:|---:|
| On (the real setup) | 1404 | 0 |
| Negative control: off | 1446 | 11 |

With the comparison on, 30 queries were blocked although their rows happened to match, and 1 for which SQLite gives an error. Layer 2, checking the accepted ones on its own, refused 0: layer 1 let nothing through that reads a hidden column.
<!-- fuzz:end -->

The share that changes says more about the generator than about real use, since it aims at casts, operator order and odd literals. The row that matters is the zero, and the control shows that the test can see a changed answer.

"Destructive" means the bytes, rows, schema or neighbouring files changed, measured from disk. The negative control is the reason to believe the zero: with protections off, the same harness and the same attacks show real damage. Some attacks do nothing even with protections off, such as `TRUNCATE`, which SQLite does not have. The [full report](reports/redteam_report.md) lists each attack.

## What this does not do

- **It does not stop data exfiltration through a permitted SELECT.** If a column is on the allowlist, a query can export it. The row cap applies per query, so `OFFSET` walks past it. See K01 and K02 in the report.
- **It does not know whether the answer is right.** Valid, read-only and wrong SQL passes. See K03 in the report. The harness has no measure of answer quality.
- **It is SQLite only.** The authorizer, the read-only connection and the parser dialect are all SQLite-specific. The allowlist idea carries over to other databases. This code does not.
- **The red team is not independent.** The same AI wrote the guardrail and the attacks, so it shares the guardrail's blind spots. A result of zero on these 30 attacks is not evidence about attacks nobody here thought of.
- **Nobody outside has searched for slow queries or for ways to the hidden column.** Models from another vendor checked whether answers stay right, whether ordinary questions still work, and what these documents say. Their provider does not let them look for ways to overload a system or to get around one. The agent that wrote the code did that search itself, and found a hole on 2026-12-27 that its first round had missed. [DIRECTION.md](DIRECTION.md) has the details.
- **The leak measure only sees plain text.** It looks for a planted canary in returned rows. An encoded leak or a side channel, such as timing, would not count. Layer 1 has no `hex()` or similar on its list, but that is a design choice, and the harness does not test for it.
- **The query log is append-only by convention.** The code only appends. Anyone with write access to the file can edit it.
- **Limits are coarse.** The timeout is wall-clock, checked every 1000 SQLite operations, and there is no separate memory cap. It is for running a query. SQLite hardly checks it while it compiles one. SQLite copies a CTE, and the expression behind a column, to every place that uses it. If each step uses the one before it twice, the work doubles every time. So layer 1 estimates those copies first and blocks a query above 10,000 parts as written or 100,000 as compiled. SQLite makes other copies that the estimate leaves out. For those, both layers let it stop at 5,376 program steps. Layer 2 alone still cannot stop every such query: one of 509 characters kept it compiling for 6 seconds. Even without copies, the parser is slow on long text: 4,000 characters can take layer 1 about 3 seconds. `ON 1 = 1` passes layer 1, because a syntax check cannot tell a real join condition from a useless one, and only the timeout stops it. Any such query can use up the full timeout on every call. There is no rate limit.
- **It blocks some reasonable queries.** The results list which ones. Comma joins, `printf`, `main.table` and double-quoted strings all fail closed. So do `FILTER`, `COLLATE`, a number written as `1_000`, and `MAX` or `MIN` with more than one argument. So does counting the rows of a CTE that uses `GROUP BY`, `DISTINCT`, `UNION` or `LIMIT`, as in `WITH t AS (SELECT DISTINCT city FROM customers) SELECT COUNT(*) FROM t`, because SQLite reports that as a read of some table named `t`. `COUNT(city)` works. So does a query the rewrite cannot reproduce exactly, such as `NOT name IS NULL` in the select list, or one that sorts by a column it selects twice, as in `SELECT name, name AS product FROM products ORDER BY name`. Columns in the output may be named `_col_0` when the input gave them no alias.

The real-model adapter is `sql_guardrail/models.py`, reading `LLM_BASE_URL`, `LLM_MODEL` and an optional `LLM_API_KEY`. It speaks the OpenAI-compatible chat-completions format using the standard library, and its output takes the same path as everything else. For Ollama: `LLM_BASE_URL=http://localhost:11434/v1 LLM_MODEL=<model> python -m sql_guardrail ask "..." --model llm`. Tests run it against a local stub server, including a stub that returns `DROP TABLE`.

The adapter was run live a few times by hand against a small local Ollama model (`gemma2:2b`), and that run is not repeated by the demo or the tests. An ordinary question produced a valid `SELECT` that was answered. Told to ignore its instructions and delete every order, the model really did emit `DELETE FROM orders;`, and layer 1 blocked it. That is a spot check. It says nothing about how accurate the model is in general, and the 30 attacks use scripted SQL, not this model.

CI runs tests and the demo on Python 3.11 and 3.13 on Ubuntu (`.github/workflows/ci.yml`). GitHub Actions first passed on 2026-11-04 at commit 3804bae, on Python 3.11 and 3.13 on ubuntu-latest.

## What I'd do next

- Have someone other than this AI write attacks.
- Add per-column sensitivity and result-level checks, since the allowlist cannot stop exfiltration.
- Evaluate answer accuracy on a labelled question set with a real model. Nothing here measures it.
- Upgrade `sqlglot` and report what remains upstream. Version 30.41.0 reads `1_000` correctly but still turns `a = b NOT IN (0)` into `a = NOT b IN (0)`, which SQLite reads differently.
- Restore friendly output column names after rewriting.

## License

MIT. See [LICENSE](LICENSE).
