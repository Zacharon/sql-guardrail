# Optimization task pool

The current batch fixes a concrete terminal presentation gap. The remaining
entries require different evidence or authority to justify a migration.

| Opportunity | Options and affected callers | Required evidence or decision | State |
| --- | --- | --- | --- |
| Verify the CLI presentation against real SQLite | Provide the pinned dependencies from trusted local wheels and run only the presentation tests and a benign SELECT check. | CLI text and JSON agree, all expected preview rows are present, database bytes are unchanged, and the success path creates no block log. | Blocked on the local dependency set. |
| Obtain independent presentation review | Review the text-only change, contract checks and offline documentation at the local candidate head. | A separate reviewer and an explicit decision on any findings. Current assignment bars new workers. | Open. |
| Improve path I/O errors | Handle fixture and log I/O at the CLI boundary, model the errors in the shared result, or keep the existing surfaced exception. Callers are CLI, pipeline and log tests. | Owner decision about status and exit behavior for log failure and compatibility with existing blocked-query reporting. | Held for contract design. |
| Explain how a row cap was applied | Preserve the current returned count, carry cap metadata through the verdict and pipeline, or expose optional result metadata. | Decide compatibility for `check_sql`, `run_sql`, JSON consumers, and existing SQL limits. Need benign below, equal and above-cap fixtures before implementation. | Held for result-contract decision. |
| Reduce ordinary CLI coupling to the evidence harness | Move the harness import into its own command branch, move summary formatting, or preserve the current graph. | Confirm an observable startup or packaging problem and account for the demo's formatter caller. The harness and full demo are outside this round. | Deferred. |
| Keep schema and grant documentation aligned | Continue separate definitions, validate correspondence in a benign fixture check, or generate one description from explicitly granted policy. | Preserve deliberate grant differences and do not infer permissions from the physical schema. Owner's allowlist decision remains open. | Types are compared by a test since 2026-12-26. The rest is held. |
| Change model or query technology | Keep the deterministic templates and SQLite, add a separate accuracy evaluation, or design another provider/storage adapter. | Owner scope decision and separately authorized verification environment. The current brief sets a CLI, SQLite and synthetic data. | Out of scope. |

The portable, bounded verification command for the added tests is
`python -B -m pytest -q -p no:cacheprovider tests/test_cli_presentation.py`.
See [progress](PROGRESS.md) for actual outcomes.
