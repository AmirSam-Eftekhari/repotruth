# Output schema

The JSON report is described by [`src/repotruth/schemas/report-1.0.json`](../src/repotruth/schemas/report-1.0.json) (JSON Schema 2020-12), generated from the Pydantic models by `scripts/generate_docs.py`. A test fails if the committed schema drifts from the models. `schema_version` changes only for breaking changes.

Top level: `schema_version`, `tool` (`name`, `version`), `metadata`, `summary`, `rules`, `findings`.

## Finding

| Field | Meaning |
|---|---|
| `id` | Deterministic: `<rule>-<10 hex>` from rule, file, line, subject. Stable across runs. |
| `rule_id`, `rule_version` | Producing rule. |
| `severity` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (`VERIFIED` findings are always `INFO`). |
| `status` | `VERIFIED` claim checked and consistent; `CONTRADICTED` repository evidence disagrees with the claim; `UNVERIFIABLE` cannot be decided statically; `WARNING` suspicious but not definite; `ERROR` a file or declaration could not be processed; `NOT_APPLICABLE` reserved for rules that do not apply (reported in `rules`). |
| `title`, `explanation` | Human-readable. |
| `file`, `line` | Repository-relative POSIX path; 1-based line when known. |
| `subject` | The thing checked (path, package, command). |
| `expected`, `observed` | What the claim requires and what was found. |
| `evidence[]` | `kind` (`observed` = repository bytes, `inferred` = RepoTruth's interpretation), `note`, optional `file`, `line`, `excerpt`. Every finding has at least one observed item. |
| `remediation` | Suggested fix. |
| `confidence` | `HIGH`, `MEDIUM`, `LOW`. |
| `reproducibility` | The command and manual check to reproduce. |
| `ai_notes[]` | Optional, always labelled `AI-assisted`; never changes other fields. |

`metadata` holds scan context (root, timestamps, platform, git info, statistics, claims checked, skipped entries, notes). `summary` aggregates counts by severity, status, rule and file and states `passed`. `rules[]` lists every rule with status `ran`, `disabled`, `not_applicable` or `error`.

A genuine example is in [`examples/sample-report.json`](examples/sample-report.json).
