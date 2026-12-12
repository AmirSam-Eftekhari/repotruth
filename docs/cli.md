# CLI reference

| Command | Purpose |
|---|---|
| `repotruth audit [PATH]` | Audit a repository (default `.`). |
| `repotruth verify-commands [PATH]` | Opt-in: classify, and optionally run, documented commands. |
| `repotruth rules list` / `rules show RT001` | Inspect rules. |
| `repotruth config init [PATH] [--force]` | Write a default `repotruth.toml`. |
| `repotruth config validate [PATH]` | Validate configuration. |
| `repotruth version` | Print the version. |

## `audit` options

`--format/-f terminal|json|html` (repeatable), `--output/-o DIR`, `--strict`, `--quiet/-q`, `--verbose/-v`, `--config FILE`, `--only RULE`, `--skip RULE`, `--discover-root`.

Output routing: `--format json` alone (no `--output`) prints JSON to stdout and nothing else, so it is safe to pipe in CI. Otherwise the terminal report goes to stdout and `json`/`html` are written as `report.json` / `report.html` into `--output` or the configured `output_dir`; their paths are printed on stderr. Progress is shown on stderr only when it is a terminal and `--quiet` is not set.

## `verify-commands` options

`--execute` (default is a dry run), `--allow-code-execution`, `--timeout SECONDS` (default 30, max 600), plus `--format`, `--output`, `--quiet`, `--verbose`, `--config`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No failing findings. `VERIFIED`, `UNVERIFIABLE` and (without `--strict`) `WARNING` never fail. |
| 1 | At least one `CONTRADICTED` or `ERROR` finding (also `WARNING` with `--strict`); for `verify-commands`, an executed command failed. |
| 2 | Usage or configuration error (unknown rule, invalid option or config). |
| 3 | Operational error: path missing, resource limit hit, report not writable, or a rule crashed internally. |
| 130 | Interrupted (Ctrl+C). |
