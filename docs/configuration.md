# Configuration

No file is required. `repotruth config init` writes a commented `repotruth.toml`; `repotruth config validate` checks one. Unknown keys are errors.

A `repotruth.toml` found inside the scanned repository is **untrusted**: it cannot enable AI and `report.output_dir` must be relative without `..`. Use `--config PATH` for a trusted file.

## `[audit]`

| Key | Default | Meaning |
|---|---|---|
| `strict` | `false` | `WARNING` findings also fail the run (exit 1). `--strict` forces it on. |
| `max_file_size_mb` | `10` | Larger files are not read; reported by RT008. Range (0, 1024]. |
| `max_files` | `200000` | The scan aborts (not truncates) above this. |
| `max_markdown_files` | `2000` | Documents analysed; a note is added if more exist. |

## `[scanner]`

| Key | Default | Meaning |
|---|---|---|
| `follow_symlinks` | `false` | Even when true, targets outside the root are refused. |
| `respect_gitignore` | `true` | Root and nested `.gitignore` files (not global/exclude files). |
| `discover_root` | `false` | Use the nearest ancestor with `.git` as the root (`--discover-root`). |
| `exclude` | `[]` | Extra gitignore-style patterns never scanned. Built-in excludes: `node_modules/`, `.venv/`, `venv/`, `__pycache__/`, `.tox/`, `.nox/`, `.mypy_cache/`, `.pytest_cache/`, `.ruff_cache/`, `.hypothesis/`, `*.egg-info/`, `.repotruth/`, and `.git` always. |
| `docs_include` | `["*.md", "*.markdown"]` | Files treated as documentation. |
| `docs_exclude` | `CHANGELOG*, CHANGES*, HISTORY*, NEWS*, LICENSE*` | Not analysed as docs. |

## `[report]`

| Key | Default | Meaning |
|---|---|---|
| `formats` | `["terminal"]` | Any of `terminal`, `json`, `html`. `--format` overrides. |
| `output_dir` | `.repotruth` | Where `report.json` / `report.html` go (relative to the current directory) unless `--output` is given. |

## `[rules]`

Group flags (all default `true`): `broken_internal_links` (RT001), `missing_referenced_files` (RT002), `python_version_consistency` (RT003), `dependency_consistency` (RT004–RT007, RT012, RT013), `configuration_consistency` (RT008, RT009), `command_consistency` (RT010, RT011), `project_metadata_consistency` (RT014), `obsolete_references` (RT015).

`disable = ["RT015"]` turns individual rules off. Per-rule tables override everything else:

```toml
[rules.RT002]
enabled = true
severity = "LOW"
ignore_paths = ["docs/legacy/*.md"]     # fnmatch on the finding's file
ignore_subjects = ["config/local.yaml"] # fnmatch on the checked path/package/command
```

Precedence: per-rule `enabled` > `disable` list > group flag. `--only` / `--skip` apply on top.

## `[ai]`

`enabled` (default `false`), `provider` (`none`, `openai-compatible`, `anthropic`, `ollama`), `model`, `base_url`, `api_key_env` (the *name* of an environment variable; inline `api_key` is rejected), `timeout_seconds`. No provider is implemented in this release; enabling one produces a clear error.
