# Architecture

## Data flow

```
path -> resolve_root -> scan_repository -> RepoIndex ----+
                                                         |  SafeReader (indexed files only)
   Markdown docs -> parse_markdown -> analyze_document ->|  ParsedDoc (links, spans, commands,
   manifests/config -> analyze_project -> ProjectFacts ->|  python claims, config snippets)
                                                         v
                                   AuditContext -> rules (RT001..RT015) -> findings
                                                         v
                                   assemble_report -> AuditReport -> terminal / JSON / HTML
```

* **Scanner** builds the single source of truth about what exists (`RepoIndex`). Rules never touch the file system directly; they ask the index (`lookup` returns FILE, DIRECTORY, SYMLINK, IGNORED, EXCLUDED or MISSING, plus a case-variant hint). Reads go through `SafeReader`, which refuses any path that is not indexed, so a path taken from documentation cannot cause an out-of-root read.
* **Parsers** are pure functions from text to dataclasses. They never execute code; `setup.py` is parsed with `ast` and only literal arguments are evaluated.
* **Analyzers** turn parsed files into *claims* (from docs) and *facts* (from manifests). Free-form prose is never a claim.
* **Rules** are classes with static `RuleMeta` (stable ID, version, severity, applicability, evidence requirements, remediation) and a `check(ctx)` method. A rule that crashes is reported as an `error` outcome and makes the run exit with code 3; it is never hidden.
* **Evidence engine** (`evidence/builder.py`) is the only way to construct a `Finding`: it redacts and bounds text, derives a deterministic ID, composes reproduction hints and enforces that every non-`NOT_APPLICABLE` finding has at least one *observed* evidence item. Observed facts and inferred interpretations are separate evidence kinds.
* **Reporters** consume only `AuditReport`.
* **Service layer** (`service.py`) holds all CLI behaviour so it is testable without Typer.

## Decisions and trade-offs

| Decision | Reason |
|---|---|
| Git metadata is read from `.git` files, not with GitPython | The specification lists GitPython. GitPython runs the `git` executable, which honours repository-controlled config (for example `core.fsmonitor`) and can execute attacker-chosen programs while scanning an untrusted repository. Reading `HEAD`, loose refs and `packed-refs` gives branch and commit with no execution. Linked worktrees are accepted only when git's own back-reference check passes. Dirty-state detection is therefore not available. |
| setuptools build backend | Available everywhere and sufficient for a pure-Python src layout. |
| `pathspec` for gitignore | Correct, well-tested matching; the hierarchy logic lives in `scanner/ignore.py`. |
| Index-first design | Makes "never read outside the root" a structural property and gives deterministic ordering. |
| Case-sensitive, NFC-normalised path matching | Case-insensitive file systems hide links that break on Linux; a case-variant hint is attached instead. |
| Repository-supplied configuration is untrusted | A scanned repo must not be able to switch on AI or redirect output. |
| No parallelism | Not justified without profiling; keeps results deterministic and memory predictable. |
| Typer/Rich only in `cli.py` / `reporters/terminal.py` | Core, JSON and HTML work and are tested without them. |

## Known parser gaps

Multi-line Markdown links, indented code blocks, reference-link *usages* (definitions are checked), HTML other than `href`/`src`/`id`/`name` attributes, and lines over 4000 characters.

## Determinism

Index order, finding order (severity, status, file, line, rule, id) and finding IDs are deterministic. Only metadata (timestamp, duration, platform) varies between runs.

## Cancellation

`KeyboardInterrupt` is caught in the CLI and yields exit code 130. Traversal and parsing hold no partial output, so nothing is left half-written (reports are written atomically).
