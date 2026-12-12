# Security model

## Threat model

Assets: the user's machine and secrets; the integrity of the scanned repository; the report reader's browser.
Attacker: the author of the scanned repository (README, manifests, config files, file names, symlinks, `.git` contents, `repotruth.toml`).
Goal of RepoTruth: auditing an untrusted repository must not execute its code, read or write outside it, leak secrets into reports, or run attacker script in the HTML report.

## Controls (each has tests in `tests/security/` or `tests/unit/`)

| Threat | Control |
|---|---|
| Path traversal in links, code spans, commands (`../`, `..\`, `%2e%2e`, absolute, drive letters) | Lexical resolution against the root (`security/paths.py`); escapes are reported, never opened. Lookups go to the in-memory index. |
| Symlink escape and loops | Symlinks/junctions recorded but not followed by default; if followed, targets outside the root are refused and loops detected. Files are opened with `O_NOFOLLOW`/`O_NONBLOCK` where available and must be regular files. |
| Resource exhaustion | File-size limit (`audit.max_file_size_mb`), file-count limit (`audit.max_files`), Markdown-file cap, per-line inline-analysis cap, YAML alias limit, recursion errors handled for JSON/TOML/YAML. |
| Code execution | `audit` never runs or installs anything; `setup.py` is only parsed with `ast`; no `shell=True` anywhere. |
| Malicious `.git` | Git metadata read from plain files with size caps; worktree gitfiles must pass git's back-reference check. The `git` executable is never run. |
| Secret leakage | All repository-derived text is redacted in the evidence engine (private keys, cloud/VCS/API tokens, JWTs, bearer tokens, URL credentials, `password=`-style assignments). Parse errors are built from structured fields, never from source text. Config values are never printed. |
| HTML injection | Jinja2 autoescape on everything; no external resources; CSP meta tag allows only the two shipped inline blocks by SHA-256 hash, so injected script would not run even if escaping failed. |
| Hostile `repotruth.toml` | Repository-supplied config cannot enable AI and cannot set an absolute or `..` output directory. `--config` is trusted. |
| Modification of scanned repo | Scanning is read-only; reports go to `--output` or `.repotruth/` in the *current* directory (excluded from scans). Command verification runs in a temp copy. |
| Network | None. A test fixture fails any test that opens a socket. |
| Report overwrite races | Reports are written atomically via a temp file in the target directory. |

## Command verification (`verify-commands`)

Opt-in and separate from `audit`. Dry run by default. Classification: `SAFE` (version/help of an allow-listed tool), `CODE_EXECUTION` (pytest, unittest, a repository script; needs `--allow-code-execution`), `BLOCKED` (everything else, including shell operators, substitution, redirects, `pip install`, `make`, unknown executables, absolute or `..` arguments). Execution uses an argv list with `shell=False`, closed stdin, hard timeout (POSIX kills the process group; Windows currently terminates only the direct child), bounded output, a scrubbed environment (no inherited secrets, redirected `HOME`), executables resolved to absolute paths outside the working copy (no PATH/cwd shadowing), and a temporary copy of the repository.

**It is not an OS sandbox.** Executed code runs with your privileges and may use the network or touch files outside the temp copy. Only use `--execute --allow-code-execution` on repositories you trust. Dependencies are not installed, so failures can be environmental.

## Known limitations

* Time-of-check/time-of-use races between scanning and reading a file are narrowed (no-follow open, regular-file check) but not eliminated on Windows.
* Redaction is pattern-based; unusual secret formats can slip through. Treat reports as sensitive.
* The YAML alias limit and size limit bound, but do not eliminate, parser cost.
* Windows junction handling uses `DirEntry.is_junction` (Python 3.12+); it has not been exercised on Windows during development (CI covers it).
* On timeout, POSIX terminates the whole child process group. Windows currently terminates only the direct child; descendant processes may survive. Do not rely on `verify-commands` as process containment on Windows.

## Reporting vulnerabilities

See `SECURITY.md`.
