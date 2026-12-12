<div align="center">

# RepoTruth

### Documentation should describe the repository that actually exists.

**An evidence-based auditor for documentation, source files, manifests, and configuration.**

[![CI](https://github.com/AmirSam-Eftekhari/repotruth/actions/workflows/ci.yml/badge.svg)](https://github.com/AmirSam-Eftekhari/repotruth/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.1.0--alpha-orange)](https://github.com/AmirSam-Eftekhari/repotruth/releases)

[Overview](#-why-repotruth) · [Features](#-what-it-checks) · [Quick start](#-quick-start) · [Reports](#-reports) · [Security](#-security-first) · [Limitations](#-current-limitations)

</div>

---

## ✦ Why RepoTruth?

A README can promise Python 3.8 while the project requires 3.12. Setup instructions can point to files that no longer exist. Documented commands can drift away from the actual CLI.

**RepoTruth checks those claims against repository evidence.** It statically inspects documentation, project metadata, configuration, and file layout, then reports what it could verify—and what it could not.

> No invented evidence. No pretending an unchecked claim is verified.

## ◈ What it checks

RepoTruth currently includes **15 static rules (RT001–RT015)** covering areas such as:

| Area | Examples |
|---|---|
| Documentation links | Broken local links and anchors |
| File references | Missing files and paths mentioned in docs |
| Python metadata | Python-version and dependency inconsistencies |
| Installation guidance | Requirements files, extras, and install targets |
| Commands | Documented test and CLI commands |
| Configuration | Documented keys and malformed config files |
| Project structure | Missing manifests and local dependencies |
| Maintenance drift | Pinned-version conflicts, metadata references, obsolete commands |

See the complete [rule reference](docs/rule-reference.md) for rule IDs, scope, and behaviour.

### Built for practical repository reviews

- **Evidence-backed findings** — each finding can include a rule, severity, status, file and line, expected and observed values, and remediation guidance.
- **Useful output formats** — Rich terminal output, JSON, and a standalone HTML report that works offline.
- **Python project awareness** — inspects `pyproject.toml`, `requirements*.txt`, `setup.cfg`, and `setup.py` without executing `setup.py`.
- **Configuration parsing** — supports TOML, YAML, JSON, and INI.
- **Local-first** — no network access, API key, database, or web server is required for a normal audit.
- **Optional command verification** — a separate workflow for classifying documented commands, with dry-run behaviour by default.

## ⚡ Quick start

**Requirements:** Python 3.12 or newer.

### 1. Install from source

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install .
```

macOS / Linux:

```bash
source .venv/bin/activate
python -m pip install .
```

### 2. Audit a repository

```bash
# Audit the current directory
repotruth audit .

# Audit another project and print JSON
repotruth audit ./my-project --format json

# Generate an offline HTML report
repotruth audit ./my-project --format html --output ./reports

# Treat warnings as failing findings
repotruth audit ./my-project --strict
```

### 3. Explore the rules and configuration

```bash
repotruth rules list
repotruth rules show RT001
repotruth config init
repotruth config validate
repotruth version
```

For all commands and options, see the [CLI reference](docs/cli.md).

## ◫ Reports

Choose the output that fits your workflow:

| Format | Best for |
|---|---|
| `terminal` | Interactive local review |
| `json` | CI pipelines, scripts, and machine processing |
| `html` | Sharing and browsing a report locally, without a server |

Generate more than one format in a single run:

```bash
repotruth audit . --format terminal --format json --format html --output ./reports
```

The JSON output follows the published [output schema](docs/output-schema.md). Example reports are available in [`docs/examples/`](docs/examples/).

### Finding statuses

| Status | Meaning |
|---|---|
| `VERIFIED` | The available evidence supports the claim. |
| `CONTRADICTED` | The available evidence conflicts with the claim. |
| `UNVERIFIABLE` | The tool cannot establish the claim from its supported evidence. |
| `WARNING` | A concern that does not necessarily fail a normal audit. |
| `ERROR` | A failing finding. |
| `NOT_APPLICABLE` | The rule does not apply to this repository. |

Exit codes: `0` no failing findings, `1` failing findings, `2` usage/configuration error, `3` operational error, `130` interrupted.

## 🛡️ Security first

RepoTruth treats scanned repositories as **untrusted input**. A normal `audit` reads indexed project files; it does not run project code or install dependencies. It also applies bounded file handling, path and symlink protections, secret redaction, and output escaping.

`verify-commands` is a separate, opt-in feature—not an operating-system sandbox. It defaults to a dry run. Execution requires explicit flags and should only be used with commands and repositories you trust. On Windows, timeout handling currently terminates the direct child process; descendant processes may survive. Do not rely on this feature for process containment.

Read the full [security model and limitations](docs/security.md) before enabling command execution.

## ◇ Current limitations

RepoTruth is an early **0.1.0 alpha**. Keep these boundaries in mind:

- It currently models Python projects; Poetry-specific metadata, monorepos, and non-Python ecosystems are not fully supported.
- Markdown analysis uses a purpose-built parser. Some constructs—such as multi-line links and reference-style link usages—are outside its current coverage.
- Command detection is heuristic and focuses on recognised shell code blocks and known tools; project-specific commands may be missed.
- Some path and configuration heuristics can produce false positives. Findings include confidence information to help assess them.
- Console-script subcommands and options are not statically verified.
- No AI provider is implemented yet; only the integration interface exists.
- Command verification is not a security sandbox.

These are known scope boundaries, not claims of complete repository correctness. See the [architecture](docs/architecture.md), [configuration guide](docs/configuration.md), and [rule reference](docs/rule-reference.md) for details.

## 🧪 Development

```bash
python -m pip install -e ".[dev]"
pytest
pytest --cov=repotruth --cov-branch
ruff check .
mypy
bandit -r src
```

The test suite uses temporary repositories and is designed to run without network access.

## 🗺️ Roadmap

- Broader Python tooling metadata, including Poetry and uv
- Sub-project and monorepo discovery
- SARIF report output
- A real AI provider behind the existing interface
- Stronger operating-system-level isolation for command verification

Ideas and bug reports are welcome through [GitHub Issues](https://github.com/AmirSam-Eftekhari/repotruth/issues).

## 🤝 Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request. For security-sensitive reports, follow [SECURITY.md](SECURITY.md).

## 📄 License

RepoTruth is released under the [MIT License](LICENSE).

---

<div align="center">

**RepoTruth — make documentation answer to evidence.**

<sub>Version 0.1.0 · Alpha · Built for local, evidence-based repository auditing</sub>

</div>
