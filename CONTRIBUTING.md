# Contributing

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pre-commit install
pytest
ruff check .
ruff format --check .
mypy
bandit -r src
python scripts\generate_docs.py   # after changing rules or models
```

## Adding a rule

1. Create a class in `src/repotruth/rules/` with a `RuleMeta` (stable ID, version, applicability, evidence requirements, remediation).
2. Build findings only through `repotruth.evidence.build_finding`; every finding needs observed evidence.
3. Register it in `rules/registry.py`, add it to a rule group in `config.py` if needed.
4. Add positive **and** negative tests (a case that must not fire) in `tests/unit/test_rules.py`.
5. Run `scripts/generate_docs.py` and commit the regenerated `docs/rule-reference.md`.

## Rules for changes

- No network access, no executing scanned content, no `shell=True`.
- Never print raw repository text without going through the redaction/evidence layer.
- Do not add test results, coverage numbers or badges to docs unless produced by a real run.
- Update `CHANGELOG.md`.
