# Rule reference

Generated from the rule metadata by `scripts/generate_docs.py`; do not edit by hand.

Every rule has a stable ID and a version. Findings are `VERIFIED`, `CONTRADICTED`,
`UNVERIFIABLE`, `WARNING`, `ERROR` or `NOT_APPLICABLE` (see `output-schema.md`).
Disable a rule with `[rules] disable = ["RT015"]`, its group flag, or `[rules.RT015] enabled = false`.

## RT001 — broken-internal-link

- **Version:** 1.0.0
- **Default severity:** MEDIUM
- **Config group:** `broken_internal_links`
- **Applies to:** `*.md`, `*.markdown`

Relative Markdown links, images and in-page anchors must point at files, directories or headings that exist in the repository.

**Evidence requirements:** The documentation line containing the link and the repository paths that were looked up.

**Remediation:** Fix the link target, restore the missing file, or remove the stale link.

## RT002 — missing-referenced-path

- **Version:** 1.0.0
- **Default severity:** MEDIUM
- **Config group:** `missing_referenced_files`
- **Applies to:** `*.md`, `*.markdown`

Files and directories named in inline code in the documentation should exist in the repository.

**Evidence requirements:** The documentation line and every candidate repository path that was looked up.

**Remediation:** Update the documentation to the correct path, add the missing file, or add the reference to rules.RT002.ignore_subjects if it is intentionally generated.

## RT003 — python-version-claim

- **Version:** 1.0.0
- **Default severity:** MEDIUM
- **Config group:** `python_version_consistency`
- **Applies to:** `*.md`, `pyproject.toml`, `setup.cfg`, `setup.py`

A minimum Python version stated in the documentation must match the requires-python / python_requires declared by the project.

**Evidence requirements:** The documentation line and the manifest line declaring the constraint.

**Remediation:** Align the documented minimum Python version with the declared constraint.

## RT004 — install-command-target

- **Version:** 1.0.0
- **Default severity:** HIGH
- **Config group:** `dependency_consistency`
- **Applies to:** `*.md`, `requirements*.txt`, `pyproject.toml`, `setup.cfg`, `setup.py`

Documented 'pip install -r FILE', 'pip install .' and 'pip install .[extra]' commands must refer to requirement files, installable directories and extras that exist.

**Evidence requirements:** The documented command line and the repository paths or manifest entries checked.

**Remediation:** Correct the documented command, or add the missing requirements file, packaging metadata or optional-dependency group.

## RT005 — invalid-requirement

- **Version:** 1.0.0
- **Default severity:** HIGH
- **Config group:** `dependency_consistency`
- **Applies to:** `requirements*.txt`, `pyproject.toml`, `setup.cfg`, `setup.py`

Every declared requirement must be a valid PEP 508 requirement string.

**Evidence requirements:** The manifest line holding the invalid declaration.

**Remediation:** Correct the requirement string to valid PEP 508 syntax.

## RT006 — missing-dependency-manifest

- **Version:** 1.0.0
- **Default severity:** MEDIUM
- **Config group:** `dependency_consistency`
- **Applies to:** `*.py`, `requirements*.txt`, `pyproject.toml`, `setup.cfg`, `setup.py`

A repository containing Python sources should declare its dependencies in requirements.txt, pyproject.toml, setup.cfg or setup.py.

**Evidence requirements:** A Python source file and the list of manifest names searched for.

**Remediation:** Add a pyproject.toml (preferred) or requirements.txt declaring dependencies.

## RT007 — unavailable-local-dependency

- **Version:** 1.0.0
- **Default severity:** HIGH
- **Config group:** `dependency_consistency`
- **Applies to:** `requirements*.txt`, `pyproject.toml`

Local dependency references ('-r other.txt', '-e ./pkg', relative file: URLs, uv path sources) must point at paths that exist.

**Evidence requirements:** The manifest line and the repository paths that were looked up.

**Remediation:** Fix or restore the referenced path, or remove the stale dependency entry.

## RT008 — unanalyzable-file

- **Version:** 1.0.0
- **Default severity:** HIGH
- **Config group:** `configuration_consistency`
- **Applies to:** `*.toml`, `*.yaml`, `*.yml`, `*.json`, `*.ini`, `*.cfg`, `*.md`, `setup.py`

Configuration, manifest and documentation files must be readable, within the size limit and syntactically valid (TOML, YAML, JSON, INI, requirements, setup.py).

**Evidence requirements:** The file path and, when known, the line of the syntax error.

**Remediation:** Fix the syntax error, raise audit.max_file_size_mb, or exclude the file.

## RT009 — documented-config-key

- **Version:** 1.0.0
- **Default severity:** LOW
- **Config group:** `configuration_consistency`
- **Applies to:** `*.md`, `*.toml`, `*.yaml`, `*.yml`, `*.json`, `*.ini`, `*.cfg`

Keys and tables shown in a documentation configuration snippet that names a repository config file should exist in that file.

**Evidence requirements:** The documentation snippet and the config file that was compared.

**Remediation:** Update the snippet or add the missing keys. Ignore the finding if the snippet shows how users should configure their own project.

## RT010 — test-command-consistency

- **Version:** 1.0.0
- **Default severity:** MEDIUM
- **Config group:** `command_consistency`
- **Applies to:** `*.md`, `tox.ini`, `noxfile.py`, `Makefile`, `pyproject.toml`

Documented test commands (pytest paths, tox, nox, make targets) must be backed by files and configuration that exist.

**Evidence requirements:** The documented command and the configuration file inspected.

**Remediation:** Add the missing configuration or correct the documented test command.

## RT011 — cli-command-consistency

- **Version:** 1.0.0
- **Default severity:** MEDIUM
- **Config group:** `command_consistency`
- **Applies to:** `*.md`, `pyproject.toml`, `setup.cfg`, `setup.py`

A documented command named after the project must be declared as a console script; 'python -m <package>' and 'python script.py' targets must exist.

**Evidence requirements:** The documented command and the entry-point declarations inspected.

**Remediation:** Declare the console script, add the module/script, or fix the documentation.

## RT012 — documented-version-pin

- **Version:** 1.0.0
- **Default severity:** HIGH
- **Config group:** `dependency_consistency`
- **Applies to:** `*.md`, `requirements*.txt`, `pyproject.toml`, `setup.cfg`, `setup.py`

Package versions pinned in documented 'pip install' commands must agree with the declared dependency constraints and with each other.

**Evidence requirements:** The documented command and the manifest declaration compared with it.

**Remediation:** Update the documented version or the declared constraint so they agree.

## RT013 — manifest-constraint-conflict

- **Version:** 1.0.0
- **Default severity:** HIGH
- **Config group:** `dependency_consistency`
- **Applies to:** `requirements*.txt`, `pyproject.toml`, `setup.cfg`, `setup.py`

Version constraints for the same package, and Python-version constraints, must not contradict each other across manifests or classifiers.

**Evidence requirements:** Both conflicting manifest lines.

**Remediation:** Make the constraints agree, ideally by declaring each dependency once.

## RT014 — project-metadata-reference

- **Version:** 1.0.0
- **Default severity:** HIGH
- **Config group:** `project_metadata_consistency`
- **Applies to:** `pyproject.toml`, `setup.cfg`, `setup.py`, `README*`

Files and modules referenced by packaging metadata (readme, license files, console-script targets, long_description) must exist; a repository should have a README.

**Evidence requirements:** The metadata line naming the file or module and the paths searched.

**Remediation:** Add the missing file or module, or correct the metadata reference.

## RT015 — obsolete-documentation-reference

- **Version:** 1.0.0
- **Default severity:** LOW
- **Config group:** `obsolete_references`
- **Applies to:** `*.md`

Documentation should not instruct users to run deprecated commands such as 'python setup.py install', 'easy_install' or Python 2 tooling.

**Evidence requirements:** The documented command line.

**Remediation:** Replace the command with its modern equivalent (pip, build, pytest).

## RTV001 — documented-command-execution

- **Version:** 1.0.0
- **Default severity:** MEDIUM
- **Config group:** `command_consistency` (opt-in, never run by `audit`)
- **Applies to:** `*.md`

Runs documented commands that pass the safety policy inside a temporary copy of the repository and reports whether they succeed. Opt-in only; never part of 'audit'.

**Evidence requirements:** The documented command line plus the captured, redacted process output.

**Remediation:** Fix the documented command or the environment it needs.
