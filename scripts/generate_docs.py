"""Regenerate docs/rule-reference.md and the JSON schema from the code (run from repo root)."""

import json
from pathlib import Path

from repotruth.reporters import report_json_schema
from repotruth.rules import all_rules
from repotruth.verification import VERIFICATION_RULE

ROOT = Path(__file__).resolve().parents[1]


def rule_reference() -> str:
    lines = [
        "# Rule reference",
        "",
        "Generated from the rule metadata by `scripts/generate_docs.py`; do not edit by hand.",
        "",
        "Every rule has a stable ID and a version. Findings are `VERIFIED`, `CONTRADICTED`,",
        "`UNVERIFIABLE`, `WARNING`, `ERROR` or `NOT_APPLICABLE` (see `output-schema.md`).",
        'Disable a rule with `[rules] disable = ["RT015"]`, its group flag, or `[rules.RT015] enabled = false`.',
        "",
    ]
    for meta in [r.meta for r in all_rules()] + [VERIFICATION_RULE]:
        lines += [
            f"## {meta.id} — {meta.name}",
            "",
            f"- **Version:** {meta.version}",
            f"- **Default severity:** {meta.severity.value}",
            f"- **Config group:** `{meta.group}`"
            + (" (opt-in, never run by `audit`)" if meta.execution == "command" else ""),
            f"- **Applies to:** {', '.join(f'`{a}`' for a in meta.applies_to)}",
            "",
            meta.description,
            "",
            f"**Evidence requirements:** {meta.evidence_requirements}",
            "",
            f"**Remediation:** {meta.remediation}",
            "",
        ]
    return "\n".join(lines)


if __name__ == "__main__":
    (ROOT / "docs" / "rule-reference.md").write_text(
        rule_reference(), encoding="utf-8", newline="\n"
    )
    schema = json.dumps(report_json_schema(), indent=2, sort_keys=True) + "\n"
    (ROOT / "src/repotruth/schemas/report-1.0.json").write_text(
        schema, encoding="utf-8", newline="\n"
    )
    print("regenerated docs/rule-reference.md and report-1.0.json")
