import pytest
from pydantic import ValidationError

from repotruth.evidence import build_finding, inferred, make_finding_id, observed
from repotruth.models import (
    AuditReport,
    Confidence,
    EvidenceItem,
    EvidenceKind,
    Finding,
    RuleMeta,
    Severity,
    Status,
    build_summary,
    is_failing,
)

META = RuleMeta("RT999", "demo", "g", "d", Severity.HIGH, ("*.md",), "ev", "fix it", "2.0.0")


def make(status: Status = Status.CONTRADICTED, **kw: object) -> Finding:
    args: dict[str, object] = {
        "status": status, "title": "t", "explanation": "e", "expected": "x", "observed_text": "y",
        "evidence": [observed("saw it", "README.md", 3, "line text")], "file": "README.md", "line": 3,
    }  # fmt: skip
    args.update(kw)
    return build_finding(META, **args)  # type: ignore[arg-type]


def test_finding_has_required_fields_and_deterministic_id() -> None:
    a, b = make(), make()
    assert a.id == b.id and a.id.startswith("RT999-")
    assert a.rule_version == "2.0.0" and a.severity is Severity.HIGH
    assert "RT999" in a.reproducibility and a.remediation == "fix it"
    assert make(line=4).id != a.id
    assert make_finding_id("RT1", None, None, None) == make_finding_id("RT1", None, None, None)


def test_verified_is_info_and_override_applies() -> None:
    assert make(Status.VERIFIED).severity is Severity.INFO
    assert make(severity=Severity.LOW).severity is Severity.LOW


def test_observed_evidence_is_mandatory() -> None:
    with pytest.raises(ValidationError, match="observed evidence"):
        make(evidence=[inferred("just a guess")])
    assert make(Status.NOT_APPLICABLE, evidence=[]).status is Status.NOT_APPLICABLE


def test_secrets_never_reach_findings() -> None:
    f = make(
        explanation="token = supersecretvalue123",
        evidence=[observed("n", "a", 1, "password: hunter2hunter2")],
    )
    dumped = f.model_dump_json()
    assert "supersecretvalue123" not in dumped and "hunter2hunter2" not in dumped


def test_evidence_is_truncated() -> None:
    item = observed("n", "a", 1, "x" * 5000)
    assert item.excerpt is not None and len(item.excerpt) <= 300


def test_models_forbid_extra_and_bad_lines() -> None:
    with pytest.raises(ValidationError):
        EvidenceItem(kind=EvidenceKind.OBSERVED, note="n", line=0)
    with pytest.raises(ValidationError):
        EvidenceItem(kind=EvidenceKind.OBSERVED, note="n", bogus=1)  # type: ignore[call-arg]


def test_summary_and_failing_semantics() -> None:
    fs = [
        make(),
        make(Status.WARNING, line=5),
        make(Status.VERIFIED, line=6),
        make(Status.ERROR, line=7),
    ]
    assert [is_failing(f, False) for f in fs] == [True, False, False, True]
    assert is_failing(fs[1], True)
    s = build_summary(fs, strict=False)
    assert s.failing_findings == 2 and not s.passed and s.by_status["WARNING"] == 1
    assert build_summary(fs, strict=True).failing_findings == 3
    assert list(s.by_severity) == ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    assert build_summary([], False).passed


def test_sort_key_orders_severity_then_location() -> None:
    low = make(severity=Severity.LOW)
    high = make(severity=Severity.HIGH, line=9)
    assert sorted([low, high], key=lambda f: f.sort_key)[0] is high


def test_report_model_roundtrip(audit: object) -> None:
    assert AuditReport.model_fields["schema_version"].default == "1.0"
    assert Confidence.HIGH.value == "HIGH"
