"""Finding and evidence models: the core output unit of RepoTruth."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Status(StrEnum):
    """Outcome of checking a claim or inspecting a file."""

    VERIFIED = "VERIFIED"
    CONTRADICTED = "CONTRADICTED"
    UNVERIFIABLE = "UNVERIFIABLE"
    WARNING = "WARNING"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Severity(StrEnum):
    """How much a finding matters when it is not VERIFIED."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

STATUS_ORDER: dict[Status, int] = {
    Status.ERROR: 0,
    Status.CONTRADICTED: 1,
    Status.WARNING: 2,
    Status.UNVERIFIABLE: 3,
    Status.VERIFIED: 4,
    Status.NOT_APPLICABLE: 5,
}


class Confidence(StrEnum):
    """How sure RepoTruth is that the finding is a real problem."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class EvidenceKind(StrEnum):
    """Observed facts come from repository bytes; inferred ones are interpretations."""

    OBSERVED = "observed"
    INFERRED = "inferred"


class EvidenceItem(BaseModel):
    """One traceable piece of evidence."""

    model_config = ConfigDict(extra="forbid")

    kind: EvidenceKind
    note: str = Field(min_length=1, description="What this evidence shows.")
    file: str | None = Field(default=None, description="Repository-relative POSIX path.")
    line: int | None = Field(default=None, ge=1)
    excerpt: str | None = Field(default=None, max_length=1000)


class AIAnnotation(BaseModel):
    """Optional AI-assisted commentary. Never alters deterministic fields."""

    model_config = ConfigDict(extra="forbid")

    label: str = "AI-assisted"
    provider: str
    model: str | None = None
    text: str


class Finding(BaseModel):
    """A single explainable audit result."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="Deterministic identifier, stable across runs.")
    rule_id: str
    rule_version: str
    severity: Severity
    status: Status
    title: str
    explanation: str
    file: str | None = None
    line: int | None = Field(default=None, ge=1)
    subject: str | None = Field(
        default=None, description="The thing being checked (path, package, command)."
    )
    expected: str
    observed: str
    evidence: list[EvidenceItem]
    remediation: str | None = None
    confidence: Confidence
    reproducibility: str
    ai_notes: list[AIAnnotation] = Field(default_factory=list)

    @model_validator(mode="after")
    def _require_observed_evidence(self) -> "Finding":
        if self.status is Status.NOT_APPLICABLE:
            return self
        if not any(item.kind is EvidenceKind.OBSERVED for item in self.evidence):
            raise ValueError(
                f"finding {self.id} has status {self.status.value} but no observed evidence"
            )
        return self

    @property
    def sort_key(self) -> tuple[int, int, str, int, str, str]:
        """Deterministic ordering: severity desc, status, file, line, rule, id."""
        return (
            -self.severity.rank,
            STATUS_ORDER[self.status],
            self.file or "",
            self.line or 0,
            self.rule_id,
            self.id,
        )
