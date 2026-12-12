"""Machine-readable JSON reporter and schema export."""

import json
from typing import Any

from repotruth.models.report import AuditReport


def render_json(report: AuditReport) -> str:
    """Serialise ``report`` as pretty-printed, key-order-stable JSON."""
    return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"


def report_json_schema() -> dict[str, Any]:
    """The JSON Schema of :class:`AuditReport` (schema version 1.0)."""
    schema = AuditReport.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "RepoTruth audit report"
    return schema
