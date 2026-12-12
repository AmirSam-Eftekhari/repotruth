"""Optional AI integration: provider interface and configuration wiring.

No concrete network provider is implemented in this release. Selecting one in
the configuration raises :class:`ProviderUnavailableError` rather than
pretending to work.
"""

from repotruth.config import AiConfig
from repotruth.exceptions import ProviderUnavailableError
from repotruth.integrations.ai.base import AI_LABEL, AIProvider, annotate_report

IMPLEMENTED_PROVIDERS: frozenset[str] = frozenset()


def get_provider(config: AiConfig) -> AIProvider | None:
    """Return the configured provider, or ``None`` when AI is disabled."""
    if not config.enabled or config.provider == "none":
        return None
    raise ProviderUnavailableError(
        f"AI provider '{config.provider}' is configured but not implemented in this release. "
        "Set ai.enabled = false, or implement repotruth.integrations.ai.AIProvider."
    )


__all__ = ["AI_LABEL", "IMPLEMENTED_PROVIDERS", "AIProvider", "annotate_report", "get_provider"]
