"""Provider boundaries only. No provider is registered in Phase 1."""

from typing import Protocol


class SecurityTool(Protocol):
    """References identify authorized, isolated jobs and their stored evidence."""

    def collect(self, *, job_ref: str) -> str:
        """Return an evidence reference or raise on failure."""
        ...


class IntelligenceProvider(Protocol):
    def summarize(self, *, redacted_context: str) -> str:
        """Return advisory text for review."""
        ...
