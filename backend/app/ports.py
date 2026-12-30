"""Provider boundaries for isolated jobs and advisory text."""

from typing import Protocol
from uuid import UUID

from app.scanners.contracts import Result, Tool


class SecurityTool(Protocol):
    """References identify authorized, isolated jobs and their stored evidence."""

    tool: Tool

    def collect(self, *, job_ref: UUID) -> Result:
        """Return sanitized observations with explicit coverage and outcome."""
        ...


class IntelligenceProvider(Protocol):
    def summarize(self, *, redacted_context: str) -> str:
        """Return advisory text for review."""
        ...
