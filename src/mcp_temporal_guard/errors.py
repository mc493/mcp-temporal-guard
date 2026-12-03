"""Exception types for mcp-temporal-guard."""

from __future__ import annotations


class TemporalGuardError(ValueError):
    """Raised when inbound tool calls or policies violate security invariants."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message
