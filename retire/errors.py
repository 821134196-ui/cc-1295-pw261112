"""Exception types for dir-retire."""


class RetireError(Exception):
    """Base class for all tool errors."""


class ManifestError(RetireError):
    """The retirement request manifest is missing or inconsistent."""


class PlanInvalidError(RetireError):
    """A plan is stale or unsafe and execution must not proceed."""

    def __init__(self, message: str, report: dict | None = None):
        super().__init__(message)
        self.report = report or {}


class WriteFaultError(RetireError):
    """The underlying write layer could not make durable progress."""


class VerificationError(RetireError):
    """A credential or read-back verification failed."""
