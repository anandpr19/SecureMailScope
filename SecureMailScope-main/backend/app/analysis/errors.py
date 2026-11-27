"""Analysis-layer error types with stable machine-readable codes."""

from __future__ import annotations


class AnalysisError(Exception):
    code = "analysis_error"

    def __init__(self, message: str, *, detail: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail

    def to_dict(self) -> dict[str, str | None]:
        return {"code": self.code, "message": self.message, "detail": self.detail}


class CaptureValidationError(AnalysisError):
    code = "capture_invalid"


class UnsupportedCaptureError(AnalysisError):
    code = "capture_unsupported"


class TruncatedCaptureError(AnalysisError):
    code = "capture_truncated"


class EncryptedCaptureError(AnalysisError):
    code = "capture_encrypted"


class CaptureTooLargeError(AnalysisError):
    code = "capture_too_large"


class RuleLoadError(AnalysisError):
    code = "ruleset_invalid"
