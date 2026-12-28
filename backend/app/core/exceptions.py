"""Domain-specific exception types mapped to clean HTTP error responses."""

from __future__ import annotations


class AppError(Exception):
    """Base application error carrying an HTTP status code and safe message."""

    status_code: int = 500
    error_code: str = "internal_error"

    def __init__(self, message: str, *, status_code: int | None = None, error_code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code
        if error_code is not None:
            self.error_code = error_code


class ResourceNotFoundError(AppError):
    """Raised when a requested case or evidence record does not exist."""

    status_code = 404
    error_code = "not_found"


class ValidationError(AppError):
    """Raised when uploaded file or request content fails domain validation."""

    status_code = 400
    error_code = "validation_error"


class PayloadTooLargeError(AppError):
    """Raised when an uploaded evidence file exceeds the configured limit."""

    status_code = 413
    error_code = "payload_too_large"


class UnsupportedFileTypeError(AppError):
    """Raised when an uploaded file uses an unsupported extension or format."""

    status_code = 415
    error_code = "unsupported_file_type"


class ConflictError(AppError):
    """Raised when an operation conflicts with current resource state."""

    status_code = 409
    error_code = "conflict"


class StorageError(AppError):
    """Raised when evidence storage encounters a safe, recoverable failure."""

    status_code = 500
    error_code = "storage_error"
