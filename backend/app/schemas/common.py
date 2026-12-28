"""Shared schema helpers and error response models."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class ApiSchema(BaseModel):
    """Base Pydantic schema configured for ORM attribute loading."""

    model_config = ConfigDict(from_attributes=True, str_strip_whitespace=True)


class ErrorResponse(BaseModel):
    """Standard structured error response returned by backend handlers."""

    error_code: str
    message: str
    details: dict | list | None = None
