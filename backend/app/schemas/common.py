"""Shared Pydantic response wrappers and pagination contracts."""

from __future__ import annotations

from pydantic import BaseModel, Field


class MessageResponse(BaseModel):
    """Standard acknowledgement payload."""

    message: str


class PaginatedResponse[T](BaseModel):
    """Consistent paginated list envelope across all SecureSphere list endpoints."""

    items: list[T]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    total_pages: int = Field(ge=0)
