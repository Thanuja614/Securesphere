"""Shared tenant-aware repository helpers with pagination and filtering."""

from __future__ import annotations

import math
import uuid
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.core.exceptions import NotFoundError


def paginate_query[ModelT](
    db: Session,
    stmt: Select[tuple[ModelT]],
    *,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[ModelT], int, int]:
    """Execute a SQLAlchemy select statement with total count and pagination metadata."""
    safe_page = max(page, 1)
    safe_size = min(max(page_size, 1), 200)
    count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
    total = int(db.scalar(count_stmt) or 0)
    total_pages = math.ceil(total / safe_size) if total > 0 else 0
    rows = list(
        db.scalars(stmt.offset((safe_page - 1) * safe_size).limit(safe_size)).all()
    )
    return rows, total, total_pages


class TenantRepository[ModelT]:
    """Reusable CRUD/query base enforcing `organization_id` tenant scoping."""

    def __init__(self, model: type[ModelT], resource_name: str) -> None:
        self.model = model
        self.resource_name = resource_name

    def base_query(self, organization_id: uuid.UUID) -> Select[tuple[ModelT]]:
        stmt = select(self.model).where(self.model.organization_id == organization_id)  # type: ignore[attr-defined]
        if hasattr(self.model, "is_deleted"):
            stmt = stmt.where(self.model.is_deleted.is_(False))  # type: ignore[attr-defined]
        return stmt

    def get_or_404(self, db: Session, organization_id: uuid.UUID, record_id: uuid.UUID) -> ModelT:
        stmt = self.base_query(organization_id).where(self.model.id == record_id)  # type: ignore[attr-defined]
        obj = db.scalar(stmt)
        if obj is None:
            raise NotFoundError(
                f"{self.resource_name} was not found.",
                details={"id": str(record_id)},
            )
        return obj

    def list_paginated(
        self,
        db: Session,
        organization_id: uuid.UUID,
        *,
        page: int = 1,
        page_size: int = 25,
        extra_filters: list[Any] | None = None,
        order_by: Any | None = None,
    ) -> tuple[list[ModelT], int, int]:
        stmt = self.base_query(organization_id)
        for condition in extra_filters or []:
            stmt = stmt.where(condition)
        if order_by is not None:
            stmt = stmt.order_by(order_by)
        elif hasattr(self.model, "created_at"):
            stmt = stmt.order_by(self.model.created_at.desc())  # type: ignore[attr-defined]
        return paginate_query(db, stmt, page=page, page_size=page_size)
