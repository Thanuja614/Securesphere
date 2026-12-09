"""MongoDB telemetry archive adapter for high-volume semi-structured security documents."""

from __future__ import annotations

from typing import Any

from pymongo import MongoClient
from pymongo.errors import PyMongoError

from app.core.config import Settings, get_settings


class MongoTelemetryStore:
    """Safe wrapper over MongoDB collections for raw logs and flow telemetry."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._client: MongoClient[dict[str, Any]] | None = None

    def _get_client(self) -> MongoClient[dict[str, Any]]:
        if self._client is None:
            self._client = MongoClient(
                self._settings.mongodb_uri,
                serverSelectionTimeoutMS=1500,
                connectTimeoutMS=1500,
            )
        return self._client

    def ping(self) -> bool:
        """Return True if MongoDB responds to an admin ping."""
        try:
            self._get_client().admin.command("ping")
            return True
        except PyMongoError:
            return False

    def insert_telemetry(self, collection_name: str, document: dict[str, Any]) -> str | None:
        """Insert a telemetry document and return its stringified ObjectId if reachable."""
        try:
            db = self._get_client()[self._settings.mongodb_db]
            result = db[collection_name].insert_one(document)
            return str(result.inserted_id)
        except PyMongoError:
            return None

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None
