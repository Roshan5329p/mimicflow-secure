"""Pytest fixtures providing an isolated SQLite DB and FastAPI TestClient."""

from __future__ import annotations

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app import config, storage
from app.main import app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "test_mimicflow.db"
    monkeypatch.setattr(config.settings, "database_path", db_file)
    storage.init_db()
    with TestClient(app) as test_client:
        yield test_client
