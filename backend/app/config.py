"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(WORKSPACE_ROOT / ".env")


class Settings:
    def __init__(self) -> None:
        self.gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
        self.gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"
        self.max_video_mb: int = int(os.getenv("MAX_VIDEO_MB", "50"))
        self.max_csv_mb: int = int(os.getenv("MAX_CSV_MB", "5"))
        self.max_csv_rows: int = int(os.getenv("MAX_CSV_ROWS", "5000"))

        db_raw = os.getenv("DATABASE_PATH", "backend/data/mimicflow.db").strip()
        db_path = Path(db_raw)
        if not db_path.is_absolute():
            db_path = WORKSPACE_ROOT / db_path
        self.database_path: Path = db_path
        self.demo_data_dir: Path = WORKSPACE_ROOT / "demo_data"

        cors_raw = os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173",
        )
        self.cors_origins: list[str] = [o.strip() for o in cors_raw.split(",") if o.strip()]

    @property
    def gemini_configured(self) -> bool:
        return bool(self.gemini_api_key)


settings = Settings()
