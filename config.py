from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass(frozen=True)
class Settings:
    max_upload_mb: int
    log_level: str
    host: str
    port: int
    random_seed: int
    scenarios_dir: Path
    sample_logs_dir: Path

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


def load_settings() -> Settings:
    _load_dotenv(PROJECT_ROOT / ".env")
    env = os.environ.get
    return Settings(
        max_upload_mb=int(env("MAX_UPLOAD_MB", "10")), log_level=env("LOG_LEVEL", "INFO").upper(),
        host=env("APP_HOST", "127.0.0.1"), port=int(env("APP_PORT", "8050")), random_seed=int(env("RANDOM_SEED", "42")),
        scenarios_dir=Path(env("SCENARIOS_DIR", str(PROJECT_ROOT / "data" / "scenarios"))),
        sample_logs_dir=Path(env("SAMPLE_LOGS_DIR", str(PROJECT_ROOT / "data" / "sample_logs"))))
