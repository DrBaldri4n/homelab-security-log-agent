from __future__ import annotations

from datetime import datetime
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b"
    ollama_timeout_s: float = 90.0
    log_source_dir: Path = Path("./data/sample_logs")
    wazuh_log_path: Path | None = None
    npm_log_path: Path | None = None
    log_tail_max_bytes: int = 8 * 1024 * 1024  # 8 MiB Tail-Limit für Live-Logs
    audit_log_path: Path = Path("./audit/agent_audit.jsonl")
    reference_now_iso: str | None = None

    def get_wazuh_log_path(self) -> Path:
        return self.wazuh_log_path or (self.log_source_dir / "wazuh_alerts.json")

    def get_npm_log_path(self) -> Path:
        return self.npm_log_path or (self.log_source_dir / "npm_access.log")

    def get_reference_now(self) -> datetime | None:
        if not self.reference_now_iso:
            return None
        return datetime.fromisoformat(self.reference_now_iso)


settings = Settings()
