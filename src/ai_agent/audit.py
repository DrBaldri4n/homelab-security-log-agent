from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from ai_agent.config import settings


def log_audit_event(event: str, data: dict[str, Any], audit_path: Path | None = None) -> None:
    """Schreibt ein strukturiertes JSONL-Event für Nachvollziehbarkeit und Debugging."""
    target = audit_path or settings.audit_log_path
    target.parent.mkdir(parents=True, exist_ok=True)

    record = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "data": data,
    }
    with target.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
