from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path


def iter_tail_lines(path: Path, max_bytes: int = 8 * 1024 * 1024) -> tuple[Iterator[str], bool]:
    """Liest nur die letzten `max_bytes` einer Logdatei und verwirft eine angeschnittene Startzeile."""
    file_size = path.stat().st_size
    truncated = file_size > max_bytes

    def _generator() -> Iterator[str]:
        with path.open("rb") as f:
            if truncated:
                f.seek(file_size - max_bytes)
                # Erste (wahrscheinlich mitten in der Zeile angeschnittene) Zeile überspringen
                f.readline()
            for raw_line in f:
                yield raw_line.decode("utf-8", errors="replace")

    return _generator(), truncated
