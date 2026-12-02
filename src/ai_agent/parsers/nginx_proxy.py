from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
from typing import Any

from ai_agent.parsers.reader import iter_tail_lines

NPM_LINE_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\]\s+\S+\s+(?P<status>\d{3})\s+\d{3}\s+-\s+"
    r"(?P<method>[A-Z]+)\s+\S+\s+(?P<host>\S+)\s+\"(?P<path>[^\"]*)\"\s+"
    r"\[Client\s+(?P<ip>[^\]]+)\].*?\"(?P<ua>[^\"]*)\"\s+\"[^\"]*\"$"
)
IGNORED_NPM_LOGS = {"letsencrypt-requests_access.log", "fallback_stream_access.log"}


def _sanitize_text(value: str, max_len: int = 60) -> str:
    cleaned = re.sub(r"[\r\n\t\x00-\x1f\x7f]", " ", value).strip()
    return cleaned[:max_len]


def resolve_npm_log_files(log_path: Path) -> list[Path]:
    """Unterstützt sowohl eine einzelne npm_access.log als auch einen NPM-Log-Ordner mit proxy-host-*_access.log."""
    if not log_path.exists():
        return []
    if log_path.is_file():
        return [log_path]
    if log_path.is_dir():
        return sorted(
            p for p in log_path.glob("*access.log")
            if p.is_file() and p.name not in IGNORED_NPM_LOGS
        )
    return []


def parse_npm_logs(
    log_path: Path,
    minutes: int = 1440,
    status_filter: int = 0,
    client_ip: str = "",
    top_n: int = 5,
    max_bytes: int = 8 * 1024 * 1024,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Aggregiert das Tail von Nginx-Proxy-Manager-Zugriffslogs sicher ohne rohe Log-Dumps."""
    log_files = resolve_npm_log_files(log_path)
    if not log_files:
        return {"error": f"NPM-Logdatei nicht gefunden: {log_path.name}", "total_requests": 0}

    ref_now = now or datetime.now(timezone.utc)
    cutoff = ref_now - timedelta(minutes=minutes)
    target_ip = client_ip.strip()

    total_requests = 0
    unparsed_lines = 0
    any_truncated = False
    status_counter: Counter[str] = Counter()
    ip_counter: Counter[str] = Counter()
    host_counter: Counter[str] = Counter()
    path_counter: Counter[str] = Counter()
    ua_counter: Counter[str] = Counter()
    timestamps: list[datetime] = []
    events: list[tuple[datetime, str]] = []

    per_file_budget = max(64 * 1024, max_bytes // len(log_files))
    for file_path in log_files:
        lines, truncated = iter_tail_lines(file_path, max_bytes=per_file_budget)
        any_truncated = any_truncated or truncated
        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue
            m = NPM_LINE_RE.match(line)
            if not m:
                unparsed_lines += 1
                continue

            try:
                dt = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
            except ValueError:
                unparsed_lines += 1
                continue

            if dt < cutoff:
                continue

            ip_val = _sanitize_text(m.group("ip"), 45)
            if target_ip and ip_val != target_ip:
                continue

            status = int(m.group("status"))
            if status_filter != 0 and status != status_filter:
                continue

            total_requests += 1
            timestamps.append(dt)
            status_counter[str(status)] += 1
            ip_counter[ip_val] += 1
            host_val = _sanitize_text(m.group("host"), 40)
            path_val = _sanitize_text(m.group("path"), 40)
            ua_val = _sanitize_text(m.group("ua"), 30)
            host_counter[host_val] += 1
            path_counter[path_val] += 1
            ua_counter[ua_val] += 1
            events.append((dt, f"NPM {status} {host_val}{path_val} ({ua_val})"))

    return {
        "minutes": minutes,
        "status_filter": status_filter if status_filter != 0 else None,
        "client_ip_filter": target_ip or None,
        "total_requests": total_requests,
        "first_seen_utc": min(timestamps).isoformat() if timestamps else None,
        "last_seen_utc": max(timestamps).isoformat() if timestamps else None,
        "status_codes": dict(status_counter.most_common(top_n)),
        "top_client_ips": dict(ip_counter.most_common(top_n)),
        "top_hosts": dict(host_counter.most_common(top_n)),
        "top_paths": dict(path_counter.most_common(top_n)),
        "top_user_agents": dict(ua_counter.most_common(top_n)),
        "unparsed_lines": unparsed_lines,
        "tail_truncated": any_truncated,
        "timeline_events": [(dt.isoformat(), label) for dt, label in sorted(events, key=lambda x: x[0])],
    }
