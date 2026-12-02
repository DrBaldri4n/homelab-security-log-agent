import ipaddress
from typing import Any

from ai_agent.config import settings
from ai_agent.engine import SecurityAnalysisEngine
from ai_agent.parsers.nginx_proxy import parse_npm_logs
from ai_agent.parsers.wazuh import parse_wazuh_alerts


def _build_compressed_timeline(raw_events: list[tuple[str, str]], limit: int = 8) -> list[str]:
    """Sortiert Events chronologisch und fasst aufeinanderfolgende Wiederholungen zusammen."""
    sorted_ev = sorted(raw_events, key=lambda item: item[0])
    merged: list[tuple[str, str, int]] = []
    for ts_iso, label in sorted_ev:
        short_ts = ts_iso[:16].replace("T", " ") + " UTC"
        if merged and merged[-1][1] == label:
            prev_ts, prev_lbl, cnt = merged[-1]
            merged[-1] = (prev_ts, prev_lbl, cnt + 1)
        else:
            merged.append((short_ts, label, 1))

    formatted = [
        f"{ts} | {lbl}" + (f" (x{cnt})" if cnt > 1 else "")
        for ts, lbl, cnt in merged
    ]
    if len(formatted) <= limit:
        return formatted
    head = formatted[: limit - 2]
    tail = formatted[-2:]
    return head + [f"... ({len(formatted) - limit} weitere Zwischenschritte) ..."] + tail


def query_wazuh_alerts(
    min_level: int = -1,
    minutes: int = 1440,
    keyword: str = "",
    top_n: int = 5,
) -> dict[str, Any]:
    """Read and aggregate Wazuh SIEM security alerts, rule levels, source IPs, and MITRE ATT&CK techniques.

    Use this tool for Wazuh alerts, attacks, rule levels, any MITRE ATT&CK technique ID (e.g. keyword="T1110", keyword="T1595.002"),
    service searches (e.g. keyword="jellyfin"), or checking which source IPs triggered alerts.
    Do NOT use this tool to inspect a single IP across NPM logs (use investigate_ip instead).

    Args:
        min_level: Minimum Wazuh alert severity level from 0 to 15. Leave -1 unless the user specifies a level ("ab Level 8" -> 8, "höher als Level 8" -> 9).
        minutes: Lookback window in minutes from 1 to 43200. Keep minute values as-is (e.g. "2 Minuten" -> 2); multiply hours by 60 (e.g. "1 Stunde" -> 60, "2 Stunden" -> 120).
        keyword: Optional filter term (e.g. "jellyfin", "yara", "T1204.002"). Leave empty "" unless a specific service/MITRE ID is asked.
        top_n: Maximum number of top rules, MITRE techniques, and source IPs to return (1 to 15).
    """
    safe_kw = str(keyword or "").strip()[:40]
    raw_level = int(min_level)
    if raw_level < 0:
        safe_level = 0 if safe_kw else 5
    else:
        safe_level = max(0, min(raw_level, 15))
    safe_minutes = max(1, min(int(minutes), 43200))
    safe_top_n = max(1, min(int(top_n), 15))
    ref_now = settings.get_reference_now()

    result = parse_wazuh_alerts(
        log_path=settings.get_wazuh_log_path(),
        min_level=safe_level,
        minutes=safe_minutes,
        keyword=safe_kw,
        top_n=safe_top_n,
        max_bytes=settings.log_tail_max_bytes,
        now=ref_now,
    )

    engine = SecurityAnalysisEngine(
        log_dir=settings.log_source_dir,
        max_bytes=settings.log_tail_max_bytes,
        wazuh_log_path=settings.get_wazuh_log_path(),
        npm_log_path=settings.get_npm_log_path(),
    )
    analysis = engine.analyze(
        minutes=safe_minutes,
        min_level=safe_level,
        keyword=safe_kw,
        now=ref_now,
    )
    result["recommended_actions"] = analysis["recommended_actions"]
    return result


def query_npm_logs(
    minutes: int = 1440,
    status_filter: int = 0,
    top_n: int = 5,
) -> dict[str, Any]:
    """Read and aggregate Nginx Proxy Manager (NPM) HTTP/HTTPS reverse-proxy access logs.

    Use this tool for web traffic overview, HTTP status codes (200, 403, 404), requested URL paths,
    or public domains in Nginx Proxy Manager.
    Do NOT use this tool for Wazuh SIEM alerts or single-IP cross-log investigation.

    Args:
        minutes: Lookback window in minutes from 1 to 43200. Keep minute values as-is (e.g. "2 Minuten" -> 2); multiply hours by 60 (e.g. "1 Stunde" -> 60, "2 Stunden" -> 120).
        status_filter: HTTP status code filter (e.g. 200, 403, 404). Use 0 for all status codes.
        top_n: Maximum number of top status codes, client IPs, hosts, and paths to return (1 to 15).
    """
    safe_minutes = max(1, min(int(minutes), 43200))
    safe_status = int(status_filter)
    if safe_status != 0 and not (100 <= safe_status <= 599):
        return {"error": "Ungültiger HTTP-Statuscode (erlaubt: 0 oder 100-599)."}

    safe_top_n = max(1, min(int(top_n), 15))

    return parse_npm_logs(
        log_path=settings.get_npm_log_path(),
        minutes=safe_minutes,
        status_filter=safe_status,
        top_n=safe_top_n,
        max_bytes=settings.log_tail_max_bytes,
        now=settings.get_reference_now(),
    )


def investigate_ip(
    ip: str,
    minutes: int = 1440,
) -> dict[str, Any]:
    """Correlate a single IP address chronologically across BOTH Wazuh SIEM alerts and Nginx Proxy Manager logs.

    Use this tool ONLY when the user asks what a specific IP address did (e.g. "analysiere IP 198.51.100.42").
    Do NOT use this tool if the user asks whether OTHER IPs exist (use query_wazuh_alerts instead).

    Args:
        ip: Valid IPv4 or IPv6 address to investigate across Wazuh and NPM logs.
        minutes: Lookback window in minutes from 1 to 43200 (default: 1440 for 24h).
    """
    try:
        normalized_ip = str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return {"error": f"Ungültige IP-Adresse: {ip}"}

    safe_minutes = max(1, min(int(minutes), 43200))
    ref_now = settings.get_reference_now()

    wazuh_hits = parse_wazuh_alerts(
        log_path=settings.get_wazuh_log_path(),
        min_level=1,
        minutes=safe_minutes,
        keyword=normalized_ip,
        top_n=10,
        max_bytes=settings.log_tail_max_bytes,
        now=ref_now,
    )
    npm_hits = parse_npm_logs(
        log_path=settings.get_npm_log_path(),
        minutes=safe_minutes,
        status_filter=0,
        client_ip=normalized_ip,
        top_n=10,
        max_bytes=settings.log_tail_max_bytes,
        now=ref_now,
    )

    combined_events = list(wazuh_hits.get("timeline_events", [])) + list(npm_hits.get("timeline_events", []))
    timeline = _build_compressed_timeline(combined_events, limit=8)

    engine = SecurityAnalysisEngine(
        log_dir=settings.log_source_dir,
        max_bytes=settings.log_tail_max_bytes,
        wazuh_log_path=settings.get_wazuh_log_path(),
        npm_log_path=settings.get_npm_log_path(),
    )
    analysis = engine.analyze(
        minutes=safe_minutes,
        min_level=1,
        ip_filter=normalized_ip,
        now=ref_now,
    )

    return {
        "ip": normalized_ip,
        "minutes": safe_minutes,
        "chronological_timeline": timeline,
        "wazuh_summary": {
            "total_alerts": wazuh_hits.get("total_matches", 0),
            "highest_level": wazuh_hits.get("highest_level", 0),
            "first_seen_utc": wazuh_hits.get("first_seen_utc"),
            "last_seen_utc": wazuh_hits.get("last_seen_utc"),
            "rules": wazuh_hits.get("top_rules", {}),
            "mitre_techniques": wazuh_hits.get("mitre_techniques", {}),
        },
        "npm_summary": {
            "total_requests": npm_hits.get("total_requests", 0),
            "first_seen_utc": npm_hits.get("first_seen_utc"),
            "last_seen_utc": npm_hits.get("last_seen_utc"),
            "status_codes": npm_hits.get("status_codes", {}),
            "hosts": npm_hits.get("top_hosts", {}),
            "paths": npm_hits.get("top_paths", {}),
            "user_agents": npm_hits.get("top_user_agents", {}),
        },
        "recommended_actions": analysis["recommended_actions"],
    }


AVAILABLE_TOOLS = {
    "query_wazuh_alerts": query_wazuh_alerts,
    "query_npm_logs": query_npm_logs,
    "investigate_ip": investigate_ip,
}
