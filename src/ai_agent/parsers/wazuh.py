from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any

from ai_agent.parsers.reader import iter_tail_lines


def parse_wazuh_alerts(
    log_path: Path,
    min_level: int = 5,
    minutes: int = 1440,
    keyword: str = "",
    top_n: int = 5,
    max_bytes: int = 8 * 1024 * 1024,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Liest das Tail von Wazuh alerts.json und aggregiert Treffer nach Level, Minuten-Zeitraum & Keyword."""
    if not log_path.exists():
        return {"error": f"Wazuh-Logdatei nicht gefunden: {log_path.name}", "total_matches": 0}

    ref_now = now or datetime.now(timezone.utc)
    cutoff = ref_now - timedelta(minutes=minutes)
    kw = keyword.strip().lower()

    total_matches = 0
    malformed_lines = 0
    rules_counter: Counter[str] = Counter()
    mitre_counter: Counter[str] = Counter()
    srcip_counter: Counter[str] = Counter()
    highest_level = 0
    timestamps: list[datetime] = []
    events: list[tuple[datetime, str]] = []

    lines, truncated = iter_tail_lines(log_path, max_bytes=max_bytes)
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            malformed_lines += 1
            continue

        ts_raw = entry.get("timestamp")
        if not isinstance(ts_raw, str):
            malformed_lines += 1
            continue
        try:
            dt = datetime.fromisoformat(ts_raw).astimezone(timezone.utc)
        except ValueError:
            malformed_lines += 1
            continue

        if dt < cutoff:
            continue

        rule = entry.get("rule") or {}
        level = int(rule.get("level", 0))
        if level < min_level:
            continue

        desc = str(rule.get("description", "no description"))
        groups = [str(g) for g in (rule.get("groups") or [])]
        mitre = rule.get("mitre") or {}
        ids = [str(x) for x in (mitre.get("id") or [])]
        techs = [str(x) for x in (mitre.get("technique") or [])]
        tactics = [str(x) for x in (mitre.get("tactic") or [])]
        data = entry.get("data") or {}
        srcip = str(data.get("srcip") or entry.get("srcip") or "")

        if kw:
            mitre_blob = " ".join(ids + techs + tactics)
            haystack = f"{desc} {' '.join(groups)} {mitre_blob} {srcip} {json.dumps(data)}".lower()
            if kw not in haystack:
                continue

        total_matches += 1
        highest_level = max(highest_level, level)
        timestamps.append(dt)

        rule_id = str(rule.get("id", "unknown"))
        rules_counter[f"Level {level} | Rule {rule_id}: {desc[:100]}"] += 1

        for idx, m_id in enumerate(ids):
            t_name = techs[idx] if idx < len(techs) else ""
            label = f"{m_id} ({t_name})" if t_name else m_id
            mitre_counter[label] += 1

        if srcip:
            srcip_counter[srcip[:45]] += 1

        mitre_tag = f" [{'/'.join(ids)}]" if ids else ""
        events.append((dt, f"Wazuh L{level}{mitre_tag}: {desc[:70]}"))

    return {
        "minutes": minutes,
        "min_level": min_level,
        "keyword": kw or None,
        "total_matches": total_matches,
        "highest_level": highest_level,
        "first_seen_utc": min(timestamps).isoformat() if timestamps else None,
        "last_seen_utc": max(timestamps).isoformat() if timestamps else None,
        "top_rules": dict(rules_counter.most_common(top_n)),
        "mitre_techniques": dict(mitre_counter.most_common(top_n)),
        "top_source_ips": dict(srcip_counter.most_common(top_n)),
        "malformed_lines": malformed_lines,
        "tail_truncated": truncated,
        "timeline_events": [(dt.isoformat(), label) for dt, label in sorted(events, key=lambda x: x[0])],
    }
