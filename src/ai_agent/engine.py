from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import ipaddress
import json
from pathlib import Path
import re
from typing import Any

from ai_agent.parsers.nginx_proxy import NPM_LINE_RE, _sanitize_text, resolve_npm_log_files
from ai_agent.parsers.reader import iter_tail_lines

DEFAULT_PLAYBOOKS_PATH = Path(__file__).resolve().parents[2] / "data" / "playbooks.json"

SENSITIVE_PATH_PREFIXES = (
    "/.env",
    "/.git",
    "/wp-login",
    "/wp-admin",
    "/actuator",
    "/admin",
    "/phpmyadmin",
)
SCANNER_UA_MARKERS = ("zgrab", "nuclei", "sqlmap", "nikto", "masscan", "nmap", "gobuster", "ffuf")
SAFE_HOST_RE = re.compile(r"[^a-zA-Z0-9._:-]")
PRIORITY_RANK = {"P1": 1, "P2": 2, "P3": 3}


@dataclass
class NormalizedEvent:
    timestamp: datetime
    source: str  # "wazuh" | "npm"
    category: str  # "malware" | "persistence" | "integrity" | "credential_access" | "reconnaissance" | "other"
    severity: int  # 0..15
    src_ip: str
    target_service: str
    mitre_ids: list[str] = field(default_factory=list)
    mitre_tactics: list[str] = field(default_factory=list)
    summary: str = ""
    count: int = 1
    high_confidence_recon: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_utc": self.timestamp.strftime("%Y-%m-%d %H:%M UTC"),
            "source": self.source,
            "category": self.category,
            "severity": self.severity,
            "src_ip": self.src_ip or None,
            "target_service": self.target_service,
            "mitre_ids": self.mitre_ids,
            "mitre_tactics": self.mitre_tactics,
            "summary": self.summary,
            "count": self.count,
        }


@dataclass
class RecommendedAction:
    triage_rank: int
    playbook_id: str
    priority: str  # "P1" | "P2" | "P3"
    title: str
    matched_by: str
    context_facts: str
    event_count: int
    max_severity: int
    target_ips: list[str]
    target_services: list[str]
    mitre_ids: list[str]
    mitre_tactics: list[str]
    mitre_mitigations: list[str]
    steps: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "triage_rank": self.triage_rank,
            "playbook_id": self.playbook_id,
            "priority": self.priority,
            "title": self.title,
            "matched_by": self.matched_by,
            "context_facts": self.context_facts,
            "event_count": self.event_count,
            "max_severity": self.max_severity,
            "target_ips": self.target_ips,
            "target_services": self.target_services,
            "mitre_ids": self.mitre_ids,
            "mitre_tactics": self.mitre_tactics,
            "mitre_mitigations": self.mitre_mitigations,
            "steps": self.steps,
        }


@lru_cache(maxsize=4)
def load_playbook_catalog(playbooks_path: str = str(DEFAULT_PLAYBOOKS_PATH)) -> dict[str, Any]:
    path = Path(playbooks_path)
    return json.loads(path.read_text(encoding="utf-8"))


def _validate_ip(raw_ip: str) -> str:
    candidate = raw_ip.strip()
    if not candidate:
        return ""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""


def _sanitize_host(raw_host: str) -> str:
    cleaned = SAFE_HOST_RE.sub("", raw_host.strip())[:45]
    return cleaned or "reverse-proxy"


def _classify_wazuh_category(mitre_ids: list[str], mitre_tactics: list[str], groups: list[str], desc: str) -> str:
    joined_ids = " ".join(mitre_ids).upper()
    joined_tactics = " ".join(mitre_tactics).lower()
    joined_meta = f"{' '.join(groups)} {desc}".lower()

    if "T1204" in joined_ids or "yara" in joined_meta or "malware" in joined_meta:
        return "malware"
    if "T1053" in joined_ids or "cron" in joined_meta or "persistence" in joined_tactics:
        return "persistence"
    if "T1565" in joined_ids or "syscheck" in joined_meta or "integrity checksum" in joined_meta:
        return "integrity"
    if "T1110" in joined_ids or "credential access" in joined_tactics or "brute" in joined_meta or "authentication_failures" in joined_meta:
        return "credential_access"
    if "T1595" in joined_ids or "reconnaissance" in joined_tactics or "400 error codes" in joined_meta:
        return "reconnaissance"
    return "other"


def _infer_wazuh_service(groups: list[str], data: dict[str, Any], desc: str) -> str:
    text = f"{' '.join(groups)} {desc}".lower()
    if "jellyfin" in text:
        return "jellyfin"
    if "sshd" in text or "ssh" in text:
        return "sshd"
    if "cron" in text:
        return "cron"
    if "yara" in text or "quarantine" in str(data.get("file", "")).lower():
        return "upload-quarantine"
    if "web" in text or "accesslog" in text:
        return "reverse-proxy"
    if "syscheck" in text:
        return "filesystem-fim"
    return "host"


def load_normalized_wazuh_events(
    log_path: Path,
    minutes: int = 1440,
    min_level: int = 5,
    ip_filter: str = "",
    max_bytes: int = 8 * 1024 * 1024,
    now: datetime | None = None,
) -> list[NormalizedEvent]:
    if not log_path.exists():
        return []

    ref_now = now or datetime.now(timezone.utc)
    cutoff = ref_now - timedelta(minutes=minutes)
    target_ip = _validate_ip(ip_filter)
    events: list[NormalizedEvent] = []

    lines, _ = iter_tail_lines(log_path, max_bytes=max_bytes)
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue

        ts_raw = entry.get("timestamp")
        if not isinstance(ts_raw, str):
            continue
        try:
            dt = datetime.fromisoformat(ts_raw).astimezone(timezone.utc)
        except ValueError:
            continue
        if dt < cutoff:
            continue

        rule = entry.get("rule") or {}
        level = int(rule.get("level", 0))
        if level < min_level:
            continue

        data = entry.get("data") or {}
        src_ip = _validate_ip(str(data.get("srcip") or entry.get("srcip") or ""))
        if target_ip and src_ip != target_ip:
            continue

        desc = _sanitize_text(str(rule.get("description", "Wazuh alert")), 90)
        groups = [str(g) for g in (rule.get("groups") or [])]
        mitre = rule.get("mitre") or {}
        mitre_ids = [str(m).strip().upper() for m in (mitre.get("id") or []) if str(m).strip()]
        mitre_tactics = [str(t).strip() for t in (mitre.get("tactic") or []) if str(t).strip()]
        category = _classify_wazuh_category(mitre_ids, mitre_tactics, groups, desc)

        events.append(
            NormalizedEvent(
                timestamp=dt,
                source="wazuh",
                category=category,
                severity=level,
                src_ip=src_ip,
                target_service=_infer_wazuh_service(groups, data, desc),
                mitre_ids=mitre_ids,
                mitre_tactics=mitre_tactics,
                summary=desc,
                high_confidence_recon=(category == "reconnaissance"),
            )
        )
    return events


def load_normalized_npm_events(
    log_path: Path,
    minutes: int = 1440,
    ip_filter: str = "",
    only_suspicious: bool = True,
    max_bytes: int = 8 * 1024 * 1024,
    now: datetime | None = None,
) -> list[NormalizedEvent]:
    log_files = resolve_npm_log_files(log_path)
    if not log_files:
        return []

    ref_now = now or datetime.now(timezone.utc)
    cutoff = ref_now - timedelta(minutes=minutes)
    target_ip = _validate_ip(ip_filter)
    events: list[NormalizedEvent] = []

    per_file_budget = max(64 * 1024, max_bytes // len(log_files))
    lines: list[str] = []
    for file_path in log_files:
        file_lines, _ = iter_tail_lines(file_path, max_bytes=per_file_budget)
        lines.extend(file_lines)
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        m = NPM_LINE_RE.match(line)
        if not m:
            continue
        try:
            dt = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        except ValueError:
            continue
        if dt < cutoff:
            continue

        src_ip = _validate_ip(m.group("ip"))
        if target_ip and src_ip != target_ip:
            continue

        status = int(m.group("status"))
        host = _sanitize_host(m.group("host"))
        path = _sanitize_text(m.group("path"), 50)
        ua = _sanitize_text(m.group("ua"), 40)

        low_path = path.lower()
        low_ua = ua.lower()
        is_sensitive_path = any(low_path.startswith(p) for p in SENSITIVE_PATH_PREFIXES)
        is_scanner_ua = any(marker in low_ua for marker in SCANNER_UA_MARKERS)
        is_error = status in (401, 403, 404, 429) or status >= 500

        if only_suspicious and not (is_sensitive_path or is_scanner_ua or is_error):
            continue

        is_recon = is_sensitive_path or is_scanner_ua or status in (403, 404)
        category = "reconnaissance" if is_recon else "other"
        severity = 6 if (is_sensitive_path and is_scanner_ua) else (5 if is_error else 3)

        events.append(
            NormalizedEvent(
                timestamp=dt,
                source="npm",
                category=category,
                severity=severity,
                src_ip=src_ip,
                target_service=host,
                mitre_ids=["T1595.002"] if is_recon else [],
                mitre_tactics=["Reconnaissance"] if is_recon else [],
                summary=f"HTTP {status} {path}",
                high_confidence_recon=(is_sensitive_path or is_scanner_ua),
            )
        )
    return events


def deduplicate_events(events: list[NormalizedEvent], window_minutes: int = 10) -> list[NormalizedEvent]:
    """Fasst gleichartige Events derselben Quelle/IP/Kategorie innerhalb eines Zeitfensters zusammen."""
    if not events:
        return []

    sorted_events = sorted(events, key=lambda e: e.timestamp)
    merged: list[NormalizedEvent] = []
    latest_by_key: dict[tuple[str, str, str, str], NormalizedEvent] = {}
    max_gap = timedelta(minutes=window_minutes)

    for ev in sorted_events:
        key = (ev.source, ev.category, ev.src_ip, ev.target_service)
        prev = latest_by_key.get(key)
        if prev is not None and (ev.timestamp - prev.timestamp) <= max_gap:
            prev.count += ev.count
            prev.severity = max(prev.severity, ev.severity)
            prev.high_confidence_recon = prev.high_confidence_recon or ev.high_confidence_recon
            for mid in ev.mitre_ids:
                if mid not in prev.mitre_ids:
                    prev.mitre_ids.append(mid)
            for tac in ev.mitre_tactics:
                if tac not in prev.mitre_tactics:
                    prev.mitre_tactics.append(tac)
            continue

        item = NormalizedEvent(
            timestamp=ev.timestamp,
            source=ev.source,
            category=ev.category,
            severity=ev.severity,
            src_ip=ev.src_ip,
            target_service=ev.target_service,
            mitre_ids=list(ev.mitre_ids),
            mitre_tactics=list(ev.mitre_tactics),
            summary=ev.summary,
            count=ev.count,
            high_confidence_recon=ev.high_confidence_recon,
        )
        merged.append(item)
        latest_by_key[key] = item
    return merged


def _select_playbook_template(
    ev: NormalizedEvent,
    catalog: dict[str, Any],
) -> tuple[dict[str, Any], str] | None:
    """Wählt deterministisch das passendste Playbook aus Spezial-, Taktik- oder Fallback-Katalog."""
    # Stufe 1: Homelab-Spezialisierungen
    for spec in catalog.get("specialized_playbooks", []):
        cats = {spec["category"], *spec.get("secondary_categories", [])}
        prefixes = tuple(p.upper() for p in spec.get("mitre_prefixes", []))
        id_hit = any(mid.upper().startswith(prefixes) for mid in ev.mitre_ids) if prefixes else False
        cat_hit = ev.category in cats

        if cat_hit or id_hit:
            # Einzelne isolierte 404-Probes ohne Scanner-Indikator nicht sofort als Playbook eskalieren
            if spec["id"] == "PB-SPEC-WEB-RECON" and not (ev.high_confidence_recon or ev.count >= 3):
                return None
            return spec, f"Spezial-Playbook ({spec['id']})"

    # Stufe 2: Vollständige 14-Taktiken-Matrix
    tactic_map: dict[str, dict[str, Any]] = {}
    for tac_pb in catalog.get("tactic_playbooks", []):
        tactic_map[tac_pb["tactic"].strip().lower()] = tac_pb
        tactic_map[tac_pb["tactic_id"].strip().lower()] = tac_pb

    for tac in ev.mitre_tactics:
        matched_tac = tactic_map.get(tac.strip().lower())
        if matched_tac:
            return matched_tac, f"MITRE-Taktik: {matched_tac['tactic']} ({matched_tac['tactic_id']})"

    # Stufe 3: Severity-Fallback für Alerts ohne MITRE-Zuordnung
    if ev.severity < 5:
        return None
    prio = "P1" if ev.severity >= 11 else ("P2" if ev.severity >= 8 else "P3")
    fb = catalog["severity_fallbacks"][prio]
    return fb, f"Severity-Fallback (Level {ev.severity})"


def match_playbooks(
    events: list[NormalizedEvent],
    playbooks_path: Path = DEFAULT_PLAYBOOKS_PATH,
) -> list[RecommendedAction]:
    """Ordnet normalisierten Events deduplizierte, priorisierte Handlungsempfehlungen (P1 -> P2 -> P3) zu."""
    if not events:
        return []

    catalog = load_playbook_catalog(str(playbooks_path))
    buckets: dict[str, dict[str, Any]] = {}

    for ev in events:
        selection = _select_playbook_template(ev, catalog)
        if not selection:
            continue
        template, matched_by = selection
        pb_id = template["id"]

        if pb_id not in buckets:
            buckets[pb_id] = {
                "template": template,
                "matched_by": matched_by,
                "event_count": 0,
                "max_severity": 0,
                "ips": [],
                "services": [],
                "mitre_ids": [],
                "mitre_tactics": [],
            }

        b = buckets[pb_id]
        b["event_count"] += ev.count
        b["max_severity"] = max(b["max_severity"], ev.severity)

        valid_ip = _validate_ip(ev.src_ip)
        if valid_ip and valid_ip not in b["ips"]:
            b["ips"].append(valid_ip)
        if ev.target_service and ev.target_service not in b["services"]:
            b["services"].append(ev.target_service)
        for mid in ev.mitre_ids:
            if mid not in b["mitre_ids"]:
                b["mitre_ids"].append(mid)
        for tac in ev.mitre_tactics:
            if tac not in b["mitre_tactics"]:
                b["mitre_tactics"].append(tac)

    sorted_buckets = sorted(
        buckets.values(),
        key=lambda item: (
            PRIORITY_RANK.get(item["template"]["priority"], 9),
            -item["max_severity"],
            -item["event_count"],
            item["template"]["id"],
        ),
    )

    actions: list[RecommendedAction] = []
    for idx, item in enumerate(sorted_buckets, start=1):
        tpl = item["template"]
        ips_str = ", ".join(item["ips"]) if item["ips"] else "keine externe Quell-IP"
        services_str = ", ".join(item["services"]) if item["services"] else "unbekannt"
        mitre_str = f" | MITRE: {', '.join(item['mitre_ids'])}" if item["mitre_ids"] else ""
        context_facts = (
            f"{item['event_count']} Ereignis(se) | Max. Level {item['max_severity']} | "
            f"Betroffene Dienste: {services_str} | Quell-IPs: {ips_str}{mitre_str}"
        )

        actions.append(
            RecommendedAction(
                triage_rank=idx,
                playbook_id=tpl["id"],
                priority=tpl["priority"],
                title=tpl["title"],
                matched_by=item["matched_by"],
                context_facts=context_facts,
                event_count=item["event_count"],
                max_severity=item["max_severity"],
                target_ips=item["ips"],
                target_services=item["services"],
                mitre_ids=item["mitre_ids"],
                mitre_tactics=item["mitre_tactics"],
                mitre_mitigations=list(tpl.get("mitre_mitigations", [])),
                steps=dict(tpl.get("steps", {})),
            )
        )

    return actions


class SecurityAnalysisEngine:
    """Zentrale deterministische Analyse-Engine für normalisierte Events und priorisierte Playbooks."""

    def __init__(
        self,
        log_dir: Path,
        max_bytes: int = 8 * 1024 * 1024,
        playbooks_path: Path = DEFAULT_PLAYBOOKS_PATH,
        wazuh_log_path: Path | None = None,
        npm_log_path: Path | None = None,
    ) -> None:
        self.log_dir = log_dir
        self.wazuh_log_path = wazuh_log_path or (log_dir / "wazuh_alerts.json")
        self.npm_log_path = npm_log_path or (log_dir / "npm_access.log")
        self.max_bytes = max_bytes
        self.playbooks_path = playbooks_path

    @staticmethod
    def _matches_keyword(ev: NormalizedEvent, kw_lower: str) -> bool:
        haystack = " ".join(
            [
                ev.summary,
                ev.target_service,
                ev.src_ip,
                ev.category,
                " ".join(ev.mitre_ids),
                " ".join(ev.mitre_tactics),
            ]
        ).lower()
        return kw_lower in haystack

    def analyze(
        self,
        minutes: int = 1440,
        min_level: int = 5,
        ip_filter: str = "",
        keyword: str = "",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        wazuh_events = load_normalized_wazuh_events(
            log_path=self.wazuh_log_path,
            minutes=minutes,
            min_level=min_level,
            ip_filter=ip_filter,
            max_bytes=self.max_bytes,
            now=now,
        )
        npm_events = load_normalized_npm_events(
            log_path=self.npm_log_path,
            minutes=minutes,
            ip_filter=ip_filter,
            only_suspicious=True,
            max_bytes=self.max_bytes,
            now=now,
        )

        combined = wazuh_events + npm_events
        kw_lower = keyword.strip().lower()
        if kw_lower:
            combined = [ev for ev in combined if self._matches_keyword(ev, kw_lower)]

        merged = deduplicate_events(combined, window_minutes=10)
        actions = match_playbooks(merged, playbooks_path=self.playbooks_path)

        return {
            "minutes": minutes,
            "ip_filter": _validate_ip(ip_filter) or None,
            "keyword": keyword.strip() or None,
            "raw_event_count": len(combined),
            "normalized_event_count": len(merged),
            "events": [e.to_dict() for e in merged],
            "recommended_actions": [a.to_dict() for a in actions],
        }
