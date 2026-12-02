from datetime import datetime, timezone
from pathlib import Path
import sys
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from scripts.generate_sample_logs import generate_logs  # noqa: E402
from ai_agent.engine import (  # noqa: E402
    NormalizedEvent,
    SecurityAnalysisEngine,
    load_playbook_catalog,
    match_playbooks,
)

FIXED_NOW = datetime(2026, 11, 29, 2, 0, 0, tzinfo=timezone.utc)

ALL_14_MITRE_TACTICS = [
    ("Reconnaissance", "P3"),
    ("Resource Development", "P3"),
    ("Initial Access", "P2"),
    ("Execution", "P1"),
    ("Persistence", "P1"),
    ("Privilege Escalation", "P1"),
    ("Defense Evasion", "P1"),
    ("Credential Access", "P2"),
    ("Discovery", "P3"),
    ("Lateral Movement", "P1"),
    ("Collection", "P2"),
    ("Command and Control", "P1"),
    ("Exfiltration", "P1"),
    ("Impact", "P1"),
]


def test_engine_normalizes_deduplicates_and_ranks_p1_to_p3(tmp_path: Path) -> None:
    generate_logs(out_dir=tmp_path, ref_now=FIXED_NOW)
    engine = SecurityAnalysisEngine(log_dir=tmp_path)

    result = engine.analyze(minutes=1440, min_level=5, now=FIXED_NOW)
    assert result["raw_event_count"] >= 35
    assert result["normalized_event_count"] < result["raw_event_count"]
    assert any(ev["count"] > 1 for ev in result["events"])

    actions = result["recommended_actions"]
    pb_ids = [a["playbook_id"] for a in actions]
    assert "PB-SPEC-MALWARE" in pb_ids
    assert "PB-SPEC-PERSISTENCE-FIM" in pb_ids
    assert "PB-SPEC-BRUTEFORCE" in pb_ids
    assert "PB-SPEC-WEB-RECON" in pb_ids

    priorities = [a["priority"] for a in actions]
    assert priorities == sorted(priorities, key=lambda p: {"P1": 1, "P2": 2, "P3": 3}[p])
    assert actions[0]["triage_rank"] == 1
    assert actions[0]["priority"] == "P1"


@pytest.mark.parametrize(("tactic_name", "expected_priority"), ALL_14_MITRE_TACTICS)
def test_all_14_mitre_tactics_are_covered(tactic_name: str, expected_priority: str) -> None:
    ev = NormalizedEvent(
        timestamp=FIXED_NOW,
        source="wazuh",
        category="other",
        severity=8,
        src_ip="198.51.100.99",
        target_service="host",
        mitre_ids=["T9999"],
        mitre_tactics=[tactic_name],
        summary=f"Test event for {tactic_name}",
    )
    actions = match_playbooks([ev])
    assert len(actions) == 1
    act = actions[0]
    assert act.priority == expected_priority
    assert act.mitre_mitigations, f"Keine MITRE Mitigation für {tactic_name}"
    assert set(act.steps.keys()) == {"1_verify", "2_contain", "3_harden"}


def test_severity_fallback_for_alerts_without_mitre() -> None:
    catalog = load_playbook_catalog()
    assert set(catalog["severity_fallbacks"].keys()) == {"P1", "P2", "P3"}

    events = [
        NormalizedEvent(
            timestamp=FIXED_NOW,
            source="wazuh",
            category="other",
            severity=12,
            src_ip="203.0.113.50",
            target_service="host",
            summary="Custom high-severity rule without MITRE tag",
        ),
        NormalizedEvent(
            timestamp=FIXED_NOW,
            source="wazuh",
            category="other",
            severity=6,
            src_ip="203.0.113.51",
            target_service="host",
            summary="Custom low-severity rule without MITRE tag",
        ),
    ]
    actions = match_playbooks(events)
    assert [a.playbook_id for a in actions] == ["PB-FALLBACK-P1", "PB-FALLBACK-P3"]


def test_engine_sanitizes_malicious_ip_and_host_strings() -> None:
    poisoned = NormalizedEvent(
        timestamp=FIXED_NOW,
        source="wazuh",
        category="malware",
        severity=12,
        src_ip="198.51.100.42; rm -rf /",
        target_service="upload-quarantine",
        mitre_ids=["T1204.002"],
        summary="YARA match",
    )
    actions = match_playbooks([poisoned])
    assert len(actions) == 1
    assert actions[0].target_ips == []
    assert "rm -rf" not in actions[0].context_facts


def test_tools_and_overview_integration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ai_agent.config import settings
    from ai_agent.tools import investigate_ip, query_wazuh_alerts
    from ai_agent.web import overview

    generate_logs(out_dir=tmp_path, ref_now=FIXED_NOW)
    monkeypatch.setattr(settings, "log_source_dir", tmp_path)
    monkeypatch.setattr(settings, "reference_now_iso", FIXED_NOW.isoformat())

    # 1. Keyword-Filter ("jellyfin") darf kein fremdes YARA-Playbook einschleppen
    jf_res = query_wazuh_alerts(keyword="jellyfin", minutes=1440)
    jf_pbs = [a["playbook_id"] for a in jf_res["recommended_actions"]]
    assert jf_pbs == ["PB-SPEC-BRUTEFORCE"]

    # 2. Einzel-IP-Analyse liefert priorisierte Playbooks + Timeline
    ip_res = investigate_ip(ip="198.51.100.42", minutes=1440)
    assert ip_res["recommended_actions"][0]["priority"] == "P1"
    assert ip_res["recommended_actions"][0]["playbook_id"] == "PB-SPEC-MALWARE"

    # 3. /api/overview Handler liefert 24h-Playbooks mit
    ov = overview()
    assert len(ov["recommended_actions"]) == 4
    assert ov["recommended_actions"][0]["triage_rank"] == 1
