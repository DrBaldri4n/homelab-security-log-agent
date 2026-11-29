from datetime import datetime, timezone
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from scripts.generate_sample_logs import generate_logs  # noqa: E402
from ai_agent.parsers.nginx_proxy import parse_npm_logs  # noqa: E402
from ai_agent.parsers.wazuh import parse_wazuh_alerts  # noqa: E402
from ai_agent.tools import _build_compressed_timeline  # noqa: E402

FIXED_NOW = datetime(2026, 11, 29, 2, 0, 0, tzinfo=timezone.utc)


def test_wazuh_parser_filters_level_and_minutes(tmp_path: Path) -> None:
    generate_logs(out_dir=tmp_path, ref_now=FIXED_NOW)
    res = parse_wazuh_alerts(
        tmp_path / "wazuh_alerts.json",
        min_level=5,
        minutes=1440,
        now=FIXED_NOW,
    )
    assert res["total_matches"] == 16
    assert res["highest_level"] == 12
    assert res["malformed_lines"] == 1
    assert "T1595.002 (Vulnerability Scanning)" in res["mitre_techniques"]
    assert "T1110 (Brute Force)" in res["mitre_techniques"]
    assert "T1204.002 (Malicious File)" in res["mitre_techniques"]
    assert res["top_source_ips"]["198.51.100.42"] == 10


def test_wazuh_parser_mitre_id_keyword_search(tmp_path: Path) -> None:
    generate_logs(out_dir=tmp_path, ref_now=FIXED_NOW)
    res = parse_wazuh_alerts(
        tmp_path / "wazuh_alerts.json",
        min_level=5,
        minutes=1440,
        keyword="T1204.002",
        now=FIXED_NOW,
    )
    assert res["total_matches"] == 1
    assert res["top_source_ips"] == {"198.51.100.42": 1}


def test_wazuh_parser_narrow_120m_window(tmp_path: Path) -> None:
    generate_logs(out_dir=tmp_path, ref_now=FIXED_NOW)
    res = parse_wazuh_alerts(
        tmp_path / "wazuh_alerts.json",
        min_level=5,
        minutes=120,
        now=FIXED_NOW,
    )
    assert res["total_matches"] == 10
    assert "T1565.001 (Stored Data Manipulation)" in res["mitre_techniques"]


def test_npm_parser_filters_status_and_minutes(tmp_path: Path) -> None:
    generate_logs(out_dir=tmp_path, ref_now=FIXED_NOW)
    res = parse_npm_logs(
        tmp_path / "npm_access.log",
        minutes=1440,
        status_filter=404,
        now=FIXED_NOW,
    )
    assert res["total_requests"] == 14
    assert res["unparsed_lines"] == 1
    assert res["top_client_ips"] == {"198.51.100.42": 14}
    assert "/.env" in res["top_paths"]


def test_compressed_timeline_orders_chronologically() -> None:
    raw = [
        ("2026-11-29T01:20:00+00:00", "Wazuh L10: Brute Force"),
        ("2026-11-29T00:10:00+00:00", "NPM 404 /.env"),
        ("2026-11-29T00:12:00+00:00", "NPM 404 /.env"),
    ]
    tl = _build_compressed_timeline(raw)
    assert tl == [
        "2026-11-29 00:10 UTC | NPM 404 /.env (x2)",
        "2026-11-29 01:20 UTC | Wazuh L10: Brute Force",
    ]


def test_tail_reader_skips_truncated_first_line(tmp_path: Path) -> None:
    log_file = tmp_path / "large_wazuh.json"
    old_line = '{"timestamp":"2026-11-29T00:10:00+0000","rule":{"level":8,"id":"999","description":"Old entry"}}\n'
    new_line = '{"timestamp":"2026-11-29T01:30:00+0000","rule":{"level":9,"id":"1001","description":"Recent entry"}}\n'
    log_file.write_text(old_line * 20 + new_line, encoding="utf-8")

    res = parse_wazuh_alerts(
        log_file,
        min_level=5,
        minutes=1440,
        max_bytes=len(new_line) + 25,
        now=FIXED_NOW,
    )
    assert res["tail_truncated"] is True
    assert res["malformed_lines"] == 0
    assert res["total_matches"] == 1
    assert "Level 9 | Rule 1001: Recent entry" in res["top_rules"]
