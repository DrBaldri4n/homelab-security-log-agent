import os
import pytest

from ai_agent.agent import _execute_tool_call, build_messages, run_agent
from ai_agent.schemas import HistoryMessage


def test_build_messages_limits_history_to_last_two() -> None:
    hist = [
        HistoryMessage(role="user", content="Frage 1"),
        HistoryMessage(role="assistant", content="Antwort 1"),
        HistoryMessage(role="user", content="Frage 2"),
        HistoryMessage(role="assistant", content="Antwort 2"),
    ]
    msgs = build_messages("Neue Frage", hist)
    assert len(msgs) == 4
    assert msgs[1]["content"] == "Frage 2"
    assert msgs[2]["content"] == "Antwort 2"
    assert msgs[3]["content"] == "Neue Frage"


def test_execute_tool_call_blocks_unknown_tool_and_strips_extra_kwargs() -> None:
    res_bad, _ = _execute_tool_call("delete_all_logs", {})
    assert "error" in res_bad

    res_ok, clean = _execute_tool_call("query_wazuh_alerts", {"minutes": 60, "status_filter": 0})
    assert "error" not in res_ok
    assert clean == {"minutes": 60}


def test_investigate_ip_rejects_invalid_ip() -> None:
    res, _ = _execute_tool_call("investigate_ip", {"ip": "999.999.1.1; rm -rf /"})
    assert "Ungültige IP-Adresse" in res["error"]


@pytest.mark.live_llm
@pytest.mark.skipif(
    os.getenv("RUN_LIVE_LLM") != "1",
    reason="Nur ausführen wenn RUN_LIVE_LLM=1 und lokales Ollama läuft",
)
@pytest.mark.parametrize(
    ("prompt", "expected_tool", "expected_arg_key"),
    [
        ("gab es in den letzten 2 minuten wazuh alerts?", "query_wazuh_alerts", "minutes"),
        ("gab es in den letzten 2 stunden einen wazuh alert höher als level 8?", "query_wazuh_alerts", "min_level"),
        ("gab es in den letzten 30 minuten 404 fehler im nginx proxy manager?", "query_npm_logs", "status_filter"),
        ("welche IP hat T1110 ausgelöst?", "query_wazuh_alerts", "keyword"),
        ("mache mir eine detaillierte Analyse des Brute-Force-Angriffs auf Jellyfin", "query_wazuh_alerts", "keyword"),
        ("analysiere IP 198.51.100.42 zeitlich in Wazuh und NPM", "investigate_ip", "ip"),
    ],
)
def test_live_llm_tool_routing(prompt: str, expected_tool: str, expected_arg_key: str | None) -> None:
    res = run_agent(prompt)
    assert len(res.tools_used) >= 1, f"Kein Tool gewählt! Antwort: {res.reply}"
    call = res.tools_used[0]
    assert call["tool"] == expected_tool
    if expected_arg_key:
        assert expected_arg_key in call["args"]


def test_diagnose_unrouted_prompt_explains_level_comparison() -> None:
    from ai_agent.agent import _diagnose_unrouted_prompt

    msg = _diagnose_unrouted_prompt("gab es in den letzten 2 stunden einen wazuh alert höher als level 8?", "")
    assert "Quelle `Wazuh SIEM`" in msg
    assert "Zeitfenster `2 stunden`" in msg
    assert "ab Level 9" in msg


def test_explicit_minutes_overrides_llm_misconversion() -> None:
    from ai_agent.agent import _execute_tool_call, _extract_explicit_minutes

    assert _extract_explicit_minutes("Welche Wazuh-Alerts ab Level 0 gab es in den letzten 7 minute?") == 7
    assert _extract_explicit_minutes("Alerts in den letzten 2 Stunden?") == 120
    assert _extract_explicit_minutes("Gab es heute Angriffe?") is None

    _, clean_args = _execute_tool_call(
        "query_wazuh_alerts",
        {"minutes": 420, "min_level": 0},
        explicit_minutes=7,
    )
    assert clean_args["minutes"] == 7
    assert clean_args["min_level"] == 0
