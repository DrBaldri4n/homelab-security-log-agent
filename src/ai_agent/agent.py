from __future__ import annotations

import inspect
import json
import re
import time
from typing import Any

import ollama

from ai_agent.audit import log_audit_event
from ai_agent.config import settings
from ai_agent.schemas import AgentResponse, HistoryMessage
from ai_agent.tools import (
    AVAILABLE_TOOLS,
    investigate_ip,
    query_npm_logs,
    query_wazuh_alerts,
)

SYSTEM_PROMPT = (
    "Du bist ein Security-Analyst-Assistent für Homelab-Logs. "
    "WICHTIG: Beantworte Fragen zu Logs, Alerts, Diensten oder IPs NIEMALS nur aus dem Chatverlauf – "
    "auch wenn eine vorherige Abfrage leer war, rufe bei geändertem Level, Zeitfenster oder Keyword IMMER zuerst ein Tool auf! "
    "Zeitfenster-Regel für minutes: Wenn bereits Minuten genannt sind, übernimm die Zahl direkt ('2 Minuten' -> minutes=2, '30 Minuten' -> minutes=30). "
    "Rechne nur Stunden/Tage um ('1 Stunde' -> 60, '2 Stunden' -> 120, '24 Stunden'/'heute' -> 1440, '7 Tage' -> 10080). "
    "Level-Regel für query_wazuh_alerts: Setze min_level NUR, wenn im Prompt ein Level genannt wird ('ab Level X' -> X, 'höher als Level X' -> X+1). Sonst weglassen! "
    "Nutze query_wazuh_alerts für Wazuh-Alerts, Angriffe, beliebige MITRE-IDs (z. B. keyword='T1110'), Dienste (keyword='jellyfin') "
    "oder die Frage nach weiteren/allen Angreifer-IPs (keyword='' lassen, wenn kein Dienst/MITRE-Code gefragt ist). "
    "Nutze query_npm_logs für Nginx Proxy Manager (NPM), Web-Requests, HTTP-Statuscodes oder Domains. "
    "Nutze investigate_ip NUR für die Detailanalyse einer einzelnen bekannten IP-Adresse. "
    "Antworte nach dem Tool-Ergebnis IMMER auf Deutsch, kurz und übersichtlich in maximal 4 Stichpunkten "
    "(höchstes Level zuerst, Client-IPs sind die Absender, nichts erfinden). "
    "Wenn recommended_actions im Tool-Ergebnis enthalten sind, erkläre in 2 knappen Sätzen, "
    "womit zuerst begonnen werden sollte (P1 vor P2 vor P3) und welche Eindämmung ansteht – erfinde KEINE Shell-Befehle."
)

NO_TOOL_GUIDANCE = (
    "Für diese Anfrage wurde kein Log-Werkzeug ausgelöst, daher wurden keine Live- oder Sample-Daten abgefragt.\n\n"
    "So kannst du deine Frage formulieren, damit der Agent gezielt sucht:\n"
    "1. **Wazuh-Alerts & Angriffe** (Schlüsselwörter: *Wazuh, Alert, Angriff, Level, MITRE, T1xxx, Brute-Force, Jellyfin, YARA*):\n"
    "   → *„Welche Wazuh-Alerts ab Level 8 gab es in den letzten 2 Stunden?“* oder *„Welche IP hat T1110 ausgelöst?“*\n"
    "2. **Nginx Proxy Manager Web-Traffic** (Schlüsselwörter: *NPM, Nginx, HTTP, 404, 403, Domain*):\n"
    "   → *„Gab es in den letzten 30 Minuten 404-Fehler im Nginx Proxy Manager?“*\n"
    "3. **Einzelne IP über beide Logs prüfen** (konkrete IPv4/IPv6-Adresse nennen):\n"
    "   → *„Analysiere IP 198.51.100.42 zeitlich in Wazuh und NPM“*"
)


def _diagnose_unrouted_prompt(user_message: str, model_reply: str) -> str:
    """Erklärt dynamisch, welche Signale erkannt wurden und warum kein Tool ausgelöst wurde."""
    msg = user_message.strip()
    low = msg.lower()

    if any(g in low for g in ("hallo", "hi", "hey", "hilfe", "help", "was kann ich", "wie funktioniert")):
        return NO_TOOL_GUIDANCE

    detected: list[str] = []
    reasons: list[str] = []
    suggestions: list[str] = []

    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", msg)
    mitre_match = re.search(r"\bT\d{4}(?:\.\d{3})?\b", msg, flags=re.IGNORECASE)
    time_match = re.search(r"\b(\d+)\s*(minute|minuten|min|stunde|stunden|std|tag|tage|tagen)\b", low)
    level_cmp_match = re.search(r"(höher|größer|über|mehr|kleiner|unter|weniger)\s+(?:als\s+)?level\s*(\d+)", low)
    level_exact_match = re.search(r"level\s*(\d+)", low)

    has_wazuh = any(k in low for k in ("wazuh", "alert", "angriff", "mitre", "brute", "jellyfin", "yara", "fim", "ssh")) or bool(mitre_match)
    has_npm = any(k in low for k in ("npm", "nginx", "proxy", "404", "403", "502", "http", "domain", "url"))

    if ip_match:
        detected.append(f"IP-Adresse `{ip_match.group(0)}`")
    if has_wazuh:
        detected.append("Quelle `Wazuh SIEM`")
    if has_npm:
        detected.append("Quelle `Nginx Proxy Manager`")
    if mitre_match:
        detected.append(f"MITRE-ID `{mitre_match.group(0).upper()}`")
    if time_match:
        detected.append(f"Zeitfenster `{time_match.group(1)} {time_match.group(2)}`")
    if level_exact_match:
        detected.append(f"Schweregrad-Bezug `Level {level_exact_match.group(1)}`")

    if not (has_wazuh or has_npm or ip_match):
        reasons.append("Es wurde keine bekannte Log-Quelle (Wazuh, NPM oder eine IP-Adresse) erkannt.")
    if level_cmp_match:
        op_word, lvl_str = level_cmp_match.group(1), level_cmp_match.group(2)
        target_lvl = min(15, int(lvl_str) + 1) if op_word in ("höher", "größer", "über", "mehr") else max(0, int(lvl_str) - 1)
        reasons.append(
            f"Vergleichsoperatoren wie *„{op_word} als Level {lvl_str}“* überfordern das 3B-Modell oft beim gleichzeitigen Umrechnen. "
            f"Nutze stattdessen direkt *„ab Level {target_lvl}“*."
        )
    if not time_match and any(w in low for w in ("gestern", "vorgestern", "vorhin", "neulich", "letzte", "letzten")):
        reasons.append("Die Zeitangabe enthält keine klare Zahl + Einheit (z. B. `30 Minuten`, `2 Stunden` oder `24 Stunden`).")
    if not reasons:
        reasons.append("Das Modell konnte die Anfrage nicht eindeutig einem der 3 Werkzeuge zuordnen und hat keinen Tool-Call erzeugt.")

    time_phrase = f"in den letzten {time_match.group(1)} {time_match.group(2)}" if time_match else "in den letzten 24 Stunden"
    if ip_match:
        suggestions.append(f"„Analysiere IP {ip_match.group(0)} zeitlich in Wazuh und NPM“")
    elif has_npm:
        suggestions.append(f"„Welche 404- oder 403-Fehler gab es {time_phrase} im Nginx Proxy Manager?“")
    else:
        lvl_num = (
            min(15, int(level_cmp_match.group(2)) + 1)
            if level_cmp_match and level_cmp_match.group(1) in ("höher", "größer", "über", "mehr")
            else (int(level_exact_match.group(1)) if level_exact_match else 5)
        )
        kw_part = f" zu {mitre_match.group(0).upper()}" if mitre_match else ""
        suggestions.append(f"„Welche Wazuh-Alerts ab Level {lvl_num}{kw_part} gab es {time_phrase}?“")

    lines = [
        "**Kein Log-Werkzeug ausgelöst** – es wurden keine Live- oder Sample-Daten abgefragt.",
        f"- **Erkannte Signale:** {', '.join(detected) if detected else 'keine Log-Schlüsselwörter'}",
        f"- **Mögliche Ursache:** {' '.join(reasons)}",
    ]
    raw_trimmed = (model_reply or "").strip()
    if raw_trimmed:
        lines.append(f"- **Modellantwort ohne Tool:** `{raw_trimmed[:280]}`")
    lines.append(f"- **Vorschlag zur Umformulierung:** {suggestions[0]}")
    return "\n".join(lines)


def _compact_tool_result_for_llm(result: dict[str, Any]) -> dict[str, Any]:
    """Verdichtet Tool-Ergebnisse für Qwen2.5:3B, während die Web-UI das vollständige JSON behält."""
    compact = {k: v for k, v in result.items() if k != "timeline_events"}
    actions = compact.get("recommended_actions")
    if isinstance(actions, list):
        compact["recommended_actions"] = [
            {
                "triage_rank": a.get("triage_rank"),
                "priority": a.get("priority"),
                "title": a.get("title"),
                "context_facts": a.get("context_facts"),
                "verify": (a.get("steps") or {}).get("1_verify"),
                "contain": (a.get("steps") or {}).get("2_contain"),
            }
            for a in actions[:4]
        ]
    return compact


SDK_TOOLS = [query_wazuh_alerts, query_npm_logs, investigate_ip]


def build_messages(user_message: str, history: list[HistoryMessage] | None = None) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
    for item in (history or [])[-2:]:
        cleaned = item.content.strip()[:600]
        if cleaned:
            messages.append({"role": item.role, "content": cleaned})
    messages.append({"role": "user", "content": user_message.strip()})
    return messages


TIME_UNIT_RE = re.compile(
    r"\b(\d+)\s*(minute|minuten|min|stunde|stunden|std|tag|tage|tagen)\b",
    flags=re.IGNORECASE,
)


def _extract_explicit_minutes(user_message: str) -> int | None:
    """Extrahiert explizite Zeitangaben deterministisch, damit Tippfehler ('7 minute') nicht als 7h (420m) gedeutet werden."""
    m = TIME_UNIT_RE.search(user_message)
    if not m:
        return None
    amount = int(m.group(1))
    unit = m.group(2).lower()
    if unit.startswith("min"):
        mins = amount
    elif unit.startswith("std") or unit.startswith("stunde"):
        mins = amount * 60
    else:
        mins = amount * 1440
    return max(1, min(mins, 43200))


def _execute_tool_call(
    name: str,
    raw_args: dict[str, Any],
    explicit_minutes: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    fn = AVAILABLE_TOOLS.get(name)
    if fn is None:
        return {"error": f"Nicht freigegebenes Tool angefordert: {name}"}, {}
    valid_params = set(inspect.signature(fn).parameters.keys())
    clean_args = {k: v for k, v in raw_args.items() if k in valid_params}
    if explicit_minutes is not None and "minutes" in valid_params:
        clean_args["minutes"] = explicit_minutes
    try:
        return fn(**clean_args), clean_args
    except (TypeError, ValueError) as exc:
        return {"error": f"Ungültige Tool-Argumente für {name}: {exc}"}, clean_args


def run_agent(
    user_message: str,
    history: list[HistoryMessage] | None = None,
    client: ollama.Client | None = None,
) -> AgentResponse:
    t0 = time.perf_counter()
    ollama_client = client or ollama.Client(
        host=settings.ollama_base_url,
        timeout=settings.ollama_timeout_s,
    )

    messages = build_messages(user_message, history)
    options = {"temperature": 0.1, "num_ctx": 4096, "num_predict": 280}

    log_audit_event("user_prompt", {"message": user_message, "model": settings.ollama_model})

    first_resp = ollama_client.chat(
        model=settings.ollama_model,
        messages=messages,
        tools=SDK_TOOLS,
        think=False,
        options=options,
    )

    first_msg = first_resp.message
    tool_calls = first_msg.tool_calls or []
    tools_used: list[dict[str, Any]] = []
    tool_results: list[dict[str, Any]] = []
    llm_calls = 1

    if not tool_calls:
        raw_text = (first_msg.content or "").strip()
        guidance = _diagnose_unrouted_prompt(user_message, raw_text)
        total_s = round(time.perf_counter() - t0, 2)
        meta = {"model": settings.ollama_model, "llm_calls": llm_calls, "total_s": total_s}
        log_audit_event(
            "assistant_response",
            {"reply": guidance, "raw_model_reply": raw_text, "tools_used": tools_used, "meta": meta, "fallback_guidance": True},
        )
        return AgentResponse(reply=guidance, tools_used=tools_used, tool_results=tool_results, meta=meta)

    messages.append(first_msg.model_dump(exclude_none=True))

    explicit_minutes = _extract_explicit_minutes(user_message)

    for call in tool_calls[:2]:
        fn_name = call.function.name
        raw_args = dict(call.function.arguments or {})
        result, clean_args = _execute_tool_call(fn_name, raw_args, explicit_minutes=explicit_minutes)

        tools_used.append({"tool": fn_name, "args": clean_args})
        tool_results.append({"tool": fn_name, "args": clean_args, "result": result})
        log_audit_event("tool_call", {"tool": fn_name, "raw_args": raw_args, "args": clean_args, "result": result})

        llm_payload = _compact_tool_result_for_llm(result)
        messages.append(
            {
                "role": "tool",
                "tool_name": fn_name,
                "content": json.dumps(llm_payload, ensure_ascii=False),
            }
        )

    second_resp = ollama_client.chat(
        model=settings.ollama_model,
        messages=messages,
        think=False,
        options=options,
    )
    llm_calls = 2

    reply = (second_resp.message.content or "").strip()
    total_s = round(time.perf_counter() - t0, 2)
    meta = {"model": settings.ollama_model, "llm_calls": llm_calls, "total_s": total_s}
    log_audit_event("assistant_response", {"reply": reply, "tools_used": tools_used, "meta": meta})

    return AgentResponse(reply=reply, tools_used=tools_used, tool_results=tool_results, meta=meta)
