from __future__ import annotations

from typing import Any
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
import ollama

from ai_agent.agent import run_agent
from ai_agent.config import settings
from ai_agent.parsers.nginx_proxy import parse_npm_logs
from ai_agent.parsers.wazuh import parse_wazuh_alerts
from ai_agent.schemas import AgentResponse, ChatRequest

app = FastAPI(title="Homelab Security Log Agent", version="0.2.0")

HTML_PAGE = r"""<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Homelab Security Log Agent</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b1120;
      --panel: #111827;
      --card: #1e293b;
      --card-hover: #263349;
      --border: #334155;
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.14);
      --green: #22c55e;
      --amber: #f59e0b;
      --red: #ef4444;
      --text: #f1f5f9;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
      background: radial-gradient(circle at top, #131c31 0%, var(--bg) 55%);
      color: var(--text);
      min-height: 100vh;
      display: flex;
      justify-content: center;
    }
    main { width: 100%; max-width: 1020px; padding: 24px 18px 40px; }

    /* Header */
    .topbar {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; margin-bottom: 18px;
    }
    h1 { font-size: 1.4rem; margin: 0; display: flex; align-items: center; gap: 10px; }
    .badge-live {
      font-size: 0.72rem; font-weight: 600; padding: 3px 8px; border-radius: 999px;
      background: rgba(34, 197, 94, 0.15); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.35);
    }
    .sub { color: var(--muted); font-size: 0.88rem; margin-top: 4px; }
    .btn-ghost {
      background: var(--card); color: var(--text); border: 1px solid var(--border);
      padding: 7px 12px; border-radius: 8px; cursor: pointer; font-size: 0.82rem;
    }
    .btn-ghost:hover { border-color: var(--accent); }

    /* KPI Grid */
    .kpi-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 12px; margin-bottom: 14px;
    }
    .kpi {
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 12px 14px;
    }
    .kpi-label { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
    .kpi-sub { font-size: 0.78rem; color: var(--muted); margin-top: 3px; font-family: monospace; }
    .sev-high { color: #f87171; }
    .sev-med { color: #fbbf24; }
    .sev-ok { color: #38bdf8; }

    /* MITRE Strip */
    .mitre-bar {
      display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 10px 14px; margin-bottom: 16px; font-size: 0.82rem;
    }
    .mitre-tag {
      background: rgba(239, 68, 68, 0.14); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35);
      padding: 3px 8px; border-radius: 6px; font-family: monospace; cursor: pointer;
    }
    .mitre-tag:hover { background: rgba(239, 68, 68, 0.25); }

    /* Quick Prompts */
    .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }
    .chip {
      background: var(--card); border: 1px solid var(--border); color: var(--text);
      padding: 7px 12px; border-radius: 999px; cursor: pointer; font-size: 0.83rem;
      transition: border-color 0.15s, background 0.15s;
    }
    .chip:hover { border-color: var(--accent); background: var(--card-hover); }

    /* Chat Stream */
    #chat { display: flex; flex-direction: column; gap: 14px; margin-bottom: 18px; }
    .msg {
      background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
      padding: 14px 16px; line-height: 1.55;
    }
    .user {
      background: var(--accent-soft); border-color: rgba(56, 189, 248, 0.35);
      align-self: flex-end; max-width: 82%;
    }
    .assistant { border-left: 4px solid var(--green); }
    .msg-body ul { margin: 6px 0; padding-left: 20px; }
    .msg-body li { margin-bottom: 4px; }
    .msg-body code {
      background: rgba(15, 23, 42, 0.8); padding: 1px 5px; border-radius: 4px;
      font-family: monospace; font-size: 0.88em; color: #7dd3fc;
    }

    /* Visual Timeline & Structured Evidence */
    .evidence-box {
      margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border);
    }
    .evidence-title {
      font-size: 0.78rem; font-weight: 600; color: var(--accent);
      text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 8px;
    }
    .timeline {
      list-style: none; margin: 0; padding: 0 0 0 14px; border-left: 2px solid #334155;
      display: flex; flex-direction: column; gap: 6px;
    }
    .timeline li {
      position: relative; font-family: monospace; font-size: 0.81rem; padding: 4px 8px;
      background: var(--card); border-radius: 6px;
    }
    .timeline li::before {
      content: ""; position: absolute; left: -19px; top: 10px; width: 8px; height: 8px;
      border-radius: 50%; background: var(--accent);
    }
    .timeline li.tl-wazuh::before { background: var(--red); }
    .timeline li.tl-npm::before { background: var(--amber); }

    .kv-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 8px; margin-top: 8px;
    }
    .kv-card {
      background: var(--card); border-radius: 8px; padding: 8px 10px; font-size: 0.8rem;
    }
    .kv-card strong { display: block; color: var(--muted); font-size: 0.73rem; margin-bottom: 4px; }
    .kv-row { display: flex; justify-content: space-between; gap: 8px; font-family: monospace; margin-bottom: 2px; }

    .param-pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
    .pill {
      background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.3);
      color: #bae6fd; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-family: monospace;
    }
    .pill-warn {
      background: rgba(245, 158, 11, 0.14); border-color: rgba(245, 158, 11, 0.35); color: #fde68a;
    }
    .meta {
      margin-top: 10px; font-size: 0.76rem; color: var(--muted); font-family: monospace;
      display: flex; flex-wrap: wrap; gap: 10px;
    }

    /* Input Bar */
    form {
      display: flex; gap: 10px; position: sticky; bottom: 14px;
      background: var(--panel); padding: 10px; border-radius: 12px; border: 1px solid var(--border);
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.45);
    }
    input {
      flex: 1; background: var(--card); border: 1px solid var(--border); color: var(--text);
      padding: 11px 14px; border-radius: 8px; font-size: 0.95rem; outline: none;
    }
    input:focus { border-color: var(--accent); }
    button[type=submit] {
      background: var(--accent); color: #0b1120; font-weight: 700; border: none;
      padding: 11px 18px; border-radius: 8px; cursor: pointer; font-size: 0.92rem;
    }
    button:disabled { opacity: 0.55; cursor: wait; }
  </style>
</head>
<body>
  <main>
    <div class="topbar">
      <div>
        <h1>Homelab Security Log Agent <span class="badge-live" id="model-badge">Ollama SDK</span></h1>
        <div class="sub">Deterministische Telemetrie-Analyse &amp; Korrelation für Wazuh SIEM &amp; Nginx Proxy Manager</div>
      </div>
      <button class="btn-ghost" type="button" onclick="loadOverview()">KPIs aktualisieren</button>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Wazuh Alerts (24h, ≥L5)</div>
        <div class="kpi-val sev-high" id="kpi-wazuh">–</div>
        <div class="kpi-sub" id="kpi-wazuh-sub">Lade...</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Höchstes Alert-Level</div>
        <div class="kpi-val sev-med" id="kpi-level">–</div>
        <div class="kpi-sub" id="kpi-level-sub">Skala 0–15</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">NPM Requests (24h)</div>
        <div class="kpi-val sev-ok" id="kpi-npm">–</div>
        <div class="kpi-sub" id="kpi-npm-sub">Lade...</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Top Angreifer-IP</div>
        <div class="kpi-val" style="font-size:1.15rem;font-family:monospace;" id="kpi-ip">–</div>
        <div class="kpi-sub" id="kpi-ip-sub">Klickbar zur Korrelation</div>
      </div>
    </div>

    <div class="mitre-bar" id="mitre-bar">
      <span style="color:var(--muted);font-weight:600;">Erkannte MITRE ATT&amp;CK Techniken (24h):</span>
      <span id="mitre-tags">Lade...</span>
    </div>

    <div id="chat"></div>

    <form id="form">
      <input id="input" type="text" placeholder="Frage zu Wazuh-Alerts, NPM-Logs oder einer IP stellen..." required maxlength="1000" />
      <button id="send" type="submit">Analysieren</button>
    </form>
  </main>

  <script>
    const chatEl = document.getElementById("chat");
    const inputEl = document.getElementById("input");
    const sendBtn = document.getElementById("send");
    const history = [];

    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    function renderSimpleMarkdown(mdText) {
      const lines = escapeHtml(mdText).split("\n");
      let html = "";
      let inList = false;
      for (const raw of lines) {
        const line = raw.trim();
        const formatted = line
          .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
          .replace(/`([^`]+)`/g, "<code>$1</code>");
        if (line.startsWith("- ") || line.startsWith("* ")) {
          if (!inList) { html += "<ul>"; inList = true; }
          html += "<li>" + formatted.slice(2) + "</li>";
        } else {
          if (inList) { html += "</ul>"; inList = false; }
          if (line) html += "<p style='margin:4px 0;'>" + formatted + "</p>";
        }
      }
      if (inList) html += "</ul>";
      return html;
    }

    function renderKvCard(title, obj) {
      const entries = Object.entries(obj || {});
      if (!entries.length) return "";
      const rows = entries.slice(0, 5).map(([k, v]) =>
        `<div class="kv-row"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(k)}</span><span>${escapeHtml(v)}</span></div>`
      ).join("");
      return `<div class="kv-card"><strong>${escapeHtml(title)}</strong>${rows}</div>`;
    }

    function renderEvidence(toolResults) {
      if (!Array.isArray(toolResults) || !toolResults.length) return "";
      let html = '<div class="evidence-box">';
      for (const item of toolResults) {
        const res = item.result || {};
        if (Array.isArray(res.chronological_timeline) && res.chronological_timeline.length) {
          html += `<div class="evidence-title">Chronologische Ereignis-Timeline (${escapeHtml(res.ip || "")})</div><ul class="timeline">`;
          for (const ev of res.chronological_timeline) {
            const cls = ev.includes("| Wazuh") ? "tl-wazuh" : (ev.includes("| NPM") ? "tl-npm" : "");
            html += `<li class="${cls}">${escapeHtml(ev)}</li>`;
          }
          html += "</ul>";
        }
        const cards = [
          renderKvCard("Top Wazuh-Regeln", res.top_rules || (res.wazuh_summary && res.wazuh_summary.rules)),
          renderKvCard("MITRE ATT&CK", res.mitre_techniques || (res.wazuh_summary && res.wazuh_summary.mitre_techniques)),
          renderKvCard("Top Quell- / Client-IPs", res.top_source_ips || res.top_client_ips),
          renderKvCard("Top URL-Pfade (NPM)", res.top_paths || (res.npm_summary && res.npm_summary.paths)),
        ].filter(Boolean).join("");
        if (cards) {
          html += `<div class="kv-grid">${cards}</div>`;
        }
      }
      html += "</div>";
      return html === '<div class="evidence-box"></div>' ? "" : html;
    }

    function renderParamPills(toolsUsed) {
      if (!Array.isArray(toolsUsed) || !toolsUsed.length) {
        return '<div class="param-pills"><span class="pill pill-warn">Kein Tool ausgelöst</span></div>';
      }
      const pills = [];
      for (const t of toolsUsed) {
        pills.push(`<span class="pill">Tool: ${escapeHtml(t.tool)}</span>`);
        const a = t.args || {};
        if (a.minutes !== undefined) pills.push(`<span class="pill">Zeitfenster: ${escapeHtml(a.minutes)} Min.</span>`);
        if (a.min_level !== undefined) pills.push(`<span class="pill">Min-Level: ${escapeHtml(a.min_level)}</span>`);
        if (a.status_filter !== undefined && a.status_filter !== 0) pills.push(`<span class="pill">HTTP Status: ${escapeHtml(a.status_filter)}</span>`);
        if (a.keyword) pills.push(`<span class="pill">Keyword: ${escapeHtml(a.keyword)}</span>`);
        if (a.ip) pills.push(`<span class="pill">IP: ${escapeHtml(a.ip)}</span>`);
      }
      return `<div class="param-pills">${pills.join("")}</div>`;
    }

    function appendMsg(role, text, metaText = "", toolResults = [], toolsUsed = null) {
      const div = document.createElement("div");
      div.className = "msg " + role;
      if (role === "user") {
        div.textContent = text;
      } else {
        const pillsHtml = toolsUsed !== null ? renderParamPills(toolsUsed) : "";
        div.innerHTML = `<div class="msg-body">${renderSimpleMarkdown(text)}</div>` + renderEvidence(toolResults) + pillsHtml;
      }
      if (metaText) {
        const meta = document.createElement("div");
        meta.className = "meta";
        meta.textContent = metaText;
        div.appendChild(meta);
      }
      chatEl.appendChild(div);
      div.scrollIntoView({ behavior: "smooth" });
    }

    function askPreset(text) {
      inputEl.value = text;
      document.getElementById("form").requestSubmit();
    }

    async function loadOverview() {
      try {
        const res = await fetch("/api/overview");
        if (!res.ok) return;
        const data = await res.json();
        document.getElementById("model-badge").textContent = data.model;
        document.getElementById("kpi-wazuh").textContent = data.wazuh.total_matches ?? 0;
        document.getElementById("kpi-wazuh-sub").textContent = `Malformed: ${data.wazuh.malformed_lines ?? 0}`;
        document.getElementById("kpi-level").textContent = "Level " + (data.wazuh.highest_level ?? 0);
        document.getElementById("kpi-npm").textContent = data.npm.total_requests ?? 0;
        const sc = data.npm.status_codes || {};
        document.getElementById("kpi-npm-sub").textContent = `404: ${sc["404"] || 0} | 403: ${sc["403"] || 0} | 200: ${sc["200"] || 0}`;

        const topIp = Object.keys(data.wazuh.top_source_ips || {})[0] || "–";
        const topIpEl = document.getElementById("kpi-ip");
        topIpEl.textContent = topIp;
        if (topIp !== "–") {
          topIpEl.style.cursor = "pointer";
          topIpEl.onclick = () => askPreset(`Analysiere IP ${topIp} zeitlich in Wazuh und NPM`);
        }

        const mitreEl = document.getElementById("mitre-tags");
        const mitreEntries = Object.entries(data.wazuh.mitre_techniques || {});
        if (!mitreEntries.length) {
          mitreEl.textContent = "Keine Treffer";
        } else {
          mitreEl.innerHTML = mitreEntries.map(([label, count]) =>
            `<span class="mitre-tag" onclick="askPreset('Welche Wazuh-Alerts und IPs gehören zu ${escapeHtml(label.split(" ")[0])}?')">${escapeHtml(label)} (${count})</span>`
          ).join(" ");
        }
      } catch (e) {
        console.error(e);
      }
    }

    document.getElementById("form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const message = inputEl.value.trim();
      if (!message) return;
      inputEl.value = "";
      appendMsg("user", message);
      sendBtn.disabled = true;

      try {
        const res = await fetch("/api/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message, history: history.slice(-2) }),
        });
        const data = await res.json();
        if (!res.ok) {
          const detailStr = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || res.statusText);
          appendMsg("assistant", "Fehler: " + detailStr);
          return;
        }
        const toolsStr = (data.tools_used || []).map(t => `${t.tool}(${JSON.stringify(t.args)})`).join(", ") || "keins";
        const metaStr = `Modell: ${data.meta.model} | LLM-Calls: ${data.meta.llm_calls} | Dauer: ${data.meta.total_s}s | Tool: ${toolsStr}`;
        appendMsg("assistant", data.reply, metaStr, data.tool_results || [], data.tools_used || []);
        history.push(
          { role: "user", content: message.slice(0, 600) },
          { role: "assistant", content: (data.reply || "").slice(0, 600) }
        );
      } catch (err) {
        appendMsg("assistant", "Verbindungsfehler: " + err);
      } finally {
        sendBtn.disabled = false;
      }
    });

    loadOverview();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return HTML_PAGE


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "model": settings.ollama_model,
        "log_source_dir": str(settings.log_source_dir),
    }


@app.get("/api/overview")
def overview() -> dict[str, Any]:
    ref_now = settings.get_reference_now()
    wazuh = parse_wazuh_alerts(
        log_path=settings.log_source_dir / "wazuh_alerts.json",
        min_level=5,
        minutes=1440,
        top_n=6,
        max_bytes=settings.log_tail_max_bytes,
        now=ref_now,
    )
    npm = parse_npm_logs(
        log_path=settings.log_source_dir / "npm_access.log",
        minutes=1440,
        status_filter=0,
        top_n=6,
        max_bytes=settings.log_tail_max_bytes,
        now=ref_now,
    )
    return {
        "model": settings.ollama_model,
        "wazuh": wazuh,
        "npm": npm,
    }


@app.post("/api/chat", response_model=AgentResponse)
def chat(req: ChatRequest) -> AgentResponse:
    try:
        return run_agent(user_message=req.message, history=req.history)
    except (ConnectionError, ollama.ResponseError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Ollama-Backend nicht erreichbar oder Fehler ({settings.ollama_base_url}): {exc}",
        ) from exc
