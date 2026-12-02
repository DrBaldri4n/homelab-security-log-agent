# Homelab Security Agent

A lightweight, local-first AI security analyst assistant built with Python, FastAPI, Docker, and the official **Ollama Python SDK**. It queries, normalizes, and chronologically correlates operational security telemetry from **Wazuh SIEM** and **Nginx Proxy Manager (NPM)** using deterministic log parsers, structured tool calling, and **NIST SP 800-61 / MITRE ATT&CK containment playbooks**.

## Architecture

The agent separates **deterministic log parsing, correlation & playbook matching** from **LLM tool selection & natural-language summarization**:

```text
+--------------------+      +-----------------------+      +-------------------------+
|  Wazuh alerts.json |      |  NPM access.log       |      |  Containerized Ollama   |
|  (Read-Only Tail)  |      |  (Read-Only Tail)     |      |  (e.g. qwen2.5:3b)      |
+---------+----------+      +-----------+-----------+      +------------+------------+
          |                             |                               ^
          v                             v                               | Tool Schema +
+---------------------------------------------------+                   | Compact JSON
|  Deterministic Parsers & Analysis Engine          |                   |
|  (src/ai_agent/parsers/ & engine.py)              |                   |
|  - Bounded tail reader & input sanitization       |                   |
|  - Event normalization & window deduplication     |                   |
|  - Playbook matcher (data/playbooks.json, P1-P3)  |                   |
+-------------------------+-------------------------+                   |
                          |                                             |
                          v                                             |
+-----------------------------------------------------------------------+------------+
|  Agent Orchestrator & FastAPI Dashboard (agent.py / web.py)                        |
|  - Whitelisted tool dispatcher + deterministic time-window guardrails              |
|  - Live 24h KPI overview (/api/overview), IP timeline & collapsible playbooks      |
|  - Bounded conversation history (last 2 turns) & JSONL audit trail                 |
+------------------------------------------------------------------------------------+
```

### Available Tools

1. **`query_wazuh_alerts`**: Filters Wazuh alerts by severity level (`min_level`), lookback window (`minutes`, e.g. `60` for 1h, `1440` for 24h), and optional keyword across descriptions, groups, MITRE ATT&CK IDs/tactics, or services (`jellyfin`, `yara`, `sshd`), enriched with prioritized `recommended_actions`.
2. **`query_npm_logs`**: Aggregates Nginx Proxy Manager reverse-proxy access logs by lookback window (`minutes`) and HTTP status code (`status_filter`), returning top client IPs, hosts, paths, and user agents.
3. **`investigate_ip`**: Validates a single IPv4/IPv6 address and correlates its activity chronologically across **both** Wazuh alerts and NPM access logs (`chronological_timeline`, per-source summaries, and IP-scoped `recommended_actions`).

### Deterministic Containment Playbooks (`data/playbooks.json`)

When anomalies or alerts are detected, `SecurityAnalysisEngine` (`src/ai_agent/engine.py`) normalizes and deduplicates Wazuh and NPM events and maps them deterministically to prioritized response guidance (`P1` → `P2` → `P3`):

- **3-Tier Matching Coverage**:
  1. **Homelab-Specialized Playbooks**: Tailored response steps for Malware/YARA quarantine hits (`T1204`), unauthorized persistence or file integrity changes (`T1053` / `T1565`), credential brute-force (`T1110`), and automated web reconnaissance (`T1595`).
  2. **Full 14/14 MITRE ATT&CK Enterprise Tactics Matrix**: Covers all 14 tactics (`TA0001`–`TA0043`) with official MITRE mitigation references (`M1xxx`) so unknown technique IDs still receive accurate triage priority and containment advice.
  3. **Severity Fallbacks**: Handles custom rules without MITRE metadata based on Wazuh alert level (`>= 11` → `P1`, `8–10` → `P2`, `5–7` → `P3`).
- **Structured NIST SP 800-61 Guidance**: Every matched playbook provides concrete, context-enriched facts (affected services, validated source IPs, event counts) across three phases: **1. Verify**, **2. Contain**, and **3. Harden**, rendered as collapsible triage cards in the Web UI (`P1` expanded by default).

## Security Design Principles

- **Advisory-Only & Read-Only Scope**: The agent only reads log files and provides conceptual containment guidance—it never executes shell commands, Docker actions, or firewall changes, and avoids generating copy-paste shell commands to eliminate command hallucination risks.
- **Indirect Prompt-Injection Mitigation**: Untrusted log fields (such as HTTP paths, host headers, or `User-Agent` strings) are stripped of control characters, character-whitelisted, and length-bounded before entering the LLM context or playbook summaries.
- **Strict Dispatcher & Neuro-Symbolic Guardrails**: Only explicitly whitelisted functions in `AVAILABLE_TOOLS` can be invoked. Unknown kwargs are stripped via `inspect.signature`, explicit time expressions in prompts are deterministically enforced, and IP inputs are validated via Python's `ipaddress` module.
- **Tail-Bounded File Reading**: Log readers seek to the last `LOG_TAIL_MAX_BYTES` (default: 8 MiB) and discard partial boundary lines so large production log files do not exhaust memory or latency budgets.
- **No Secrets in Repository**: Sample logs (`data/sample_logs/`) are generated with timestamps relative to the current UTC time on container startup or script execution; live paths and credentials stay in local `.env` files (ignored by Git).

## Quickstart with Docker (Recommended)

1. **Build and start the stack (starts Ollama, pulls `qwen2.5:3b`, and generates fresh sample logs):**
   ```bash
   docker compose up --build -d
   ```
   *(Note: On the first run, Docker downloads the `ollama/ollama` image (~3.4 GB) and pulls `qwen2.5:3b` (~2 GB) into a persistent volume, which may take a few minutes depending on your connection. If a large image download times out, simply re-run `docker compose up --build -d`—Docker resumes using cached layers. You can monitor the model download with `docker logs -f homelab-ollama-pull`.)*

2. **Open the Web UI:**
   Visit `http://127.0.0.1:8501` in your browser once `homelab-security-agent` is up.

3. **Stop and clean up:**
   ```bash
   docker compose down
   ```

## Local Development & Testing (Without Docker)

1. **Create virtual environment and install dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Generate fresh sample logs & run offline tests (including 14/14 MITRE tactic coverage):**
   ```bash
   python3 scripts/generate_sample_logs.py
   PYTHONPATH=src pytest -v
   ```

3. **Run live LLM tool-routing tests (requires local Ollama):**
   ```bash
   RUN_LIVE_LLM=1 PYTHONPATH=src pytest -v
   ```
