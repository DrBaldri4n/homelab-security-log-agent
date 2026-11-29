# Homelab Security Log Agent

A lightweight, local-first AI security analyst assistant built with Python, FastAPI, Docker, and the official **Ollama Python SDK**. It queries, filters, and chronologically correlates operational security telemetry from **Wazuh SIEM** and **Nginx Proxy Manager (NPM)** using deterministic log parsers and structured tool calling.

## Architecture

The agent separates **deterministic log parsing & correlation** from **LLM tool selection & natural-language summarization**:

```text
+--------------------+      +-----------------------+      +-------------------------+
|  Wazuh alerts.json |      |  NPM access.log       |      |  Local / Remote Ollama  |
|  (Read-Only Tail)  |      |  (Read-Only Tail)     |      |  (e.g. qwen2.5:3b)      |
+---------+----------+      +-----------+-----------+      +------------+------------+
          |                             |                               ^
          v                             v                               | Tool Schema +
+---------------------------------------------------+                   | Aggregated JSON
|  Deterministic Python Parsers (src/ai_agent/)     |                   |
|  - Tail reader (bounded max_bytes seek)           |                   |
|  - Minute-level lookback & MITRE ATT&CK indexing  |                   |
|  - Strict input validation & field sanitization   |                   |
+-------------------------+-------------------------+                   |
                          |                                             |
                          v                                             |
+-----------------------------------------------------------------------+------------+
|  Agent Orchestrator & FastAPI Dashboard (agent.py / web.py)                        |
|  - Whitelisted tool dispatcher with signature-based argument filtering             |
|  - Live 24h KPI overview (/api/overview) & visual chronological IP timeline        |
|  - Bounded conversation history (last 2 turns) & JSONL audit trail                 |
+------------------------------------------------------------------------------------+
```

### Available Tools

1. **`query_wazuh_alerts`**: Filters Wazuh alerts by severity level (`min_level`), lookback window (`minutes`, e.g. `60` for 1h, `1440` for 24h), and optional keyword across descriptions, groups, MITRE ATT&CK IDs/tactics, or services (`jellyfin`, `yara`, `sshd`).
2. **`query_npm_logs`**: Aggregates Nginx Proxy Manager reverse-proxy access logs by lookback window (`minutes`) and HTTP status code (`status_filter`), returning top client IPs, hosts, paths, and user agents.
3. **`investigate_ip`**: Validates a single IPv4/IPv6 address and correlates its activity chronologically across **both** Wazuh alerts and NPM access logs (`chronological_timeline` + per-source summaries).

## Security Design Principles

- **Read-Only Telemetry Scope**: The agent only reads log files and never executes host or container mutations.
- **Indirect Prompt-Injection Mitigation**: Untrusted log fields (such as HTTP paths or `User-Agent` headers) are stripped of control characters, length-bounded, and aggregated before entering the LLM context.
- **Strict Dispatcher & Input Clamping**: Only explicitly whitelisted functions in `AVAILABLE_TOOLS` can be invoked. Unknown kwargs are stripped via `inspect.signature`, numeric parameters (`minutes`, `min_level`, `top_n`) are clamped server-side, and IP inputs are validated via Python's `ipaddress` module.
- **Tail-Bounded File Reading**: Log readers seek to the last `LOG_TAIL_MAX_BYTES` (default: 8 MiB) and discard partial boundary lines so large production log files do not exhaust memory or latency budgets.
- **No Secrets in Repository**: Sample logs (`data/sample_logs/`) are generated with timestamps relative to the current UTC time on container startup or script execution; live paths and credentials stay in local `.env` files (ignored by Git).

## Quickstart with Docker (Recommended)

1. **Ensure Ollama is running locally and pull a tool-capable model:**
   ```bash
   ollama pull qwen2.5:3b
   ```

2. **Build and start the container (automatically generates fresh sample logs relative to current UTC time):**
   ```bash
   docker compose up --build -d
   ```

3. **Open the Web UI:**
   Visit `[http://127.0.0.1:8501](http://127.0.0.1:8501)` in your browser.

4. **Stop and clean up:**
   ```bash
   docker compose down
   ```

*(Note: If `host.docker.internal` does not resolve on your Linux Docker setup, set `OLLAMA_BASE_URL=[http://172.17.0.1:11434](http://172.17.0.1:11434)` in a local `.env` file or in your shell before running `docker compose up`.)*

## Local Development & Testing (Without Docker)

1. **Create virtual environment and install dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Generate fresh sample logs & run offline tests:**
   ```bash
   python3 scripts/generate_sample_logs.py
   PYTHONPATH=src pytest -v
   ```

3. **Run live LLM tool-routing tests (requires local Ollama):**
   ```bash
   RUN_LIVE_LLM=1 PYTHONPATH=src pytest -v
   ```

## Preparing for GitHub Push

Before pushing to GitHub, verify that no `.env` file, virtual environment, or runtime audit logs are tracked:

```bash
PYTHONPATH=src pytest -v && git status
```
