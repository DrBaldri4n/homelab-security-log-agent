FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    OLLAMA_BASE_URL=http://host.docker.internal:11434 \
    OLLAMA_MODEL=qwen2.5:3b \
    LOG_SOURCE_DIR=/app/data/sample_logs \
    AUDIT_LOG_PATH=/app/audit/agent_audit.jsonl \
    GENERATE_LOGS_ON_START=1 \
    LOG_SCALE=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY scripts ./scripts
COPY tests ./tests
COPY pyproject.toml .env.example ./
COPY data/playbooks.json ./data/playbooks.json

COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
    && mkdir -p /app/data/sample_logs /app/audit \
    && python3 /app/scripts/generate_sample_logs.py \
    && useradd --system --uid 10001 --create-home appuser \
    && chown -R appuser:appuser /app /entrypoint.sh

USER appuser

EXPOSE 8501

ENTRYPOINT ["/entrypoint.sh"]
CMD ["uvicorn", "ai_agent.web:app", "--host", "0.0.0.0", "--port", "8501"]
