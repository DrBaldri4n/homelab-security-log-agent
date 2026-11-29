#!/usr/bin/env sh
set -eu

if [ "${GENERATE_LOGS_ON_START:-1}" = "1" ]; then
  python3 /app/scripts/generate_sample_logs.py \
    --out-dir "${LOG_SOURCE_DIR:-/app/data/sample_logs}" \
    --scale "${LOG_SCALE:-1}"
fi

exec "$@"
