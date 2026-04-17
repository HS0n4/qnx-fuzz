#!/bin/bash
# run_afl.sh - Target-aware runner for Unicorn-based QNX fuzz harnesses.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
PYTHON_BIN="${PYTHON_BIN:-}"
if [ -z "$PYTHON_BIN" ] && [ -x "$ROOT/myvenv/bin/python" ]; then
    PYTHON_BIN="$ROOT/myvenv/bin/python"
fi
if [ -z "$PYTHON_BIN" ]; then
    PYTHON_BIN="python3"
fi

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
    echo "Usage: $0 [shmem|vioblk|vionet]"
    exit 1
fi

MODE="${FUZZ_MODE:-}"
ENGINE="${FUZZ_ENGINE:-standalone}"

if [ "$ENGINE" = "afl" ]; then
    TIMEOUT="${AFL_TIMEOUT:-10000}"
    AFL_BIN="${AFL_BIN:-afl-fuzz}"
    DRIVER="${AFL_DRIVER:-classic}"
    CMD=("$PYTHON_BIN" "$ROOT/target_cli.py" afl-run --driver "$DRIVER" --timeout "$TIMEOUT" --afl-bin "$AFL_BIN" "$TARGET")
else
    JOBS="${FUZZ_JOBS:-4}"
    CMD=("$PYTHON_BIN" "$ROOT/target_cli.py" run "$TARGET" --jobs "$JOBS")
fi

if [ -n "$MODE" ]; then
    CMD+=(--mode "$MODE")
fi

"${CMD[@]}"
