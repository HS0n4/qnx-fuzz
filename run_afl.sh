#!/bin/bash
# run_afl.sh - Target-aware runner for Unicorn-based QNX fuzz harnesses.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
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
    CMD=(python3 "$ROOT/target_cli.py" afl-run "$TARGET" --timeout "$TIMEOUT" --afl-bin "$AFL_BIN")
else
    JOBS="${FUZZ_JOBS:-4}"
    CMD=(python3 "$ROOT/target_cli.py" run "$TARGET" --jobs "$JOBS")
fi

if [ -n "$MODE" ]; then
    CMD+=(--mode "$MODE")
fi

"${CMD[@]}"
