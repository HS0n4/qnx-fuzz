#!/bin/bash
# run_afl.sh - Target-aware runner for Unicorn-based QNX fuzz harnesses.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"

usage() {
    cat <<EOF
Usage:
  $0 <target>
  $0 -h|--help

Targets:
  shmem
  vioblk
  vionet

Default behavior:
  Runs the standalone mutational fuzzer through target_cli.py.

Environment variables:
  FUZZ_ENGINE   standalone | afl      Default: standalone
  FUZZ_MODE     Target mode override
  FUZZ_JOBS     Worker count for standalone mode      Default: 4

  AFL_BIN       afl-fuzz path                         Default: afl-fuzz
  AFL_TIMEOUT   Per-input timeout in ms               Default: 10000
  AFL_DRIVER    classic | unicornafl                  Default: classic

  PYTHON_BIN    Python interpreter to use

Examples:
  $0 shmem
  FUZZ_MODE=vread $0 shmem
  FUZZ_JOBS=8 $0 vioblk
  FUZZ_ENGINE=afl $0 vioblk
  FUZZ_ENGINE=afl AFL_DRIVER=unicornafl $0 vioblk
EOF
}

PYTHON_BIN="${PYTHON_BIN:-}"
if [ -z "$PYTHON_BIN" ]; then
    if [ -x "$ROOT/.venv/bin/python" ]; then
        PYTHON_BIN="$ROOT/.venv/bin/python"
    elif [ -x "$ROOT/myvenv/bin/python" ]; then
        PYTHON_BIN="$ROOT/myvenv/bin/python"
    else
        PYTHON_BIN="python3"
    fi
fi

TARGET="${1:-}"
case "${TARGET:-}" in
    -h|--help)
        usage
        exit 0
        ;;
    "")
        usage
        exit 1
        ;;
esac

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
