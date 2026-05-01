#!/bin/bash
# setup.sh - Install dependencies and generate seed corpora for Unicorn harnesses.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"

echo "=== Unicorn Fuzz Setup ==="

echo "[1] Installing Python packages..."
pip install unicorn pyelftools capstone keystone-engine unicornafl setuptools

if ! command -v afl-fuzz >/dev/null 2>&1; then
    echo "[2] AFL++ not found."
    echo "    Install it manually if you need AFL++ TUI or crash management."
else
    echo "[2] AFL++ already installed: $(afl-fuzz --version 2>&1 | head -1)"
fi

echo "[3] Verifying target binaries..."
python3 "$ROOT/target_cli.py" verify-binaries
for target in shmem vioblk vionet; do
    binary="$(python3 "$ROOT/target_cli.py" describe "$target" --field binary_path)"
    file "$binary"
done

echo "[4] Generating seed corpora..."
python3 "$ROOT/target_cli.py" generate-corpora

echo
echo "=== Setup complete ==="
echo
echo "Quick smoke tests:"
echo "  python3 $ROOT/harness_shmem.py $ROOT/corpus_shmem/factory_create_1page"
echo "  python3 $ROOT/harness_vioblk.py $ROOT/corpus_vioblk/vwrite_normal"
echo "  python3 $ROOT/harness_vionet.py $ROOT/corpus_vionet/vwrite_normal"
echo
echo "Standalone fuzzing:"
echo "  $ROOT/run_afl.sh shmem"
echo "  $ROOT/run_afl.sh vioblk"
echo "  $ROOT/run_afl.sh vionet"
echo
echo "Debug mode:"
echo "  python3 $ROOT/harness_shmem.py $ROOT/corpus_shmem/factory_create_1page --debug"
echo "  python3 $ROOT/harness_vioblk.py $ROOT/corpus_vioblk/vwrite_normal --debug"
echo "  python3 $ROOT/harness_vionet.py $ROOT/corpus_vionet/vwrite_normal --debug"
