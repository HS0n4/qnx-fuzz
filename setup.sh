#!/bin/bash
# setup.sh — Cài đặt dependencies cho Qiling-based fuzzing harness
set -euo pipefail

echo "=== vdev-shmem.so Qiling Fuzz Setup ==="

# ── Python dependencies ───────────────────────────────────────────────────────
echo "[1] Installing Python packages..."
pip install qiling unicorn capstone keystone-engine

# ── AFL++ ─────────────────────────────────────────────────────────────────────
if ! command -v afl-fuzz &>/dev/null; then
    echo "[2] Building AFL++..."
    git clone https://github.com/AFLplusplus/AFLplusplus /tmp/aflpp
    make -C /tmp/aflpp distrib
    sudo make -C /tmp/aflpp install
else
    echo "[2] AFL++ already installed: $(afl-fuzz --version 2>&1 | head -1)"
fi

# ── Qiling QNX rootfs ────────────────────────────────────────────────────────
# Qiling needs a rootfs to resolve shared library paths.
# Minimal rootfs: just needs libc and libm stubs.
echo "[3] Setting up minimal QNX rootfs..."

ROOTFS="${QNX_ROOTFS:-/home/hson/work/QNX/repo/rootfs}"

if [ ! -d "$ROOTFS" ]; then
    echo "  WARNING: QNX rootfs not found at $ROOTFS"
    echo "  Creating minimal stub rootfs..."
    mkdir -p "$ROOTFS/lib" "$ROOTFS/usr/lib"
    # Qiling will mock missing symbols — a minimal rootfs just needs the dir structure
    echo "  Created stub at $ROOTFS"
else
    echo "  Found rootfs at $ROOTFS"
fi

# ── Verify binary ─────────────────────────────────────────────────────────────
BINARY="${VDEV_SHMEM_SO:-/home/hson/work/QNX/Hypervisor/vdev-shmem.so}"
echo "[4] Checking target binary..."
if [ -f "$BINARY" ]; then
    echo "  Found: $BINARY"
    file "$BINARY"
    echo "  Size: $(du -sh "$BINARY" | cut -f1)"
else
    echo "  ERROR: Binary not found at $BINARY"
    echo "  Set VDEV_SHMEM_SO env var to correct path"
    exit 1
fi

# ── Generate corpus ───────────────────────────────────────────────────────────
echo "[5] Generating seed corpus..."
python3 "$(dirname "$0")/gen_corpus.py"

echo ""
echo "=== Setup complete ==="
echo ""
echo "Next steps:"
echo "  # Test single run:"
echo "  python3 harness_vwrite.py corpus/factory_create_1page"
echo ""
echo "  # Run AFL++:"
echo "  ./run_afl.sh"
echo ""
echo "  # Debug mode:"
echo "  python3 harness_vwrite.py corpus/factory_create_1page --debug"
