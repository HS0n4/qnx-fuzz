#!/bin/bash
# run_afl.sh — Chạy fuzzer cho vdev-shmem.so::vdshmem_vwrite
#
# Tốc độ thực tế đo được:
#   Standalone Python (fuzz_standalone.py): ~5000-6000 exec/s (recommended)
#   AFL++ dumb mode (-n):                   ~7 exec/s (chậm do spawn Python mỗi lần)
#
# Standalone fuzzer nhanh hơn AFL++ 800× vì tái dụng harness trong cùng process.
# AFL++ dumb mode chỉ dùng khi cần crash deduplication và AFL++ UI.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
CORPUS="$ROOT/corpus"
CRASHES="$ROOT/crashes"
FINDINGS="$ROOT/findings"

# Kiểm tra corpus
if [ ! -d "$CORPUS" ] || [ -z "$(ls -A "$CORPUS" 2>/dev/null)" ]; then
    echo "[!] Corpus empty. Running gen_corpus.py first..."
    python3 "$ROOT/gen_corpus.py"
fi

mkdir -p "$CRASHES" "$FINDINGS"

echo "=== vdev-shmem.so fuzzer ==="
echo "  Binary  : ${VDEV_SHMEM_SO:-/home/hson/work/QNX/rev_files/vdev-shmem.so.sym}"
echo "  Corpus  : $CORPUS ($(ls "$CORPUS" | wc -l) seeds)"
echo "  Mode    : ${FUZZ_MODE:-full}"
echo "  Jobs    : ${FUZZ_JOBS:-4}"
echo ""

# ── Option A (RECOMMENDED): Standalone Python fuzzer ─────────────────────────
# ~5000-6000 exec/s, crash files saved to crashes/
VDEV_SHMEM_SO="${VDEV_SHMEM_SO:-/home/hson/work/QNX/rev_files/vdev-shmem.so.sym}" \
python3 "$ROOT/fuzz_standalone.py" \
    --mode "${FUZZ_MODE:-full}" \
    --jobs "${FUZZ_JOBS:-4}"

# ── Option B: AFL++ dumb mode (-n) ────────────────────────────────────────────
# Dùng khi cần AFL++ TUI hoặc crash deduplication.
# ~7 exec/s vì phải spawn Python process mỗi lần.
# Uncomment để dùng:
#
# AFL_NO_FORKSRV=1 \
# AFL_SKIP_BIN_CHECK=1 \
# AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
# AFL_SKIP_CPUFREQ=1 \
# VDEV_SHMEM_SO="${VDEV_SHMEM_SO:-/home/hson/work/QNX/rev_files/vdev-shmem.so.sym}" \
# afl-fuzz -n \
#     -i "$CORPUS" \
#     -o "$FINDINGS" \
#     -t 10000 \
#     -- python3 harness_vwrite.py "@@" --mode "${FUZZ_MODE:-full}"
