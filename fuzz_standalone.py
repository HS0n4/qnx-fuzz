#!/usr/bin/env python3
"""
fuzz_standalone.py — Simple coverage-naive fuzzer for vdev-shmem.so vdshmem_vwrite.
Runs without AFL++: mutates corpus seeds, calls the harness, saves crashes.

Usage:
  python3 fuzz_standalone.py [--mode full|factory|data] [--jobs N]
"""

import os
import sys
import time
import random
import struct
import signal
import hashlib
import argparse
import traceback
import multiprocessing
from pathlib import Path

# ── Import harness ────────────────────────────────────────────────────────────
sys.path.insert(0, str(Path(__file__).parent))
from harness_vwrite import ShmemHarness

CORPUS_DIR  = Path(__file__).parent / "corpus"
CRASHES_DIR = Path(__file__).parent / "crashes"
CRASHES_DIR.mkdir(exist_ok=True)

# ── Mutators ─────────────────────────────────────────────────────────────────

def mutate(data: bytes, rng: random.Random) -> bytes:
    data = bytearray(data)
    if not data:
        return bytes(data)

    n = rng.randint(1, max(1, len(data) // 4 + 1))
    for _ in range(n):
        op = rng.randint(0, 7)
        if op == 0:   # bit flip
            pos = rng.randrange(len(data))
            data[pos] ^= 1 << rng.randint(0, 7)
        elif op == 1: # byte set
            pos = rng.randrange(len(data))
            data[pos] = rng.randint(0, 255)
        elif op == 2: # interesting byte
            pos = rng.randrange(len(data))
            data[pos] = rng.choice([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff])
        elif op == 3: # interesting word
            if len(data) >= 2:
                pos = rng.randrange(len(data) - 1)
                val = rng.choice([0x0000, 0x0001, 0x7fff, 0x8000, 0xfffe, 0xffff])
                struct.pack_into("<H", data, pos, val)
        elif op == 4: # interesting dword
            if len(data) >= 4:
                pos = rng.randrange(len(data) - 3)
                val = rng.choice([0, 1, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff])
                struct.pack_into("<I", data, pos, val)
        elif op == 5: # insert byte
            pos = rng.randrange(len(data) + 1)
            data.insert(pos, rng.randint(0, 255))
        elif op == 6: # delete byte
            if len(data) > 1:
                pos = rng.randrange(len(data))
                del data[pos]
        elif op == 7: # splice two seeds — handled outside
            pass
    return bytes(data)


def splice(a: bytes, b: bytes, rng: random.Random) -> bytes:
    if not a or not b:
        return a or b
    pivot_a = rng.randrange(len(a))
    pivot_b = rng.randrange(len(b))
    return a[:pivot_a] + b[pivot_b:]


# ── Fuzzer loop ───────────────────────────────────────────────────────────────

def worker(worker_id: int, mode: str, seed: int):
    rng = random.Random(seed)
    harness = ShmemHarness(mode=mode)
    harness.setup()

    corpus = [f.read_bytes() for f in sorted(CORPUS_DIR.iterdir()) if f.is_file()]
    if not corpus:
        print(f"[!] worker {worker_id}: corpus empty", flush=True)
        return

    execs  = 0
    crashes = 0
    start  = time.time()

    def save_crash(data: bytes, exc: Exception):
        nonlocal crashes
        h = hashlib.md5(data).hexdigest()[:8]
        p = CRASHES_DIR / f"crash_{worker_id}_{h}.bin"
        p.write_bytes(data)
        print(f"[!] W{worker_id} CRASH #{crashes}: {exc} → {p}", flush=True)
        crashes += 1

    while True:
        # Pick a seed to mutate
        base = rng.choice(corpus)
        if len(corpus) > 1 and rng.random() < 0.2:
            other = rng.choice(corpus)
            data  = splice(base, other, rng)
        else:
            data = mutate(base, rng)

        try:
            harness.run(data)
        except Exception as e:
            save_crash(data, e)
        finally:
            execs += 1

        if execs % 1000 == 0:
            elapsed = time.time() - start
            speed   = execs / elapsed if elapsed > 0 else 0
            print(f"[*] W{worker_id}: {execs} execs | {speed:.0f} exec/s | {crashes} crashes",
                  flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode",  choices=["factory", "data", "full"], default="full")
    parser.add_argument("--jobs",  type=int, default=1)
    parser.add_argument("--seed",  type=int, default=0x1337)
    args = parser.parse_args()

    print(f"[*] Standalone fuzzer: mode={args.mode} jobs={args.jobs}")
    print(f"[*] Corpus: {CORPUS_DIR} ({len(list(CORPUS_DIR.iterdir()))} seeds)")
    print(f"[*] Crashes → {CRASHES_DIR}")
    print()

    if args.jobs == 1:
        worker(0, args.mode, args.seed)
    else:
        procs = []
        for i in range(args.jobs):
            p = multiprocessing.Process(target=worker, args=(i, args.mode, args.seed + i))
            p.start()
            procs.append(p)
        try:
            for p in procs:
                p.join()
        except KeyboardInterrupt:
            for p in procs:
                p.terminate()


if __name__ == "__main__":
    main()
