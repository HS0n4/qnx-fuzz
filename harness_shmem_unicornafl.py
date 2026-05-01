#!/usr/bin/env python3
"""
harness_shmem_unicornafl.py - AFL++ harness for shmem via file-based input.

Uses unicornafl's uc_afl_fuzz with @@-based input.
Falls back to standalone mode when not running under AFL++.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys

import unicornafl
from unicorn import UC_ERR_OK
from unicorn.x86_const import UC_X86_REG_RIP

from oracle_common import OracleFinding
from harness_shmem import ShmemHarness


log = logging.getLogger("harness_shmem_unicornafl")


class ShmemAflState:
    def __init__(self, harness: ShmemHarness):
        self.harness = harness
        self.last_exception: Exception | None = None
        self.last_input_accepted = False


def place_input_callback(uc, input_bytes, persistent_round, state: ShmemAflState):
    state.last_exception = None
    try:
        state.last_input_accepted = state.harness.prepare_input(bytes(input_bytes))
    except Exception as exc:
        state.last_exception = exc
        state.last_input_accepted = False
    return True


def validate_crash_callback(uc, unicorn_result, input_bytes, persistent_round, state: ShmemAflState):
    if not state.last_input_accepted:
        return False
    if state.last_exception is not None:
        is_oracle = isinstance(state.last_exception, OracleFinding)
        return not is_oracle
    try:
        state.harness.run_oracles()
    except OracleFinding:
        return False
    except Exception:
        return True
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", nargs="?", default=None)
    parser.add_argument("--mode", choices=["factory", "data", "vread", "full"], default="full")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--persistent-iters", type=int, default=int(os.environ.get("AFL_PERSISTENT_ITERS", "100")))
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    harness = ShmemHarness(mode=args.mode)
    harness.setup()

    if "__AFL_SHM_ID" not in os.environ:
        if args.input:
            with open(args.input, "rb") as f:
                data = f.read()
        else:
            data = sys.stdin.buffer.read()
        try:
            harness.run(data)
            return 0
        except Exception as exc:
            print(f"[CRASH] {exc}", file=sys.stderr)
            return 1

    harness._afl_mode = True
    state = ShmemAflState(harness)
    input_file = args.input if args.input else os.environ.get("AFL_INPUT_FILE")
    try:
        unicornafl.uc_afl_fuzz(
            harness.mu,
            input_file,
            place_input_callback,
            [harness.sentinel],
            validate_crash_callback=validate_crash_callback,
            always_validate=True,
            persistent_iters=args.persistent_iters,
            data=state,
        )
    except Exception as exc:
        print(f"[AFL] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
