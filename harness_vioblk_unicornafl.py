#!/usr/bin/env -S uv run --script
"""
harness_vioblk_unicornafl.py - Experimental UnicornAFL persistent harness for vioblk.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys

import unicornafl
from unicorn import UC_ERR_OK

from oracle_common import OracleFinding
from harness_vioblk import VioblkHarness


log = logging.getLogger("harness_vioblk_unicornafl")


class VioblkAflState:
    def __init__(self, harness: VioblkHarness):
        self.harness = harness
        self.last_exception: Exception | None = None
        self.last_input_accepted = False


def place_input_callback(uc, input_bytes, persistent_round, state: VioblkAflState):
    state.last_exception = None
    try:
        state.last_input_accepted = state.harness.prepare_input(bytes(input_bytes))
        return state.last_input_accepted
    except Exception as exc:
        state.last_exception = exc
        state.last_input_accepted = False
        return False


def validate_crash_callback(uc, unicorn_result, input_bytes, persistent_round, state: VioblkAflState):
    if state.last_exception is not None:
        return not isinstance(state.last_exception, OracleFinding)
    if not state.last_input_accepted:
        return False
    try:
        state.harness.run_oracles()
        state.last_exception = None
    except OracleFinding as exc:
        state.last_exception = exc
        return False
    except Exception as exc:
        state.last_exception = exc
        return True
    if state.last_exception is None:
        return unicorn_result != UC_ERR_OK
    return not isinstance(state.last_exception, OracleFinding)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", nargs="?", default=None)
    parser.add_argument("--mode", choices=["vwrite", "vread", "full"], default="full")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--persistent-iters", type=int, default=int(os.environ.get("AFL_PERSISTENT_ITERS", "100")))
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    harness = VioblkHarness(mode=args.mode)
    harness.setup()

    # Standalone mode keeps parity with the legacy harness for replay/debugging.
    if args.input or "__AFL_SHM_ID" not in os.environ:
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

    state = VioblkAflState(harness)
    try:
        unicornafl.uc_afl_fuzz(
            harness.mu,
            None,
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
