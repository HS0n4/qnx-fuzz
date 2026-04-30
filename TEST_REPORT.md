# Test Report

Date: 2026-04-27
Repo: `qnx-fuzz`
Plan: [TEST_PLAN.md](./TEST_PLAN.md)

## Summary

The test plan is substantially complete.

- `smoke tests`: passed
- `replay + minimize`: passed
- `oracle / findings`: passed after fixing `vioblk` raw exception classification
- `snapshot isolation`: passed
- `coverage validation`: passed after removing `shmem` nondeterminism
- `AFL++ integration`: passed (classic + unicornafl)
- `regression tests`: added and passing (18/18)
- `throughput upgrade path`: `unicornafl` persistent harnesses implemented for **all 3 targets** (shmem, vioblk, vionet)
- `unicornafl stability`: all 3 targets at **100.00%** after fixing stale `_fuzz` stream between persistent rounds

## Key Fixes

### Artifact / CLI

- `target_cli.py`
  - writes minimized manifests as `<artifact>.json`, including `.min.json`
  - loads artifact context from `<artifact>.json` first, with fallback for older naming
  - supports `afl-run --driver unicornafl` for **all targets** (dynamic harness lookup via `harness_{name}_unicornafl.py`)

### Oracle / Findings

- `hooks_common.py`
  - `reg_qvm_outff_hook()` accepts a target-specific failure handler
- `harness_vioblk.py`
  - converts `qvm_outff` setup failures into `OracleFinding`
  - adds `prepare_input()` for reuse by the `unicornafl` path

### Determinism / Coverage

- `harness_shmem.py`
  - removes `random()` from `gasp_region_set_soft`
  - derives the branch decision from fuzz input so identical inputs stay deterministic
  - `_restore_snapshot()` now calls `set_fuzz_data(b"")` to reset the fuzz stream between persistent rounds — fixes 86.81% → **100.00% stability** in unicornafl mode (`var_byte_count` dropped from 129 → 0)

### AFL Runtime

- `run_afl.sh`
  - prefers `myvenv/bin/python`
  - supports `AFL_DRIVER`
- `harness_vioblk_unicornafl.py`
  - `unicornafl` persistent entry path for `vioblk`
- `harness_shmem_unicornafl.py` *(new)*
  - `unicornafl` persistent entry path for `shmem`
  - modes: `factory`, `data`, `vread`, `full`
  - `prepare_input()` dispatches control / pulse / vread / factory-vwrite / data-vwrite via `_prime_*` methods
- `harness_vionet_unicornafl.py` *(new)*
  - `unicornafl` persistent entry path for `vionet`
  - modes: `vwrite`, `vread`, `full`

### Regression Tests

- `tests/test_regressions.py`
  - input schema round-trips
  - `CoverageTracker.reset()`
  - `matches_expected()`
  - artifact-context loading
  - minimize manifest naming
  - `vioblk/ctrl_setup` replaying as `OracleFinding`
  - shmem vread bounds / slot indexing (4 cases)

## Validation Results

### Replay / Minimize

- `vioblk` and `vionet` known-good replay cases returned `ok`
- `shmem/factory_create_1page` consistently reproduced `BUG-1 ASLR leak`
- minimizing `shmem/factory_create_1page` reduced the artifact size while preserving the finding

### Oracle / Findings

- `shmem` finding flow passed
- `vioblk/ctrl_setup` now reports:
  - `exception_type = OracleFinding`
  - `finding_title = vioblk qvm_outff failure`
- minimized finding artifacts replay correctly via raw file and manifest

### Snapshot Isolation

Repeated same-process runs were stable for:

- `shmem/factory_create_1page`
- `vioblk/vwrite_normal`
- `vioblk/ctrl_setup`
- `vionet/vwrite_normal`

State restoration checks passed for `_last_mmap`, heap pointer restoration, and snapshot regions.

### Coverage Validation

- `vioblk`: passed
- `vionet`: passed
- `shmem`: initially failed due to randomness, then passed after the deterministic fix

### AFL++

Classic AFL:

- `shmem`: stable and usable
- `vioblk`: stable and usable
- `vionet`: stable and usable

`unicornafl` on `vioblk` (original validation):

- 2-minute run:
  - `execs_done = 341412`
  - `execs_per_sec = 2841.95`
  - `corpus_count = 56`
  - `corpus_found = 14`
  - `saved_crashes = 0`
  - `saved_hangs = 0`
- 5-minute run:
  - `execs_done = 795107`
  - `execs_per_sec = 2643.11`
  - `corpus_count = 56`
  - `corpus_found = 14`
  - `stability = 100.00%`
  - `saved_crashes = 0`
  - `saved_hangs = 0`

`unicornafl` on `shmem` (5-minute run, after determinism fix):

- `execs_done     = 365,760`
- `execs_per_sec  = 2,447.47`
- `corpus_count   = 84`
- `corpus_found   = 15`
- `stability      = 100.00%`
- `var_byte_count = 0`
- `saved_crashes  = 1`
- `saved_hangs    = 0`

Crash replayed as `UcError: Invalid memory read (UC_ERR_READ_UNMAPPED)` at `vdshmem_vread+0x6e` (RIP=`0x102bae`, addr=`0x11`) — null-like pointer dereference in the vread path, distinct from BUG-1. Minimized to 2 bytes.

**Determinism fix applied**: `_fuzz` stream (module-level global) was not reset between persistent rounds. Control/pulse paths skip `set_fuzz_data()`, leaving `_fuzz._pos` at a stale offset. On the next round, `_gasp_rss` and `_guest_cpu_read` hooks read from that offset → different branch decisions → AFL saw variable bitmaps (86.81% stability in initial run). Fix: `set_fuzz_data(b"")` at start of `_restore_snapshot()` → 100.00% stability, `var_byte_count=0`.

`unicornafl` on `vionet` (5-minute run):

- `execs_done     = 536,500`
- `execs_per_sec  = 1,628.13`
- `corpus_count   = 42`
- `corpus_found   = 4`
- `stability      = 100.00%`
- `saved_crashes  = 0`
- `saved_hangs    = 0`
- `cycles_done    = 120`

Replaying new queue entries from all `unicornafl` runs produced only expected outcomes (`ok` or `finding`), with no false crash replay observed.

## Regression Suite

Run with:

```bash
./myvenv/bin/python -m unittest discover -s tests -v
```

Current result:

- `18/18` tests passed

## Recommended Runtime Configuration

| Target | Recommended driver | exec/s | Stability | Notes |
|--------|-------------------|--------|-----------|-------|
| `shmem` | `unicornafl` | 2,447 | **100.00%** | 15 new corpus entries, 1 crash found |
| `vioblk` | `unicornafl` | 2,643 | 100.00% | Validated: stable, 14 corpus entries found |
| `vionet` | `unicornafl` | 1,628 | 100.00% | 4 new corpus entries, fully stable |
