# Test Report

Date: 2026-04-17
Repo: `qnx-fuzz`
Plan: [TEST_PLAN.md](./TEST_PLAN.md)

## Summary

The test plan is substantially complete.

- `smoke tests`: passed
- `replay + minimize`: passed
- `oracle / findings`: passed after fixing `vioblk` raw exception classification
- `snapshot isolation`: passed
- `coverage validation`: passed after removing `shmem` nondeterminism
- `AFL++ integration`: passed
- `regression tests`: added and passing
- `throughput upgrade path`: `vioblk` `unicornafl` prototype is working and usable

## Key Fixes

### Artifact / CLI

- `target_cli.py`
  - writes minimized manifests as `<artifact>.json`, including `.min.json`
  - loads artifact context from `<artifact>.json` first, with fallback for older naming
  - supports `afl-run --driver unicornafl`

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

### AFL Runtime

- `run_afl.sh`
  - prefers `myvenv/bin/python`
  - supports `AFL_DRIVER`
- `harness_vioblk_unicornafl.py`
  - adds a `unicornafl` entry path for `vioblk`

### Regression Tests

- `tests/test_regressions.py`
  - input schema round-trips
  - `CoverageTracker.reset()`
  - `matches_expected()`
  - artifact-context loading
  - minimize manifest naming
  - `vioblk/ctrl_setup` replaying as `OracleFinding`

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

`unicornafl` on `vioblk`:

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

Replaying new queue entries from the `unicornafl` run produced only expected outcomes (`ok` or `finding`), with no false crash replay observed.

## Regression Suite

Run with:

```bash
./myvenv/bin/python -m unittest discover -s tests -v
```

Current result:

- `10/10` tests passed

## Recommended Runtime Configuration

- `shmem`: use classic AFL path
- `vioblk`: use `unicornafl` when throughput matters
- `vionet`: keep using the current classic path until a dedicated `unicornafl` driver exists
