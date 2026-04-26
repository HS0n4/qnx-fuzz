# QNX Fuzz Cheatsheet

## Setup

```bash
cd /home/hson/work/QNX/exploit_research/qnx-fuzz
./setup.sh
```

## Verify / Inspect

### List targets

```bash
python3 target_cli.py list-targets
```

### Describe a target

```bash
python3 target_cli.py describe shmem
python3 target_cli.py describe vioblk
python3 target_cli.py describe vionet
```

### Verify binaries

```bash
python3 target_cli.py verify-binaries
```

### Generate corpora

```bash
python3 target_cli.py generate-corpora
```

## Smoke Tests

```bash
python3 harness_shmem.py corpus_shmem/factory_create_1page
python3 harness_vioblk.py corpus_vioblk/vwrite_normal
python3 harness_vionet.py corpus_vionet/vwrite_normal
```

Debug:

```bash
python3 harness_shmem.py corpus_shmem/factory_create_1page --debug
python3 harness_vioblk.py corpus_vioblk/vwrite_normal --debug
python3 harness_vionet.py corpus_vionet/vwrite_normal --debug
```

## Standalone Fuzzing

### Default

```bash
./run_afl.sh shmem
./run_afl.sh vioblk
./run_afl.sh vionet
```

### Set mode

```bash
FUZZ_MODE=factory ./run_afl.sh shmem
FUZZ_MODE=data    ./run_afl.sh shmem
FUZZ_MODE=vread   ./run_afl.sh shmem

FUZZ_MODE=vwrite  ./run_afl.sh vioblk
FUZZ_MODE=vread   ./run_afl.sh vioblk

FUZZ_MODE=vwrite  ./run_afl.sh vionet
FUZZ_MODE=vread   ./run_afl.sh vionet
```

### Set worker count

```bash
FUZZ_JOBS=8 ./run_afl.sh shmem
```

## AFL++

### Classic AFL

```bash
FUZZ_ENGINE=afl ./run_afl.sh shmem
FUZZ_ENGINE=afl ./run_afl.sh vioblk
FUZZ_ENGINE=afl ./run_afl.sh vionet
```

### UnicornAFL

Only wired for `vioblk`:

```bash
FUZZ_ENGINE=afl AFL_DRIVER=unicornafl ./run_afl.sh vioblk
```

Optional knobs:

```bash
AFL_BIN=afl-fuzz
AFL_TIMEOUT=10000
```

## Target Modes

### `shmem`

Allowed modes:

- `factory`
- `data`
- `vread`
- `full`

### `vioblk`

Allowed modes:

- `vwrite`
- `vread`
- `full`

### `vionet`

Allowed modes:

- `vwrite`
- `vread`
- `full`

## Input Schemas

Shared schema file:

- [input_schema.py](./input_schema.py)

Kinds:

- `MmioInput`
- `ControlInput`
- `PulseInput`
- `ShmemWriteInput`

## Important `shmem` Selector Semantics

This is the easiest target to misuse.

In `harness_shmem.py`:

- `0x00..0x0f` -> `vwrite`
- `0x80..0xff` -> `vread`
- `0x20` -> `control`
- `0x40` -> `pulse`

For `shmem vread`:

- `cookie = selector & 0x7f`
- `0x90 -> cookie 0x10`
- `0x91 -> cookie 0x11`

Do **not** assume `shmem` uses the same selector layout as `vioblk` / `vionet`.

## Replay / Programmatic Use

Main orchestrator:

- [target_cli.py](./target_cli.py)

Core function:

- `execute_input(target, mode, data)`

This is the clean way to replay one testcase with a fresh harness.

## Outputs

Standalone/AFL writes:

- crashes -> `crashes/<target>/`
- findings -> `findings/<target>/`

Artifacts:

- `.bin` = raw testcase
- `.json` = manifest / metadata

## Tests

Run regression tests:

```bash
./myvenv/bin/python -m unittest discover -s tests -v
```

Run one test class:

```bash
./myvenv/bin/python -m unittest tests.test_regressions.ShmemVreadBoundsTests -v
```

## Practical Guidance

### Use this when:

- you want to debug path reachability
- you want to replay a fuzz input deterministically
- you want to write small regression tests for root cause

### Do not assume this means:

- behavior is identical to QNX real runtime
- every finding equals real exploitability
- a Unicorn-only result is enough for a disclosure claim

## Files To Know

- [targets.py](./targets.py): target registry
- [target_cli.py](./target_cli.py): main CLI
- [emu_core.py](./emu_core.py): Unicorn core, heap, snapshot, coverage
- [fuzz_standalone.py](./fuzz_standalone.py): standalone mutational loop
- [harness_shmem.py](./harness_shmem.py): `shmem` model
- [harness_vioblk.py](./harness_vioblk.py): `vioblk` model
- [harness_vionet.py](./harness_vionet.py): `vionet` model
- [target_oracles.py](./target_oracles.py): oracle logic
- [QNX_FUZZ_ARCHITECTURE.md](./QNX_FUZZ_ARCHITECTURE.md): full architecture doc
