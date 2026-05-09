# AI-Augmented Security Analysis of Inter-VM Communication on QNX Hypervisor

Capstone Project, Ho Chi Minh City University of Technology (HCMUT), 2026

This repository contains the local fuzzing, replay, and triage framework used in our security analysis of the QNX Hypervisor 2.2 inter-VM communication stack. The current codebase focuses on Unicorn-based emulation of QNX virtual-device binaries, seed corpus generation, oracle-driven bug classification, and AFL++ or UnicornAFL execution for reproducible offline analysis.

The repository is a focused analysis component of the broader capstone workflow. Rather than packaging a full guest-image or QNX deployment pipeline, it provides Python harnesses and tooling to exercise extracted QNX device binaries such as shared-memory and VirtIO backends in a controlled local environment.

## Authors

- Dương Hoàng Khôi (2211672)
- Thịnh Trần Khánh Linh (2211862)
- Trương Anh Khôi (2211701)
- Mai Hải Sơn (2212940)

Academic Advisor: TS. Nguyễn An Khương (HCMUT)

## Overview

The repository assembles a local QNX virtual-device fuzzing pipeline around three emulated targets:

- `shmem` for shared-memory device paths
- `vioblk` for VirtIO block device paths
- `vionet` for VirtIO network device paths

Supporting scripts and modules provide:

- target registration and metadata management
- Unicorn-based harness setup and snapshot restore
- seed corpus generation for each target
- standalone fuzzing and AFL++ integration
- replay and testcase minimization workflows
- oracle-based finding classification

## Repository Structure

| Path | Contents |
|------|----------|
| `target_cli.py` | Main CLI for target discovery, verification, fuzzing, replay, and minimization |
| `targets.py` | Central registry for supported targets, modes, corpus paths, and binary locations |
| `emu_core.py` | Shared Unicorn emulation core, ELF loading, snapshotting, and coverage tracking |
| `harness_shmem.py`, `harness_vioblk.py`, `harness_vionet.py` | Target-specific standalone harnesses |
| `harness_*_unicornafl.py` | Persistent UnicornAFL harness entry points |
| `gen_corpus_*.py` | Seed corpus generators for each target |
| `hooks_common.py`, `mock_qnx.py` | Common hook helpers and mocked QNX runtime behavior |
| `oracle_common.py`, `oracle_registry.py`, `target_oracles.py` | Oracle and finding-classification logic |
| `tests/` | Regression tests for schema, CLI, coverage, and target behavior |
| `QNX_FUZZ_ARCHITECTURE.md` | Internal architecture notes for the framework |
| `QNX_FUZZ_CHEATSHEET.md` | Command and workflow cheat sheet |
| `TEST_PLAN.md`, `TEST_REPORT.md` | Validation plan and recorded test results |
| `setup.sh`, `run_afl.sh` | Environment bootstrap and fuzz runner scripts |

## Target Binaries

This repository does not include the proprietary QNX virtual-device binaries. By default, the framework expects the following files under `bin_files/`:

- `bin_files/vdev-shmem.so.sym`
- `bin_files/vdev-virtio-blk.so.sym`
- `bin_files/vdev-virtio-net.so.sym`

These paths can also be overridden with environment variables:

- `VDEV_SHMEM_SO`
- `VDEV_VIOBLK_SO`
- `VDEV_VIONET_SO`

## Supported Modes

| Target | Modes |
|--------|-------|
| `shmem` | `factory`, `data`, `vread`, `full` |
| `vioblk` | `vwrite`, `vread`, `full` |
| `vionet` | `vwrite`, `vread`, `full` |

## Prerequisites

- Linux host with Python `3.11+`
- Target QNX `.so` binaries prepared separately under the appropriate license
- `python3`, `pip`, and standard native build tools needed by Python packages
- Optional `AFL++` installation for guided fuzzing runs

Python dependencies used by the framework include:

- `unicorn`
- `unicornafl`
- `pyelftools`
- `capstone`
- `keystone-engine`
- `setuptools`

## Getting Started

Clone the repository:

```bash
git clone <repository-url>
cd qnx-fuzz
```

Install dependencies and generate the initial seed corpora:

```bash
./setup.sh
```

Provide the required QNX binaries, then verify that all targets resolve correctly:

```bash
python3 target_cli.py verify-binaries
python3 target_cli.py list-targets
python3 target_cli.py describe shmem
```

## Running the Fuzzer

Run the standalone mutational engine:

```bash
./run_afl.sh shmem
./run_afl.sh vioblk
./run_afl.sh vionet
```

Run the AFL++ path explicitly:

```bash
FUZZ_ENGINE=afl ./run_afl.sh shmem
FUZZ_ENGINE=afl AFL_DRIVER=unicornafl ./run_afl.sh vioblk
FUZZ_ENGINE=afl AFL_DRIVER=unicornafl ./run_afl.sh vionet
```

Run target-specific commands through the CLI:

```bash
python3 target_cli.py generate-corpora
python3 target_cli.py run shmem --mode full --jobs 4
python3 target_cli.py run vioblk --mode vwrite --jobs 4
python3 target_cli.py run vionet --mode full --jobs 4
```

## Replay and Minimization

Replay a testcase or a manifest-backed artifact:

```bash
python3 target_cli.py replay findings/shmem/<artifact>.json
python3 target_cli.py replay crashes/vioblk/<artifact> --target vioblk --mode full
```

Minimize a reproducing testcase while preserving the observed outcome:

```bash
python3 target_cli.py minimize findings/shmem/<artifact>.json
python3 target_cli.py minimize crashes/vionet/<artifact> --target vionet --mode full --kind crash
```

## Validation Status

According to [TEST_REPORT.md](./TEST_REPORT.md), the current framework status is:

- smoke tests passed
- replay and minimization passed
- oracle and finding classification passed
- snapshot isolation passed
- coverage validation passed
- AFL++ integration passed for both classic and `unicornafl` drivers
- regression suite passed with `18/18` tests

## Reproducibility

| Component | Self-contained | Notes |
|-----------|----------------|-------|
| Harness framework | Yes | Python code and docs are tracked in this repository |
| Seed corpus generation | Yes | Corpus generators are included for all supported targets |
| Replay and minimization workflow | Yes | Artifact and manifest handling are implemented locally |
| AFL++ integration | Partial | Requires external AFL++ installation |
| Target binary analysis | No | Requires proprietary QNX binaries not included here |
| Full hypervisor deployment validation | No | Must be performed separately in a licensed QNX environment |

## Disclosure Status

Any vulnerability findings derived from this project should be handled through a coordinated disclosure process. Public proof-of-concept material may be withheld depending on vendor review and remediation status.

## License


## Citation


```
