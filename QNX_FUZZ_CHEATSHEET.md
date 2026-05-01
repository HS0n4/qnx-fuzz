# QNX Fuzz Cheatsheet

## Setup (local)

```bash
cd /home/hson/work/QNX/exploit_research/qnx-fuzz
./setup.sh
```

## VPS Setup (from scratch)

### 1. Sync files from local

```bash
# On local machine
rsync -avz --exclude='.venv' --exclude='myvenv' --exclude='findings' --exclude='__pycache__' \
  exploit_research/qnx-fuzz/ user@VPS:~/work/qnx-fuzz/
```

### 2. Install system deps

```bash
# On VPS
sudo apt update && sudo apt install -y build-essential python3 python3-pip git
```

### 3. Build AFL++ from source

```bash
git clone https://github.com/AFLplusplus/AFLplusplus
cd AFLplusplus
make -j$(nproc)
sudo make install
cd ..
```

### 4. Create venv + install Python deps

```bash
cd ~/work/qnx-fuzz
python3 -m venv .venv
.venv/bin/pip install unicorn unicornafl pyelftools capstone keystone-engine setuptools
```

### 5. Replace pip unicornafl with AFLplusplus source build

pip unicornafl (v2.1.0) is broken on Python 3.12+ (`pkg_resources` / `distutils` removed).
The AFLplusplus repo contains a Rust/PyO3 rewrite that works.

```bash
# Build unicornafl from AFLplusplus source
cd ~/AFLplusplus/unicorn_mode/unicornafl
pip install maturin
maturin build --release
pip install target/wheels/unicornafl-*.whl --force-reinstall
```

Or copy pre-built files if available:

```bash
cp AFLplusplus/unicorn_mode/unicornafl/python/unicornafl/__init__.py \
   .venv/lib/python3.*/site-packages/unicornafl/__init__.py
cp AFLplusplus/unicorn_mode/unicornafl/python/unicornafl/unicornafl.abi3.so \
   .venv/lib/python3.*/site-packages/unicornafl/
```

If still using pip unicornafl, patch it:

```bash
.venv/bin/python -c "
import pathlib
p = list(pathlib.Path('.venv').glob('lib/python*/site-packages/unicornafl/unicornafl.py'))[0]
lines = p.read_text().splitlines(keepends=True)
out = []
for line in lines:
    if 'import pkg_resources' in line or 'import distutils' in line: continue
    if 'pkg_resources.resource_filename' in line: out.append('_path_list = [\n'); continue
    if 'distutils.sysconfig' in line: continue
    out.append(line)
p.write_text(''.join(out))
print('OK')
"
```

### 6. Verify

```bash
# REQUIRED: set LD_LIBRARY_PATH so libunicornafl can find libunicorn.so.2
export LD_LIBRARY_PATH="$PWD/.venv/lib/python3.*/site-packages/unicorn/lib:$LD_LIBRARY_PATH"
# Use the actual Python version path, e.g.:
export LD_LIBRARY_PATH="$PWD/.venv/lib/python3.12/site-packages/unicorn/lib:$LD_LIBRARY_PATH"

.venv/bin/python -c "import unicornafl; print('OK')"
```

### 7. Fix core_pattern (avoids AFL++ warning)

```bash
echo core | sudo tee /proc/sys/kernel/core_pattern
```

### 8. Generate corpus + remove bug seeds

```bash
.venv/bin/python target_cli.py generate-corpora
rm -f corpus_shmem/bug1_* corpus_shmem/bug2_* corpus_shmem/bug3_*
```

### 9. Run AFL++ unicornafl (coverage-guided)

```bash
export LD_LIBRARY_PATH="$PWD/.venv/lib/python3.12/site-packages/unicorn/lib:$LD_LIBRARY_PATH"

# Single target, 5 minutes
AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_SKIP_BIN_CHECK=1 \
  timeout 300 afl-fuzz -U -i corpus_shmem -o findings/shmem -t 10000 \
  -- .venv/bin/python harness_shmem_unicornafl.py @@ --mode full

# All 3 targets, 24h, in tmux
tmux new-session -d -s shmem  "cd ~/work/qnx-fuzz && export LD_LIBRARY_PATH=\$PWD/.venv/lib/python3.12/site-packages/unicorn/lib:\$LD_LIBRARY_PATH && AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_SKIP_BIN_CHECK=1 timeout 86400 afl-fuzz -U -i corpus_shmem -o findings/shmem -t 10000 -- .venv/bin/python harness_shmem_unicornafl.py @@ --mode full; exec bash"

tmux new-session -d -s vioblk "cd ~/work/qnx-fuzz && export LD_LIBRARY_PATH=\$PWD/.venv/lib/python3.12/site-packages/unicorn/lib:\$LD_LIBRARY_PATH && AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_SKIP_BIN_CHECK=1 timeout 86400 afl-fuzz -U -i corpus_vioblk -o findings/vioblk -t 10000 -- .venv/bin/python harness_vioblk_unicornafl.py @@ --mode full; exec bash"

tmux new-session -d -s vionet "cd ~/work/qnx-fuzz && export LD_LIBRARY_PATH=\$PWD/.venv/lib/python3.12/site-packages/unicorn/lib:\$LD_LIBRARY_PATH && AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_SKIP_BIN_CHECK=1 timeout 86400 afl-fuzz -U -i corpus_vionet -o findings/vionet -t 10000 -- .venv/bin/python harness_vionet_unicornafl.py @@ --mode full; exec bash"
```

### 10. Monitor + collect results

```bash
# Check status
tmux ls
tmux attach -t shmem   # Ctrl+B D to detach

# AFL overview
afl-whatsup findings/

# After completion: get stats
cat findings/shmem/default/fuzzer_stats
cat findings/vioblk/default/fuzzer_stats
cat findings/vionet/default/fuzzer_stats

# Coverage over time (for thesis plots)
cat findings/shmem/default/plot_data
cat findings/vioblk/default/plot_data
cat findings/vionet/default/plot_data

# Check crashes
ls findings/*/default/crashes/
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

### Classic AFL (no coverage feedback)

```bash
FUZZ_ENGINE=afl ./run_afl.sh shmem
FUZZ_ENGINE=afl ./run_afl.sh vioblk
FUZZ_ENGINE=afl ./run_afl.sh vionet
```

### UnicornAFL (coverage-guided, all targets)

Requires `LD_LIBRARY_PATH` set first (see VPS Setup step 6).

```bash
export LD_LIBRARY_PATH="$PWD/.venv/lib/python3.12/site-packages/unicorn/lib:$LD_LIBRARY_PATH"

# Via afl-fuzz directly
AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_SKIP_BIN_CHECK=1 \
  afl-fuzz -U -i corpus_shmem -o findings/shmem -t 10000 \
  -- .venv/bin/python harness_shmem_unicornafl.py @@ --mode full

# Via run_afl.sh
FUZZ_ENGINE=afl AFL_DRIVER=unicornafl ./run_afl.sh shmem
FUZZ_ENGINE=afl AFL_DRIVER=unicornafl ./run_afl.sh vioblk
FUZZ_ENGINE=afl AFL_DRIVER=unicornafl ./run_afl.sh vionet
```

Optional knobs:

```bash
AFL_BIN=afl-fuzz
AFL_TIMEOUT=10000
AFL_PERSISTENT_ITERS=100   # iterations per fork (default 100)
```

### Troubleshooting

| Problem | Fix |
|---------|-----|
| `pkg_resources` / `distutils` import error | Use unicornafl from AFLplusplus source, or patch (see step 5) |
| `libunicorn.so.2 => not found` | `export LD_LIBRARY_PATH=.venv/lib/python3.*/site-packages/unicorn/lib` |
| Fork server handshake failed | Check `AFL_DEBUG=1` output; likely missing LD_LIBRARY_PATH |
| All seeds crash in dry run | Remove `bug1_*`, `bug2_*`, `bug3_*` from corpus; check `_afl_mode` is set |
| Stability < 100% | Ensure `_mem_err` uses `emu_stop()` not `mem_map()` in AFL mode |
| `core_pattern` error | `echo core \| sudo tee /proc/sys/kernel/core_pattern` |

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
.venv/bin/python -m unittest discover -s tests -v
```

Run one test class:

```bash
.venv/bin/python -m unittest tests.test_regressions.ShmemVreadBoundsTests -v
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
- [harness_shmem_unicornafl.py](./harness_shmem_unicornafl.py): AFL++ unicornafl harness for shmem
- [harness_vioblk_unicornafl.py](./harness_vioblk_unicornafl.py): AFL++ unicornafl harness for vioblk
- [harness_vionet_unicornafl.py](./harness_vionet_unicornafl.py): AFL++ unicornafl harness for vionet
- [target_oracles.py](./target_oracles.py): oracle logic
- [QNX_FUZZ_ARCHITECTURE.md](./QNX_FUZZ_ARCHITECTURE.md): full architecture doc
