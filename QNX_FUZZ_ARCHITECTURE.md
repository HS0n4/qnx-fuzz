# QNX Fuzz Architecture

## Mục tiêu

`qnx-fuzz` là một bộ harness dựa trên Unicorn để fuzz và replay các binary QNX virtual-device trong môi trường giả lập cục bộ.

Mục tiêu chính:

- load target ELF vào Unicorn
- mock các dependency QNX / qvm external
- dựng state nội bộ đủ để entrypoint chạy
- chạy testcase lặp lại với snapshot restore
- phân loại kết quả thành:
  - `ok`
  - `crash`
  - `finding` (oracle-driven)

Mục tiêu không phải:

- thay thế xác minh trên QNX thật
- mô phỏng hoàn chỉnh qvm/hypervisor runtime
- tự động chứng minh exploitability ngoài phạm vi model hiện có

---

## Thành phần chính

### 1. Target Registry

File: [targets.py](./targets.py)

`TargetSpec` là registry trung tâm cho từng target:

- harness module/class
- corpus dir
- crashes dir
- findings dir
- default mode
- allowed modes
- generator script
- binary env var / default path

Hiện có 3 target:

- `shmem`
- `vioblk`
- `vionet`

Mỗi target có mode riêng:

- `shmem`: `factory`, `data`, `vread`, `full`
- `vioblk`: `vwrite`, `vread`, `full`
- `vionet`: `vwrite`, `vread`, `full`

`targets.py` là source of truth cho:

- target name hợp lệ
- mode hợp lệ
- file binary sẽ được load

---

### 2. CLI Điều Phối

File: [target_cli.py](./target_cli.py)

CLI này là lớp điều phối dùng registry để:

- list target
- describe metadata
- verify binaries
- generate corpora
- run standalone fuzzing
- run AFL++
- replay/minimize artifacts thông qua manifest

Hàm quan trọng:

- `execute_input(target, mode, data)`
  - tạo harness mới
  - `setup()`
  - `run(data)`
  - trả `ok/crash/finding`

Artifact model:

- `.bin` chứa raw testcase
- `.json` cạnh artifact chứa:
  - `target`
  - `mode`
  - `artifact_kind`
  - `exception_type`
  - `finding` metadata nếu là oracle finding

---

### 3. Emulator Core

File: [emu_core.py](./emu_core.py)

Đây là nền chung cho mọi harness.

Thành phần:

- `ElfLoader`
  - đọc ELF
  - map các segment `PT_LOAD`
  - apply relocations sang stub/data vars

- `FakeHeap`
  - heap giả trong Unicorn
  - dùng để cấp phát object nội bộ/hook buffers

- `StubManager`
  - cấp địa chỉ fake cho symbol external
  - mỗi stub chỉ là `ret`, còn behavior nằm ở hook dispatcher

- `EmuSnapshot`
  - chụp heap + một số extra regions
  - restore lại cho từng testcase

- `CoverageTracker`
  - edge coverage trong process
  - nếu có `__AFL_SHM_ID`, attach vào AFL shared bitmap

- `BaseHarness`
  - load binary
  - map stack/heap/sentinel
  - build/apply stubs
  - save/restore snapshot
  - cung cấp helper gọi entrypoint

Điểm quan trọng:

- Standalone fuzz worker giữ **một harness sống lâu**
- mỗi testcase reset qua `restore_snapshot()`
- điều này nhanh hơn tạo lại emulator mỗi vòng

---

### 4. Harness Mỗi Target

Files:

- [harness_shmem.py](./harness_shmem.py)
- [harness_vioblk.py](./harness_vioblk.py)
- [harness_vionet.py](./harness_vionet.py)

Mỗi harness có cùng pattern:

1. khai báo offset/function addresses
2. khai báo memory layout giả
3. build hook dispatch cho external symbols
4. dựng state nội bộ (`vdev`, state structs, queues, conns, globals)
5. `save_snapshot()`
6. `run(data)` decode input rồi gọi entrypoint phù hợp

Harness là nơi encode:

- target-specific semantics
- selector mapping
- object layout assumptions
- mock behavior cho QNX/qvm APIs

Nếu muốn sửa fidelity của target, thường phải sửa harness chứ không phải `fuzz_standalone.py`.

---

### 5. Hook Helpers

File: [hooks_common.py](./hooks_common.py)

Chứa helper dùng chung:

- `reg_return_zero`
- `reg_heap_alloc_hooks`
- `reg_errno_hooks`
- `reg_qvm_outff_hook`
- `reg_guest_helpers`
- `reg_pthread_hooks`
- `reg_clock_gettime_hook`

Nhưng nhiều harness, đặc biệt `shmem`, còn tự hook thủ công nhiều symbol để mô hình behavior sát hơn target đó.

---

### 6. Input Schema

File: [input_schema.py](./input_schema.py)

Schema chung:

- `MmioInput`
- `ControlInput`
- `PulseInput`
- `ShmemWriteInput`

Lưu ý quan trọng:

- schema chung không tự định nghĩa semantics cho từng target
- ý nghĩa của `selector` là do từng harness diễn giải

Ví dụ:

- `vioblk` / `vionet`: `selector` quyết định `vwrite` vs `vread`
- `shmem`: selector mapping là custom hơn, xem phần riêng bên dưới

---

### 7. Oracle / Findings

Files:

- [oracle_common.py](./oracle_common.py)
- [oracle_registry.py](./oracle_registry.py)
- [target_oracles.py](./target_oracles.py)

`OracleFinding` là exception có cấu trúc, dùng để nói:

- testcase đã trigger một invariant/finding mong muốn
- đây không phải crash raw

Phân loại kết quả:

- exception thường -> `crash`
- `OracleFinding` -> `finding`
- không exception -> `ok`

Điều này rất quan trọng vì:

- `finding` không đồng nghĩa với exploit thật
- nó chỉ có nghĩa testcase khớp tiêu chí oracle của harness

---

## Luồng chạy end-to-end

### Setup

Script: [setup.sh](./setup.sh)

Nó làm:

1. cài Python deps
2. kiểm tra `afl-fuzz`
3. verify target binaries
4. generate seed corpora

Đây là bước nên chạy đầu tiên trong môi trường mới.

---

### Smoke Test

Ví dụ:

```bash
python3 harness_shmem.py corpus_shmem/factory_create_1page
python3 harness_vioblk.py corpus_vioblk/vwrite_normal
python3 harness_vionet.py corpus_vionet/vwrite_normal
```

Với `--debug`, harness sẽ log nhiều hơn.

---

### Replay Một Input

CLI hoặc test code sẽ gọi:

1. load target spec
2. tạo harness
3. `setup()`
4. `run(data)`

Hàm này nằm ở `execute_input()` trong [target_cli.py](./target_cli.py).

Nếu bạn muốn replay sạch và cô lập từng input, đây là cách đúng nhất.

---

### Standalone Fuzzing

Script: [run_afl.sh](./run_afl.sh)

Mặc định:

- `FUZZ_ENGINE=standalone`
- gọi `target_cli.py run ...`
- bên dưới dùng [fuzz_standalone.py](./fuzz_standalone.py)

Standalone fuzzer:

- load corpus
- mutate / splice
- chạy testcase
- ghi `crash` hoặc `finding`
- in throughput định kỳ

Quan trọng:

- nó không có triage coverage phức tạp
- nó dùng corpus hiện có như seed source
- nó phù hợp để phát hiện testcase gây crash/finding nhanh cục bộ

---

### AFL++

Nếu đặt:

```bash
FUZZ_ENGINE=afl ./run_afl.sh <target>
```

CLI sẽ gọi `afl-run`.

Mode hỗ trợ:

- classic AFL trên mọi target
- `unicornafl` hiện chỉ wired cho `vioblk`

Lưu ý:

- classic path set `AFL_NO_FORKSRV=1`
- `unicornafl` là đường tối ưu hiệu năng riêng

---

## `shmem` Semantics

Đây là target dễ dùng sai nhất.

File: [harness_shmem.py](./harness_shmem.py)

### Entrypoints

- `vdshmem_vwrite`
- `vdshmem_vread`
- `vdshmem_control`
- `vdshmem_pulse`

### Selector Mapping

Trong `shmem`, `selector` có nghĩa:

- `0x00..0x0f` -> `vwrite`
- `0x80..0xff` -> `vread`
  - `cookie = selector & 0x7f`
  - ví dụ:
    - `0x90 -> cookie 0x10`
    - `0x91 -> cookie 0x11`
- `0x20` -> `control`
- `0x40` -> `pulse`

Điều này khác với `vioblk/vionet`.

### `shmem` Mode

- `factory`
  - chỉ chạy factory-page write path
- `data`
  - chỉ chạy data/control-page write path
- `vread`
  - chỉ chạy `vdshmem_vread`
- `full`
  - chạy theo selector

### State Model

`shmem` harness dựng giả:

- `shmem_hdr`
- `hyp_shm`
- `client_connection`
- `conns[]`
- `shmem_state`
- `vdev`

Harness hiện còn seed:

- `nconns = 1`
- nhưng `conns[1]` chứa object hợp lệ thứ hai

Mục đích là để regression test chứng minh OOB slot access theo `cookie` mà không cần QNX thật.

Điều này hữu ích cho nghiên cứu root cause, nhưng cũng có nghĩa:

- đừng diễn giải output của harness như thể đó là heap layout thật của target production

---

## Cách hiểu đúng về findings

Ví dụ `ShmemBug1Oracle` hiện quét `_last_mmap` và raise finding nếu thấy heap pointer trong guest-readable shmem.

Điều này có nghĩa:

- finding phản ánh **mô hình hiện tại của harness**
- không tự động là bằng chứng runtime trên QNX thật

Vì vậy:

- dùng oracle để triage testcase
- nhưng phải luôn đối chiếu lại với decompile / target thật trước khi đưa vào report

---

## Cách dùng đúng theo mục đích

### Muốn debug một testcase cụ thể

- chạy harness trực tiếp
- dùng `--debug`
- hoặc import harness trong script/test rồi gọi `setup()` + `run(data)`

### Muốn replay artifact sạch

- dùng `target_cli.py`
- hoặc `execute_input()`

### Muốn fuzz cục bộ nhanh

- dùng `./run_afl.sh <target>`

### Muốn đo root cause / path reachability

- thêm unit/regression test trong `tests/test_regressions.py`
- đây là chỗ phù hợp nhất cho proof nhỏ, boundary test, selector semantics

### Muốn kết luận về exploitability thật

- dùng harness như proof-of-model
- không dùng nó làm bằng chứng duy nhất
- phải đối chiếu với:
  - decompile
  - log/runtime QNX thật
  - hoặc PoC chạy trên target thật

---

## Các bẫy phổ biến

1. Nhầm lẫn selector semantics giữa các target.
2. Dùng oracle finding như thể đó là ground truth của target thật.
3. Quên rằng standalone worker giữ harness sống lâu và dựa vào snapshot reset.
4. Quên generate corpus trước khi fuzz.
5. Suy diễn quá xa từ mock behavior của hook.

---

## Quick Reference

### Verify binaries

```bash
python3 target_cli.py verify-binaries
```

### Generate corpora

```bash
python3 target_cli.py generate-corpora
```

### Describe target

```bash
python3 target_cli.py describe shmem
```

### Standalone fuzz

```bash
./run_afl.sh shmem
FUZZ_MODE=vread ./run_afl.sh shmem
```

### AFL++

```bash
FUZZ_ENGINE=afl ./run_afl.sh vioblk
FUZZ_ENGINE=afl AFL_DRIVER=unicornafl ./run_afl.sh vioblk
```

### Direct smoke tests

```bash
python3 harness_shmem.py corpus_shmem/factory_create_1page
python3 harness_vioblk.py corpus_vioblk/vwrite_normal
python3 harness_vionet.py corpus_vionet/vwrite_normal
```

---

## Bottom Line

`qnx-fuzz` là một framework replay/fuzz Unicorn khá gọn với registry rõ ràng, snapshot isolation, và oracle layer tách biệt.

Cách dùng đúng là:

- xem `targets.py` là source of truth cho target/mode
- dùng `target_cli.py` cho workflow chính
- dùng harness trực tiếp để debug semantics
- dùng regression tests để chứng minh root cause/path trong model
- không đồng nhất finding trong harness với exploitability trên QNX thật nếu chưa có xác minh thêm
