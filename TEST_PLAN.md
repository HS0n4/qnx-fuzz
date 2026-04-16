# Test Plan

## Mục tiêu

- Xác nhận các lớp kiến trúc mới hoạt động đúng:
  - `TargetSpec` / CLI
  - `BaseHarness` / snapshot restore
  - `CoverageTracker`
  - oracle layer / findings
  - replay / minimization
  - AFL path

## Phạm vi

- Không kiểm thử semantic correctness sâu của target binary.
- Tập trung vào:
  - correctness của framework
  - reproducibility
  - artifact/reporting
  - wiring với AFL++

## Giai đoạn 1: Smoke Tests

- Chạy `python3 -m py_compile` cho toàn bộ file Python.
- Chạy:
  - `python3 target_cli.py list-targets`
  - `python3 target_cli.py describe shmem`
  - `python3 target_cli.py replay --help`
  - `python3 target_cli.py minimize --help`
  - `python3 target_cli.py afl-run --help`
- Chạy:
  - `python3 gen_corpus_shmem.py`
  - `python3 gen_corpus_vioblk.py`
  - `python3 gen_corpus_vionet.py`
- Kiểm tra:
  - corpus được generate vào đúng thư mục
  - `run_afl.sh` pass `bash -n`
  - `setup.sh` pass `bash -n`

## Giai đoạn 2: Replay Workflow

- Dùng seed known-good:
  - `corpus_shmem/factory_create_1page`
  - `corpus_vioblk/vwrite_normal`
  - `corpus_vionet/vwrite_normal`
- Chạy replay thủ công:
  - `python3 target_cli.py replay <artifact> --target <target> --mode <mode>`
- Kỳ vọng:
  - command chạy được
  - output in đúng `target`, `mode`, `ok`
- Với artifact có manifest:
  - replay bằng `.json`
  - kiểm tra CLI tự suy ra `target/mode`

## Giai đoạn 3: Minimization Workflow

- Chuẩn bị một artifact reproducing crash hoặc finding.
- Chạy:
  - `python3 target_cli.py minimize <artifact_or_manifest>`
- Kiểm tra:
  - file `.min.bin` được tạo
  - file `.min.json` được tạo
  - `bytes_after <= bytes_before`
  - replay artifact minimized vẫn giữ cùng outcome
- Với finding:
  - xác nhận giữ cùng `finding.title`
- Với crash:
  - xác nhận giữ cùng `exception_type`

## Giai đoạn 4: Oracle / Findings

- `shmem`:
  - dùng input trigger `BUG-1` nếu có testcase reproducing
  - xác nhận artifact được ghi vào `findings/shmem`
  - xác nhận manifest có:
    - `artifact_kind = finding`
    - `finding.kind`
    - `finding.title`
    - `finding.detail`
- `vioblk` / `vionet`:
  - tạo hoặc force testcase làm hỏng pointer invariant
  - xác nhận oracle raise finding thay vì crash raw

## Giai đoạn 5: Snapshot Isolation

- Chạy cùng một input nhiều lần liên tiếp trên cùng harness process.
- Kỳ vọng:
  - outcome ổn định giữa các lần chạy
  - không có drift do dirty globals
- Kiểm tra riêng:
  - `shmem` reset `_last_mmap`
  - `vioblk` / `vionet` reset heap pointer và BSS snapshot

## Giai đoạn 6: Coverage Validation

- Thêm test nhỏ để quan sát `CoverageTracker.local_map` thay đổi sau một run.
- Chạy cùng input hai lần với restore giữa các run.
- Kỳ vọng:
  - bitmap được reset trước mỗi testcase
  - cùng input cho pattern coverage tương đối ổn định
- Chạy với input khác nhau.
- Kỳ vọng:
  - bitmap khác nhau ở mức có ý nghĩa

## Giai đoạn 7: AFL++ Integration

- Xác nhận environment có:
  - `afl-fuzz`
  - `unicorn`
  - `pyelftools`
- Chạy:
  - `FUZZ_ENGINE=afl ./run_afl.sh shmem`
- Kỳ vọng:
  - AFL khởi động thành công
  - harness không bị reject do binary check
  - output dir được tạo trong `findings/<target>`
- Nếu được:
  - chạy ngắn 1-5 phút
  - xác nhận queue tăng trưởng
  - xác nhận không bị crash ngay do wiring coverage

## Giai đoạn 7.5: Throughput Upgrade Path (unicornafl)

- Mục tiêu:
  - bỏ `AFL_NO_FORKSRV=1`
  - chuyển từ process-per-testcase sang persistent AFL loop
  - tăng throughput đáng kể
- Hướng đề xuất:
  - thử `unicornafl` trước trên một target dễ hơn như `vioblk`
- Việc cần làm:
  - thay `from unicorn import Uc` bằng path tương thích `unicornafl`
  - setup Unicorn runtime một lần
  - đưa logic per-input vào callback kiểu `place_input_callback`
  - mỗi iteration phải:
    - `restore_snapshot()`
    - reset coverage/oracle state cần thiết
    - nạp fuzz input mới
    - chạy entrypoint tương ứng
  - bỏ `CoverageTracker` khỏi AFL path nếu `unicornafl` tự cấp bitmap
  - giữ path hiện tại làm fallback
- Tiêu chí chấp nhận:
  - AFL khởi động không cần `AFL_NO_FORKSRV=1`
  - queue tăng trưởng ổn định
  - không có state bleed giữa iterations
  - findings/crashes vẫn được phân loại đúng
- Ghi chú:
  - đây là bước tối ưu hiệu năng, không phải bước correctness cơ bản
  - nên làm sau khi replay/minimize/oracle path đã ổn định

## Giai đoạn 8: Regression Tests Nên Viết

- Unit test cho `input_schema.py`
  - encode/decode round-trip cho `MmioInput`
  - encode/decode round-trip cho `ControlInput`
  - encode/decode round-trip cho `PulseInput`
  - encode/decode round-trip cho `ShmemWriteInput`
- Unit test cho `CoverageTracker`
  - reset làm sạch bitmap
  - `trace_block()` update edge bitmap đúng
- Unit test cho manifest generation
  - crash artifact
  - finding artifact
- Unit test cho `matches_expected()` trong replay/minimize

## Ưu tiên

1. Smoke tests
2. Replay + minimize
3. Findings manifest
4. Snapshot isolation
5. Coverage validation
6. AFL runtime validation
7. Unit/regression tests

## Exit Criteria

- Tất cả smoke tests pass.
- Replay hoạt động với cả raw artifact và manifest.
- Minimize tạo artifact nhỏ hơn và vẫn reproduce.
- Findings đi vào `findings/`, crashes đi vào `crashes/`.
- Coverage hook không làm harness fail.
- AFL path khởi động thành công ít nhất với 1 target.
