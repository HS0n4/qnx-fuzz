"""
trace_exit.py — Trace execution để tìm chỗ hàm RETURN SỚM
============================================================
Mục đích: AFL báo edges_found=1 → hàm trả về ngay sau vài instruction.
Script này:
  1. Setup memory GIỐNG HỆT fuzz_router.py
  2. Trace từng instruction, in offset + bytes + registers chính
  3. Phát hiện instruction RET (0xC3, 0xC2) → biết chỗ thoát
  4. In trạng thái RAX (return value) tại thời điểm thoát

Sau khi có trace, bạn sẽ biết:
  - Hàm chạy được BAO NHIÊU instruction trước khi return
  - Field nào trong struct đang gây early-exit
  - Cần fix gì trong setup_xxx() function
"""

import sys
import os
import struct

# === PATCH QNX X86_64 (phải đứng đầu) ===
from qiling.const import QL_ARCH
try:
    import qiling.os.qnx.map_syscall as _m
    if not hasattr(_m, '_patched'):
        _orig = _m.get_syscall_mapper
        def _p(arch):
            return {} if arch == QL_ARCH.X8664 else _orig(arch)
        _m.get_syscall_mapper = _p
        _m._patched = True
except ImportError:
    pass
# =========================================

from qiling import Qiling
from qiling.const import QL_VERBOSE, QL_OS

TARGET_FUNCTIONS = {
    "vionet_thread_tap":     0x3a90,
    "qvm_vdevpeer_init":     0x4320,
    "qvm_vdevpeer_pre_send": 0x44e0,
    "qvm_vdevpeer_sendv":    0x46f0,
    "virtq_avail_get":       0x47b0,
    "virtq_used_put_notify": 0x47f0,
}

PROFILE = {
    "OS64": {
        "load_address":   "0x70000000",
        "stack_address":  "0x80000000",
        "stack_size":     "0x1000000",
        "interp_address": "0x40000000",
        "mmap_address":   "0xa0000000",
    },
    "OS32": {
        "cpupage_address":     "0x08000000",
        "cpupage_tls_address": "0x08001000",
        "tls_data_address":    "0x08002000",
        "syspage_address":     "0x08003000",
    }
}

MEM_BASE   = 0x50000000   # vùng an toàn giữa interp và lib
MEM_SIZE   = 0x100000     # 1 MB
STACK_BASE = 0x60000000
STACK_SIZE = 0x200000


def trace(target_name, input_file):
    if target_name not in TARGET_FUNCTIONS:
        print(f"[-] Target không hợp lệ: {target_name}")
        sys.exit(1)

    BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
    target_lib = os.path.join(BASE_DIR, "usr", "lib", "vdev-virtio-net.so")

    ql = Qiling(
        [target_lib], BASE_DIR,
        ostype=QL_OS.QNX,
        archtype=QL_ARCH.X8664,
        verbose=QL_VERBOSE.OFF,
        profile=PROFILE,
        console=False,
    )

    # Map memory - KHÔNG silent, báo rõ nếu fail
    try:
        ql.mem.map(MEM_BASE, MEM_SIZE)
        print(f"[+] Mapped MEM_BASE {MEM_BASE:#x} size {MEM_SIZE:#x}")
    except Exception as e:
        print(f"[!] FAIL map MEM_BASE {MEM_BASE:#x}: {e}")
        print(f"    Thử địa chỉ khác...")
        sys.exit(1)

    try:
        ql.mem.map(STACK_BASE, STACK_SIZE)
        print(f"[+] Mapped STACK {STACK_BASE:#x}")
    except Exception as e:
        print(f"[!] FAIL map STACK: {e}")

    # Hook NOP cho pthread (để không bị treo)
    def nop_ret0(ql): ql.arch.regs.rax = 0
    def hook_cond_wait(ql):
        ql.arch.regs.rax = 0
        ql.emu_stop()

    for name in ("pthread_mutex_lock", "pthread_mutex_unlock",
                 "pthread_mutex_trylock", "pthread_cond_signal",
                 "pthread_cond_broadcast"):
        try: ql.os.set_api(name, nop_ret0)
        except Exception: pass

    try: ql.os.set_api("pthread_cond_wait", hook_cond_wait)
    except Exception: pass

    # Tìm lib_base
    lib_base = 0
    for img in ql.loader.images:
        if "vdev-virtio-net.so" in img.path:
            lib_base = img.base
            break

    if lib_base == 0:
        print("[-] Không tìm thấy vdev-virtio-net.so")
        sys.exit(1)

    target_addr = lib_base + TARGET_FUNCTIONS[target_name]
    LIB_END = lib_base + 0x300000

    print(f"[+] lib_base    = {lib_base:#x}")
    print(f"[+] target      = {target_addr:#x} (offset {TARGET_FUNCTIONS[target_name]:#x})")

    # ----------------------------------------------------------------
    # Setup memory cho virtq_avail_get (RDI = vq)
    # Struct layout (từ pseudocode):
    #   vq + 0x08  = avail_ptr
    #   vq + 0x18  = num (power-of-2)
    #   vq + 0x48  = next_avail (uint16_t!)
    #   avail + 0x00 = flags
    #   avail + 0x02 = idx
    #   avail + 0x04 = ring[]
    # ----------------------------------------------------------------
    vq    = MEM_BASE + 0x0000
    avail = MEM_BASE + 0x1000

    with open(input_file, 'rb') as f:
        seed = f.read()

    # AFL data: 2 byte đầu làm avail->idx (để ≠ next_avail), còn lại làm ring
    if len(seed) >= 2:
        avail_idx = int.from_bytes(seed[:2], 'little')
        if avail_idx == 0:
            avail_idx = 1
        ring_data = (seed[2:] + b'\x00' * 256)[:256]
    else:
        avail_idx = 1
        ring_data = b'\x00' * 256

    # Setup vq struct - DÙNG ĐÚNG OFFSET từ assembly
    ql.mem.write(vq + 0x08, struct.pack('<Q', avail))       # vq->avail
    ql.mem.write(vq + 0x18, struct.pack('<I', 64))          # vq->num = 64
    ql.mem.write(vq + 0x48, struct.pack('<H', 0))           # vq->next_avail = 0

    # Setup avail ring
    ql.mem.write(avail + 0x00, struct.pack('<H', 0))        # flags
    ql.mem.write(avail + 0x02, struct.pack('<H', avail_idx)) # idx ≠ next_avail
    ql.mem.write(avail + 0x04, ring_data)                    # ring[]

    # Registers
    ql.arch.regs.rdi = vq
    ql.arch.regs.rsp = STACK_BASE + STACK_SIZE - 0x1000

    print(f"[+] vq      = {vq:#x}")
    print(f"[+] avail   = {avail:#x}")
    print(f"[+] Ghi vq->avail=&avail, vq->num=64, vq->next_avail=0")
    print(f"[+] Ghi avail->idx={avail_idx:#x} (phải khác next_avail)")

    # ----------------------------------------------------------------
    # Trace từng instruction trong vùng thư viện
    # ----------------------------------------------------------------
    exec_log = []
    ret_detected = [False]

    def on_insn(ql, address, size):
        if not (lib_base <= address < LIB_END):
            return
        try:
            raw = bytes(ql.mem.read(address, min(size, 15)))
            offset = address - lib_base
            regs = {
                'rax': ql.arch.regs.rax,
                'rdi': ql.arch.regs.rdi,
                'rsi': ql.arch.regs.rsi,
                'rdx': ql.arch.regs.rdx,
                'rcx': ql.arch.regs.rcx,
                'rsp': ql.arch.regs.rsp,
            }
            exec_log.append((offset, raw, regs))

            # Detect RET (0xC3 = near ret, 0xC2 = near ret + imm16)
            # CALL có opcode E8 hoặc FF — không phải ret
            first_byte = raw[0] if raw else 0
            is_ret = (first_byte in (0xC3, 0xC2, 0xCB, 0xCA))

            if is_ret:
                ret_detected[0] = True
                print(f"\n{'='*70}")
                print(f"[!] HÀM RET tại lib+{offset:#x}")
                print(f"    RAX (return value) = {regs['rax']:#x} ({regs['rax'] & 0xFFFFFFFF:#x} as int32)")
                print(f"    Sau khi chạy {len(exec_log)} instructions")
                print(f"{'='*70}\n")
                ql.emu_stop()
        except Exception as e:
            print(f"[trace] error: {e}")

    ql.hook_code(on_insn)

    # ----------------------------------------------------------------
    # Memory fault handler để bắt crash thay vì silent fail
    # ----------------------------------------------------------------
    ACCESS_NAMES = {16: "READ_UNMAPPED", 17: "WRITE_UNMAPPED",
                    18: "FETCH_UNMAPPED", 19: "READ_PROT",
                    20: "WRITE_PROT",     21: "FETCH_PROT"}

    def mem_fault(uc, access, address, size, value, user_data):
        rip    = ql.arch.regs.rip
        offset = rip - lib_base
        print(f"\n{'='*70}")
        print(f"[!] MEMORY FAULT: {ACCESS_NAMES.get(access, access)}")
        print(f"    Address bị truy cập: {address:#018x}")
        print(f"    RIP                 : {rip:#018x} (lib+{offset:#x})")
        print(f"    Size = {size}, Value = {value:#x}")
        print(f"{'='*70}\n")
        ql.emu_stop()
        return True

    for htype in (1<<7, 1<<8, 1<<9, 1<<10, 1<<11, 1<<12):
        try:
            ql.uc.hook_add(htype, mem_fault)
        except Exception:
            pass

    # ----------------------------------------------------------------
    # Chạy trace, giới hạn 200 instructions để không treo
    # ----------------------------------------------------------------
    print(f"\n[*] Bắt đầu trace tại {target_addr:#x}...\n")
    try:
        # count=200: dừng sau 200 instructions nếu không có RET
        ql.emu_start(target_addr, 0, 5_000_000, 200)
    except Exception as e:
        print(f"[~] emu_start exception: {type(e).__name__}: {e}")

    # ----------------------------------------------------------------
    # In trace và phân tích
    # ----------------------------------------------------------------
    print(f"\n{'='*70}")
    print(f"[+] Tổng instructions đã chạy: {len(exec_log)}")
    print(f"[+] Hàm có RET sạch sẽ      : {'CÓ' if ret_detected[0] else 'KHÔNG'}")
    print(f"{'='*70}\n")

    if not exec_log:
        print("[-] KHÔNG CÓ instruction nào chạy! Có thể:")
        print("    - target_addr sai")
        print("    - hook_address không fire")
        print("    - emu_start crash trước khi vào hàm")
        return

    print(f"[*] Trace 30 instruction đầu tiên:")
    print(f"{'idx':>3}  {'lib+offset':>12}  {'bytes':<24}  registers")
    print(f"{'-'*3}  {'-'*12}  {'-'*24}  {'-'*40}")
    for i, (off, raw, regs) in enumerate(exec_log[:30]):
        bytes_str = raw[:8].hex() + ('...' if len(raw) > 8 else '')
        print(f"{i:>3}  lib+{off:#06x}  {bytes_str:<24}  "
              f"rax={regs['rax']:#x} rdi={regs['rdi']:#x} rcx={regs['rcx']:#x}")

    if len(exec_log) > 30:
        print(f"... ({len(exec_log) - 30} instructions nữa)")
        print(f"\n[*] 5 instruction CUỐI cùng:")
        for off, raw, regs in exec_log[-5:]:
            bytes_str = raw[:8].hex()
            print(f"     lib+{off:#06x}  {bytes_str:<20}  rax={regs['rax']:#x}")

    # Phân tích kết quả
    print(f"\n{'='*70}")
    print(f"[*] PHÂN TÍCH:")
    if len(exec_log) <= 5:
        print(f"    HÀM RETURN NGAY ({len(exec_log)} instructions)")
        print(f"    → Có lệnh check ở đầu hàm trả về error ngay lập tức")
        print(f"    → Cần kiểm tra struct field tại RDI={hex(MEM_BASE)} bằng Ghidra")
    elif len(exec_log) < 30:
        print(f"    Hàm chạy {len(exec_log)} instructions rồi return")
        print(f"    → Có check sâu hơn trong hàm — nhìn instruction cuối cùng")
        print(f"    → Có thể cần fix thêm field trong peer/vq struct")
    else:
        print(f"    Hàm chạy được {len(exec_log)} instructions")
        print(f"    → Đã đi sâu vào logic — coverage tốt!")
        print(f"    → Có thể fuzz thật được")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <target_function> <input_file>")
        print(f"Ví dụ: python3 {sys.argv[0]} qvm_vdevpeer_sendv in/arp_request.bin")
        sys.exit(1)
    trace(sys.argv[1], sys.argv[2])
