# diagnose.py — Trace memory access để tìm nguyên nhân UC_ERR_READ_UNMAPPED
# PHẢI chạy trước khi import qiling để patch map_syscall kịp thời

# === PATCH QNX X86_64 (phải đặt đầu file) ===
from qiling.const import QL_ARCH
try:
    import qiling.os.qnx.map_syscall as _m
    if not hasattr(_m, '_patched'):
        _orig = _m.get_syscall_mapper
        def _p(arch): return {} if arch == QL_ARCH.X8664 else _orig(arch)
        _m.get_syscall_mapper = _p
        _m._patched = True
except ImportError:
    pass
# =============================================

import sys
import struct
from qiling import Qiling
from qiling.const import QL_VERBOSE, QL_OS

# Unicorn constants — dùng trực tiếp để không phụ thuộc version Qiling
UC_HOOK_MEM_READ_UNMAPPED  = 1 << 7   # 128
UC_HOOK_MEM_WRITE_UNMAPPED = 1 << 8   # 256
UC_HOOK_MEM_FETCH_UNMAPPED = 1 << 9   # 512
UC_HOOK_MEM_READ_PROT      = 1 << 10
UC_HOOK_MEM_WRITE_PROT     = 1 << 11
UC_HOOK_MEM_FETCH_PROT     = 1 << 12

ACCESS_NAMES = {
    16: "READ_UNMAPPED",
    17: "WRITE_UNMAPPED",
    18: "FETCH_UNMAPPED",
    19: "READ_PROT",
    20: "WRITE_PROT",
    21: "FETCH_PROT",
}

TARGET_FUNCTIONS = {
    "vionet_thread_tap":     0x3a90,
    "qvm_vdevpeer_init":     0x4320,
    "qvm_vdevpeer_pre_send": 0x44e0,
    "qvm_vdevpeer_sendv":    0x46f0,
    "virtq_avail_get":       0x47b0,
    "virtq_used_put_notify": 0x47f0
}


def diagnose(target_name, input_file):
    custom_profile = {
        "OS64": {
            "load_address":   "0x70000000",
            "stack_address":  "0x80000000",
            "stack_size":     "0x1000000",
            "interp_address": "0x40000000",
            "mmap_address":   "0x90000000",
        },
        "OS32": {
            "cpupage_address":     "0x08000000",
            "cpupage_tls_address": "0x08001000",
            "tls_data_address":    "0x08002000",
            "syspage_address":     "0x08003000",
        }
    }

    ql = Qiling(
        ["usr/lib/vdev-virtio-net.so"], ".",
        ostype=QL_OS.QNX,
        archtype=QL_ARCH.X8664,
        verbose=QL_VERBOSE.OFF,
        profile=custom_profile,
        console=False
    )

    # --- Tìm lib_base ---
    lib_base = 0
    for img in ql.loader.images:
        if "vdev-virtio-net.so" in img.path:
            lib_base = img.base
            break

    if lib_base == 0:
        print("[-] Không tìm thấy vdev-virtio-net.so")
        return

    target_addr = lib_base + TARGET_FUNCTIONS[target_name]
    LIB_END     = lib_base + 0x207000

    print(f"[+] lib_base   = {lib_base:#x}")
    print(f"[+] target     = {target_addr:#x}  (offset {TARGET_FUNCTIONS[target_name]:#x})")

    # ------------------------------------------------------------------
    # Setup vùng nhớ
    # ------------------------------------------------------------------
    MEM_BASE = 0x200000
    ql.mem.map(MEM_BASE, 0x30000)

    thread_ctx_addr = MEM_BASE + 0x0000
    vdev_addr       = MEM_BASE + 0x0100
    lVar3_addr      = MEM_BASE + 0x0200
    vq_array_addr   = MEM_BASE + 0x0300
    vq_addr         = MEM_BASE + 0x0400
    iovec_addr      = MEM_BASE + 0x0500
    iov_buf_addr    = MEM_BASE + 0x1000

    # ------------------------------------------------------------------
    # FIX STACK: Không dùng is_mapped — với .so file Qiling không map
    # stack từ profile. Dùng try/except để map unconditionally.
    # ------------------------------------------------------------------
    STACK_BASE = 0x7f000000   # Tránh vùng 0x80000000 (profile có thể đã claim)
    STACK_SIZE = 0x100000     # 1MB stack, đủ cho prologue + local vars
    try:
        ql.mem.map(STACK_BASE, STACK_SIZE)
        print(f"[+] Stack mapped: {STACK_BASE:#x} - {STACK_BASE+STACK_SIZE:#x}")
    except Exception as e:
        print(f"[~] Stack map exception (có thể đã mapped): {e}")

    with open(input_file, 'rb') as f:
        seed = f.read()

    safe_len = min(len(seed), 0xE000)
    ql.mem.write(iov_buf_addr, seed[:safe_len])

    # ------------------------------------------------------------------
    # POINTER CHAIN — đọc từ assembly Ghidra:
    #
    # 0x3aa8: MOV RCX, [thread_ctx]      → RCX = vdev
    # 0x3ab5: LEA R15, [RCX + 0x38]     → R15 = &vdev->mutex (dùng làm arg pthread)
    # 0x3ac7: MOV RBX, [RCX]            → RBX = lVar3 = *vdev
    # 0x3ad8: MOV RSI, [RBX + 0x8]      → RSI = vq_array = lVar3->vqs
    # 0x3ae0: MOV R14, [RAX]            → R14 = vq = vq_array[index]
    # 0x3b05: MOV EAX, [RBX + 0x28]     → EAX = lVar3->flags
    # 0x3b23: TEST AL, 0x2              → bit 1 phải SET để vào main path
    # 0x3b2b: MOV ECX, [RBX + 0x2c]    → ECX = hdr_len
    # 0x3b3c: MOV RAX, [R14 + 0x10]    → RAX = vq->avail (cần valid ptr)
    # 0x3b20: MOV EDX, [RBP + 0x14]    → EDX = thread_ctx->tap_flags
    # ------------------------------------------------------------------
    mutex_dummy_addr = MEM_BASE + 0x0600   # vdev+0x38 → cần địa chỉ valid
    vq_avail_addr    = MEM_BASE + 0x0700   # vq+0x10  → cần valid ptr

    # thread_ctx struct
    ql.mem.write(thread_ctx_addr + 0x00, struct.pack('<Q', vdev_addr))  # *thread_ctx = vdev
    ql.mem.write(thread_ctx_addr + 0x14, struct.pack('<I', 0))          # tap_flags (MOV EDX,[RBP+0x14])
    ql.mem.write(thread_ctx_addr + 0x18, struct.pack('<I', 0))          # tap_index (dùng 0 → vq[0])

    # vdev struct
    ql.mem.write(vdev_addr + 0x00, struct.pack('<Q', lVar3_addr))       # *vdev = lVar3
    # vdev+0x38 = mutex — được LEA làm arg cho pthread_mutex_lock
    # Không cần ghi gì, chỉ cần địa chỉ hợp lệ (mutex_dummy_addr)
    # Thực ra R15 = vdev_addr+0x38, và vdev_addr+0x38 nằm trong MEM_BASE → đã mapped

    # lVar3 struct
    ql.mem.write(lVar3_addr + 0x08, struct.pack('<Q', vq_array_addr))   # lVar3->vqs
    # BIT QUAN TRỌNG: 0x28 cần bit 1 (0x2) SET để qua TEST AL,0x2
    # Ghidra: tap_support.c:53 — kiểm tra TAP_LINK_UP flag
    ql.mem.write(lVar3_addr + 0x28, struct.pack('<I', 0x03))            # flags: bit0=running, bit1=link_up
    ql.mem.write(lVar3_addr + 0x2c, struct.pack('<I', 12))              # hdr_len = 12 (virtio_net_hdr size)

    # vq_array: mảng con trỏ đến vq struct
    ql.mem.write(vq_array_addr + 0x00, struct.pack('<Q', vq_addr))      # vq_array[0] = &vq

    # vq struct — cần vq+0x10 (avail ring pointer) hợp lệ
    # Ghidra 0x3b3c: MOV RAX,[R14+0x10] → OR word [RAX],0x1
    ql.mem.write(vq_addr + 0x10, struct.pack('<Q', vq_avail_addr))      # vq->avail = &avail_ring
    ql.mem.write(vq_avail_addr,  struct.pack('<H', 0))                  # avail_ring.flags = 0

    # ------------------------------------------------------------------
    # Registers: RSP đặt ở giữa stack, đủ room cho prologue SUB RSP,0x88
    # và 6 PUSH (R15,R14,R13,R12,RBP,RBX) = 48 bytes
    # ------------------------------------------------------------------
    ql.arch.regs.rdi = thread_ctx_addr
    ql.arch.regs.rsp = STACK_BASE + STACK_SIZE - 0x1000  # top of stack - 4KB guard

    # ------------------------------------------------------------------
    # Trace log
    # ------------------------------------------------------------------
    exec_log  = []   # [(rip_offset, hex_bytes, registers_snapshot)]
    crash_log = []

    def snapshot_regs(ql):
        regs = {}
        for r in ['rdi','rsi','rdx','rcx','r8','r9','rax','rbx','rbp','rsp','rip']:
            try:
                regs[r] = getattr(ql.arch.regs, r)
            except Exception:
                regs[r] = 0
        return regs

    def on_insn(ql, address, size):
        """Ghi lại mỗi instruction được thực thi trong vùng thư viện."""
        if lib_base <= address < LIB_END:
            try:
                raw    = ql.mem.read(address, min(size, 15))
                offset = address - lib_base
                regs   = snapshot_regs(ql)
                exec_log.append((offset, raw.hex(), regs))
                # Giới hạn log để tránh OOM
                if len(exec_log) > 500:
                    exec_log.pop(0)
            except Exception:
                pass

    # Dùng hook_code thay vì hook_insn (tương thích mọi version Qiling)
    ql.hook_code(on_insn)

    # ------------------------------------------------------------------
    # Memory fault handler — dùng Unicorn API trực tiếp qua ql.uc
    # ------------------------------------------------------------------
    def mem_fault_handler(uc, access, address, size, value, user_data):
        rip    = ql.arch.regs.rip
        offset = rip - lib_base
        atype  = ACCESS_NAMES.get(access, f"UNKNOWN({access})")

        print(f"\n{'='*65}")
        print(f"[!] MEMORY FAULT: {atype}")
        print(f"    Địa chỉ bị truy cập : {address:#018x}")
        print(f"    RIP khi crash        : {rip:#018x}  (lib+{offset:#x})")
        print(f"    Size = {size}, Value = {value:#x}")

        regs = snapshot_regs(ql)
        print(f"\n    Registers tại thời điểm crash:")
        for r, v in regs.items():
            marker = ""
            # Đánh dấu register nào đang trỏ gần địa chỉ lỗi
            if v != 0 and abs(v - address) < 0x200:
                marker = "  ← gần địa chỉ lỗi!"
            elif v == address:
                marker = "  ← CHÍNH XÁC địa chỉ lỗi!"
            print(f"      {r:4s} = {v:#018x}{marker}")

        print(f"\n    Lịch sử 15 instruction cuối (trước crash):")
        for off, raw, r in exec_log[-15:]:
            print(f"      lib+{off:#06x}  bytes=[{raw}]"
                  f"  rdi={r['rdi']:#x} rsi={r['rsi']:#x} rax={r['rax']:#x}")

        # ---- Phân tích tự động ----
        print(f"\n    PHÂN TÍCH TỰ ĐỘNG:")
        if address == 0 or address < 0x1000:
            print(f"    ► NULL / near-NULL pointer dereference")
            print(f"      → Một field trong struct chưa được khởi tạo")
            print(f"      → Kiểm tra offset trong pointer chain")
        elif MEM_BASE <= address < MEM_BASE + 0x30000:
            inner = address - MEM_BASE
            print(f"    ► Truy cập trong vùng nhớ đã map (offset={inner:#x})")
            print(f"      → Struct offset có thể SAI — binary dùng offset khác")
            print(f"      → Cần disassemble tại lib+{offset:#x} để xem offset thực")
        elif lib_base <= address < LIB_END:
            print(f"    ► Truy cập VÀO CODE SECTION của thư viện")
            print(f"      → Có thể đang dereference function pointer sai")
        else:
            page = address & ~0xFFF
            print(f"    ► Địa chỉ ngoài tất cả vùng đã map")
            print(f"      → Cần thêm: ql.mem.map({page:#x}, 0x2000)")

        crash_log.append({
            'access': atype,
            'address': address,
            'rip': rip,
            'lib_offset': offset,
            'regs': regs
        })

        ql.emu_stop()
        return True  # Báo Unicorn ta đã xử lý, không raise exception

    # Gắn hook mem fault qua ql.uc (Unicorn engine trực tiếp)
    # QUAN TRỌNG: Unicorn yêu cầu đăng ký TỪNG loại hook riêng lẻ,
    # không được OR nhiều loại lại — sẽ gây UC_ERR_ARG
    FAULT_HOOK_TYPES = [
        UC_HOOK_MEM_READ_UNMAPPED,
        UC_HOOK_MEM_WRITE_UNMAPPED,
        UC_HOOK_MEM_FETCH_UNMAPPED,
        UC_HOOK_MEM_READ_PROT,
        UC_HOOK_MEM_WRITE_PROT,
        UC_HOOK_MEM_FETCH_PROT,
    ]
    for _htype in FAULT_HOOK_TYPES:
        try:
            ql.uc.hook_add(_htype, mem_fault_handler)
        except Exception as _e:
            print(f"[~] hook_add({_htype}) bỏ qua: {_e}")

    # ------------------------------------------------------------------
    # Chạy trace
    # ------------------------------------------------------------------
    print(f"\n[*] Bắt đầu trace tại {target_addr:#x} ...\n")
    try:
        ql.emu_start(target_addr, target_addr + 0x1000, timeout=10_000_000)
    except Exception as e:
        print(f"[~] emu_start kết thúc: {type(e).__name__}: {e}")

    # ------------------------------------------------------------------
    # Tổng kết
    # ------------------------------------------------------------------
    print(f"\n{'='*65}")
    print(f"[+] Tổng instructions traced : {len(exec_log)}")
    print(f"[+] Số lần memory fault      : {len(crash_log)}")

    if not crash_log:
        print("\n[+] Không có fault! Hàm chạy đến cuối.")
        print("    Kiểm tra lại exits[] trong fuzz_router.py.")
    else:
        c = crash_log[0]
        print(f"\n[*] Crash đầu tiên:")
        print(f"    {c['access']} @ {c['address']:#x}  (RIP=lib+{c['lib_offset']:#x})")
        print(f"\n[*] BƯỚC TIẾP THEO:")
        print(f"    Mở Ghidra/IDA, tìm offset {c['lib_offset']:#x}")
        print(f"    Xem instruction tại đó đang đọc/ghi struct field nào")
        print(f"    Paste kết quả để tiếp tục debug")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: python3 {sys.argv[0]} <target_function> <input_file>")
        print(f"       Ví dụ: python3 diagnose.py vionet_thread_tap in/arp_request.bin")
        sys.exit(1)
    diagnose(sys.argv[1], sys.argv[2])
