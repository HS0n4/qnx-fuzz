"""
fuzz_router.py — Bản sửa lỗi Fork Server Handshake
=====================================================
Root cause của "handshake failed":
  - ql.emu_start() được gọi TRƯỚC ql_afl_fuzz() → crash trước khi AFL attach
  - ql_afl_fuzz() PHẢI được gọi từ BÊN TRONG hook_address callback
    (đây là yêu cầu bắt buộc của Qiling AFL extension để fork server hoạt động)

Kiến trúc đúng:
  ql.hook_address(start_afl_fn, target_addr)   ← đặt bẫy tại entry point
  ql.emu_start(target_addr, 0, timeout=...)    ← chạy đến bẫy → AFL takeover

Fix so với version trước:
  1. ql_afl_fuzz() gọi từ bên trong hook (đúng kiến trúc)
  2. emu_start() sau hook_address, until=0 (AFL tự quản lý)
  3. exits=[end_addr] rõ ràng để AFL biết khi nào 1 iteration kết thúc sạch
  4. Bỏ ql.emu_start() thừa gọi trước ql_afl_fuzz()
  5. flags = 0x03 thay vì 0x82 để tránh early return path
"""

import sys
import os
import struct

# === PATCH QNX X86_64 (phải đứng đầu file, trước mọi import qiling khác) ===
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
# ===========================================================================

from qiling import Qiling
from qiling.const import QL_VERBOSE, QL_OS
from qiling.extensions import afl

# ---------------------------------------------------------------------------
# Bảng offset của các hàm target (từ Ghidra)
# ---------------------------------------------------------------------------
TARGET_FUNCTIONS = {
    "vionet_thread_tap":     0x3a90,
    "qvm_vdevpeer_init":     0x4320,
    "qvm_vdevpeer_pre_send": 0x44e0,
    "qvm_vdevpeer_sendv":    0x46f0,
    "virtq_avail_get":       0x47b0,
    "virtq_used_put_notify": 0x47f0,
}

# ---------------------------------------------------------------------------
# Qiling profile
# ---------------------------------------------------------------------------
PROFILE = {
    "OS64": {
        "load_address":   "0x70000000",
        "stack_address":  "0x80000000",   # GIỐNG BẢN GỐC — đã work với AFL
        "stack_size":     "0x1000000",    # GIỐNG BẢN GỐC
        "interp_address": "0x40000000",
        "mmap_address":   "0xa0000000",   # BẮT BUỘC cho Qiling mới, đặt sau stack
    },
    "OS32": {
        "cpupage_address":     "0x08000000",
        "cpupage_tls_address": "0x08001000",
        "tls_data_address":    "0x08002000",
        "syspage_address":     "0x08003000",
    }
}

# ---------------------------------------------------------------------------
# Layout vùng nhớ tĩnh
# ---------------------------------------------------------------------------
MEM_BASE  = 0x50000000   # giữa interp (0x40000000) và lib load (0x70000000)
MEM_SIZE  = 0x100000     # 1 MB

# Custom stack cho fuzzing — đặt KHÁC với profile stack (0x80000000)
# để tránh đè lên stack chính của chương trình
STACK_BASE = 0x60000000
STACK_SIZE = 0x200000  # 2 MB

# Offset trong MEM_BASE
OFF_THREAD_CTX = 0x0000
OFF_VDEV       = 0x0100
OFF_LVAR3      = 0x0200
OFF_VQ_ARRAY   = 0x0300
OFF_VQ         = 0x0400
OFF_AVAIL_RING = 0x0500
OFF_USED_RING  = 0x0600
OFF_IOV_STRUCT = 0x0700
OFF_IOV_BUF    = 0x1000   # AFL data bơm vào đây
IOV_BUF_MAX    = 0x3E000  # ~248 KB


# ---------------------------------------------------------------------------
# Tiện ích
# ---------------------------------------------------------------------------
def _map_safe(ql, addr, size, label=""):
    """Map vùng nhớ, báo rõ nếu thất bại thay vì nuốt exception."""
    try:
        ql.mem.map(addr, size)
        return True
    except Exception as e:
        print(f"[!] mem.map FAIL at {addr:#x} size={size:#x} ({label}): {e}",
              file=sys.stderr, flush=True)
        # Thử tìm vùng khác nếu bị overlap
        return False


def _safe_hook(ql, api_name, callback):
    """Hook qua os.set_api, fallback sang hook_address nếu thất bại."""
    try:
        ql.os.set_api(api_name, callback)
        return True
    except Exception:
        pass
    for image in ql.loader.images:
        try:
            if image.has_symbol(api_name):
                addr = image.get_symbol(api_name)
                ql.hook_address(callback, addr)
                return True
        except Exception:
            pass
    return False


def _get_lib_base(ql, lib_name="vdev-virtio-net.so"):
    for image in ql.loader.images:
        if lib_name in image.path:
            return image.base
    return 0


# ---------------------------------------------------------------------------
# Hook các hàm chặn luồng và libc cơ bản
# ---------------------------------------------------------------------------
def install_common_hooks(ql):
    def nop_ret0(ql): ql.arch.regs.rax = 0

    def hook_cond_wait(ql):
        ql.arch.regs.rax = 0
        ql.emu_stop()   # tránh treo vĩnh viễn

    # Pthread
    for name in ("pthread_mutex_lock", "pthread_mutex_unlock",
                 "pthread_mutex_trylock", "pthread_mutex_init",
                 "pthread_mutex_destroy",
                 "pthread_cond_signal", "pthread_cond_broadcast",
                 "pthread_cond_init", "pthread_cond_destroy",
                 "pthread_rwlock_rdlock", "pthread_rwlock_wrlock",
                 "pthread_rwlock_unlock", "pthread_rwlock_init",
                 "pthread_rwlock_destroy"):
        _safe_hook(ql, name, nop_ret0)

    _safe_hook(ql, "pthread_cond_wait",      hook_cond_wait)
    _safe_hook(ql, "pthread_cond_timedwait", hook_cond_wait)

    # Logging
    _safe_hook(ql, "printf",   nop_ret0)
    _safe_hook(ql, "fprintf",  nop_ret0)
    _safe_hook(ql, "syslog",   nop_ret0)
    _safe_hook(ql, "vprintf",  nop_ret0)
    _safe_hook(ql, "vfprintf", nop_ret0)
    _safe_hook(ql, "puts",     nop_ret0)

    # malloc pool đơn giản
    POOL_BASE = MEM_BASE + 0x45000
    POOL_PTR  = [POOL_BASE]

    def hook_malloc(ql):
        size = max(ql.arch.regs.rdi, 8)
        ptr  = POOL_PTR[0]
        POOL_PTR[0] = (POOL_PTR[0] + size + 15) & ~15
        if POOL_PTR[0] >= MEM_BASE + MEM_SIZE:
            POOL_PTR[0] = POOL_BASE
        ql.arch.regs.rax = ptr

    def hook_calloc(ql):
        total = max(ql.arch.regs.rdi * ql.arch.regs.rsi, 8)
        ptr   = POOL_PTR[0]
        POOL_PTR[0] = (POOL_PTR[0] + total + 15) & ~15
        if POOL_PTR[0] >= MEM_BASE + MEM_SIZE:
            POOL_PTR[0] = POOL_BASE
        try:
            ql.mem.write(ptr, b'\x00' * total)
        except Exception:
            pass
        ql.arch.regs.rax = ptr

    def hook_free(ql):
        ql.arch.regs.rax = 0

    def hook_memset(ql):
        dst = ql.arch.regs.rdi
        val = ql.arch.regs.rsi & 0xFF
        n   = min(ql.arch.regs.rdx, 0x10000)
        try:
            ql.mem.write(dst, bytes([val]) * n)
        except Exception:
            pass
        ql.arch.regs.rax = dst

    def hook_memcpy(ql):
        dst = ql.arch.regs.rdi
        src = ql.arch.regs.rsi
        n   = min(ql.arch.regs.rdx, 0x10000)
        try:
            ql.mem.write(dst, ql.mem.read(src, n))
        except Exception:
            pass
        ql.arch.regs.rax = dst

    _safe_hook(ql, "malloc",  hook_malloc)
    _safe_hook(ql, "calloc",  hook_calloc)
    _safe_hook(ql, "free",    hook_free)
    _safe_hook(ql, "memset",  hook_memset)
    _safe_hook(ql, "memcpy",  hook_memcpy)
    _safe_hook(ql, "memmove", hook_memcpy)


# ---------------------------------------------------------------------------
# Setup memory + registers cho từng target
# ---------------------------------------------------------------------------

def setup_vionet_thread_tap(ql, input_data):
    """
    vionet_thread_tap(thread_ctx*)  [RDI = thread_ctx]

    Pointer chain (từ Ghidra):
      thread_ctx → vdev → lVar3
      lVar3+0x08 → vq_array → vq
      vq+0x08    → avail_ring
      lVar3+0x28 = flags: 0x03 (running + link_up)
                          KHÔNG dùng 0x82 vì sẽ trigger early-return path!
    """
    thr     = MEM_BASE + OFF_THREAD_CTX
    vdev    = MEM_BASE + OFF_VDEV
    lvar3   = MEM_BASE + OFF_LVAR3
    vq_arr  = MEM_BASE + OFF_VQ_ARRAY
    vq      = MEM_BASE + OFF_VQ
    avail   = MEM_BASE + OFF_AVAIL_RING
    used    = MEM_BASE + OFF_USED_RING
    iov_s   = MEM_BASE + OFF_IOV_STRUCT
    iov_buf = MEM_BASE + OFF_IOV_BUF

    safe_len = min(len(input_data), IOV_BUF_MAX)
    ql.mem.write(iov_buf, input_data[:safe_len])

    ql.mem.write(iov_s,      struct.pack('<Q', iov_buf))
    ql.mem.write(iov_s + 8,  struct.pack('<Q', safe_len))

    ql.mem.write(avail,      struct.pack('<HH', 0, 1))  # flags=0, idx=1
    ql.mem.write(avail + 4,  struct.pack('<H', 0))      # ring[0]=0
    ql.mem.write(used,       struct.pack('<HH', 0, 0))

    ql.mem.write(vq + 0x00,  struct.pack('<Q', iov_buf))
    ql.mem.write(vq + 0x08,  struct.pack('<Q', avail))
    ql.mem.write(vq + 0x10,  struct.pack('<Q', used))
    ql.mem.write(vq + 0x18,  struct.pack('<I', 64))
    ql.mem.write(vq + 0x1c,  struct.pack('<I', 0))

    ql.mem.write(vq_arr,     struct.pack('<Q', vq))

    ql.mem.write(lvar3 + 0x08, struct.pack('<Q', vq_arr))
    ql.mem.write(lvar3 + 0x28, struct.pack('<I', 0x03))  # ← KEY FIX: 0x03 không phải 0x82
    ql.mem.write(lvar3 + 0x2c, struct.pack('<I', 12))

    ql.mem.write(vdev + 0x00, struct.pack('<Q', lvar3))

    ql.mem.write(thr + 0x00, struct.pack('<Q', vdev))
    ql.mem.write(thr + 0x14, struct.pack('<I', 0))
    ql.mem.write(thr + 0x18, struct.pack('<I', 0))

    def hook_readv(ql):
        iovec_ptr = ql.arch.regs.rsi
        count     = min(ql.arch.regs.rdx, 16)
        total     = 0
        for i in range(count):
            try:
                b_base = int.from_bytes(ql.mem.read(iovec_ptr + i*16,     8), 'little')
                b_len  = int.from_bytes(ql.mem.read(iovec_ptr + i*16 + 8, 8), 'little')
                if b_base == 0 or b_len == 0:
                    continue
                chunk = input_data[total:total + b_len]
                if chunk:
                    ql.mem.write(b_base, chunk)
                total += len(chunk)
            except Exception:
                break
        ql.arch.regs.rax = total if total > 0 else 0

    _safe_hook(ql, "readv",       hook_readv)
    _safe_hook(ql, "vio_get_iov", lambda ql: setattr(ql.arch.regs, 'rax', 1))

    ql.arch.regs.rdi = thr
    ql.arch.regs.rsp = STACK_BASE + STACK_SIZE - 0x1000


def setup_qvm_vdevpeer_sendv(ql, input_data):
    """
    qvm_vdevpeer_sendv(peer*, iov*, count, total_len)
    RDI=peer  RSI=iov_array  RDX=count  RCX=total_len
    """
    peer    = MEM_BASE + OFF_THREAD_CTX
    iov_s   = MEM_BASE + OFF_IOV_STRUCT
    iov_buf = MEM_BASE + OFF_IOV_BUF

    safe_len = min(len(input_data), IOV_BUF_MAX)
    ql.mem.write(iov_buf, input_data[:safe_len])

    ql.mem.write(iov_s,      struct.pack('<Q', iov_buf))
    ql.mem.write(iov_s + 8,  struct.pack('<Q', safe_len))

    ql.mem.write(peer + 0x00, struct.pack('<Q', 0))
    ql.mem.write(peer + 0x08, struct.pack('<Q', 0))
    ql.mem.write(peer + 0x10, struct.pack('<I', 1))
    ql.mem.write(peer + 0x14, struct.pack('<I', 1500))

    ql.arch.regs.rdi = peer
    ql.arch.regs.rsi = iov_s
    ql.arch.regs.rdx = 1
    ql.arch.regs.rcx = safe_len
    ql.arch.regs.rsp = STACK_BASE + STACK_SIZE - 0x1000


def setup_virtq_avail_get(ql, input_data):
    """
    virtq_avail_get(virtq *vq) → uint16_t
    RDI = vq

    Pseudocode (từ Ghidra pseudocode):
      avail = vq->avail              ← vq + 0x08
      next_avail = vq->next_avail    ← vq + 0x48  (uint16_t)
      if (avail->idx == next_avail) return 0xFFFF   ← exit nhanh
      MFENCE
      idx = (vq->num - 1) & next_avail     ← vq + 0x18 = num
      result = avail->ring[idx]      ← avail + 4 + idx*2
      vq->next_avail++
      return result

    Struct virtq offsets (từ assembly):
      +0x08  avail_ptr (qword)
      +0x18  num       (dword) — phải là power-of-2
      +0x48  next_avail (word) — 16-bit, KHÔNG phải 0x1c!

    Struct virtq_avail:
      +0x00  flags (word)
      +0x02  idx   (word)
      +0x04  ring[] (word array)

    Để AFL có coverage tốt:
      - avail->idx phải KHÁC next_avail → không return sớm
      - Dùng AFL data làm nội dung ring → fuzz descriptor index
    """
    vq    = MEM_BASE + OFF_VQ
    avail = MEM_BASE + OFF_AVAIL_RING

    # Parse AFL input: 4 byte đầu làm idx, còn lại làm ring content
    if len(input_data) < 4:
        avail_idx = 1   # default
        ring_data = b'\x00' * 256
    else:
        avail_idx = int.from_bytes(input_data[:2], 'little')
        if avail_idx == 0:
            avail_idx = 1   # tránh == next_avail (=0)
        ring_data = (input_data[2:] + b'\x00' * 256)[:256]

    # Setup vq struct với offset ĐÚNG
    ql.mem.write(vq + 0x00, struct.pack('<Q', 0))             # vq+0x00: padding
    ql.mem.write(vq + 0x08, struct.pack('<Q', avail))         # vq->avail
    ql.mem.write(vq + 0x18, struct.pack('<I', 64))            # vq->num = 64 (power of 2)
    ql.mem.write(vq + 0x48, struct.pack('<H', 0))             # vq->next_avail = 0

    # Setup avail ring
    ql.mem.write(avail + 0x00, struct.pack('<H', 0))          # flags = 0
    ql.mem.write(avail + 0x02, struct.pack('<H', avail_idx))  # idx (≠ next_avail → vào nhánh chính)
    ql.mem.write(avail + 0x04, ring_data)                     # ring[] (AFL data)

    # Registers
    ql.arch.regs.rdi = vq
    ql.arch.regs.rsp = STACK_BASE + STACK_SIZE - 0x1000


def setup_qvm_vdevpeer_pre_send(ql, input_data):
    """
    qvm_vdevpeer_pre_send(peer*, total_len)
    RDI=peer  RSI=total_len
    """
    peer    = MEM_BASE + OFF_THREAD_CTX
    buf     = MEM_BASE + OFF_IOV_BUF

    safe_len = min(len(input_data), IOV_BUF_MAX)
    ql.mem.write(buf, input_data[:safe_len])

    ql.mem.write(peer + 0x00, struct.pack('<Q', 0))
    ql.mem.write(peer + 0x08, struct.pack('<Q', buf))
    ql.mem.write(peer + 0x10, struct.pack('<I', safe_len))
    ql.mem.write(peer + 0x14, struct.pack('<I', 1500))

    ql.arch.regs.rdi = peer
    ql.arch.regs.rsi = safe_len
    ql.arch.regs.rsp = STACK_BASE + STACK_SIZE - 0x1000


SETUP_MAP = {
    "vionet_thread_tap":     setup_vionet_thread_tap,
    "qvm_vdevpeer_sendv":    setup_qvm_vdevpeer_sendv,
    "virtq_avail_get":       setup_virtq_avail_get,
    "qvm_vdevpeer_pre_send": setup_qvm_vdevpeer_pre_send,
    "qvm_vdevpeer_init":     setup_qvm_vdevpeer_pre_send,
    "virtq_used_put_notify": setup_virtq_avail_get,
}


# ===========================================================================
# HÀM CHÍNH
# ===========================================================================

def setup_and_fuzz(target_name: str, input_file: str):
    if target_name not in TARGET_FUNCTIONS:
        print(f"[-] Target không hợp lệ: '{target_name}'")
        print(f"    Hợp lệ: {', '.join(TARGET_FUNCTIONS)}")
        sys.exit(1)

    BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
    target_lib = os.path.join(BASE_DIR, "usr", "lib", "vdev-virtio-net.so")

    if not os.path.exists(target_lib):
        print(f"[-] Không tìm thấy: {target_lib}")
        sys.exit(1)

    # Khởi tạo Qiling
    ql = Qiling(
        [target_lib], BASE_DIR,
        ostype=QL_OS.QNX,
        archtype=QL_ARCH.X8664,
        verbose=QL_VERBOSE.OFF,
        profile=PROFILE,
        console=False,
    )

    _map_safe(ql, MEM_BASE, MEM_SIZE, "MEM_BASE")
    _map_safe(ql, STACK_BASE, STACK_SIZE, "STACK")

    install_common_hooks(ql)

    lib_base = _get_lib_base(ql)
    if lib_base == 0:
        print("[-] Không tìm thấy vdev-virtio-net.so trong bộ nhớ!")
        sys.exit(1)

    target_offset = TARGET_FUNCTIONS[target_name]
    target_addr   = lib_base + target_offset
    end_addr      = target_addr + 0x2000

    print(f"[+] lib_base    = {lib_base:#x}", file=sys.stderr, flush=True)
    print(f"[+] target      = {target_addr:#x}  (offset={target_offset:#x})", file=sys.stderr, flush=True)
    print(f"[+] end_addr    = {end_addr:#x}", file=sys.stderr, flush=True)
    print(f"[+] Fuzzing:    {target_name}", file=sys.stderr, flush=True)

    setup_fn = SETUP_MAP[target_name]

    def place_input_callback(ql: Qiling, input_data: bytes, persistent_idx: int) -> bool:
        # Reset vùng struct trước mỗi iteration
        try:
            ql.mem.write(MEM_BASE, b'\x00' * OFF_IOV_BUF)
        except Exception:
            pass
        try:
            setup_fn(ql, input_data)
        except Exception:
            return False
        return True

    # ------------------------------------------------------------------
    # KIẾN TRÚC ĐÚNG:
    # ql_afl_fuzz() PHẢI được gọi từ BÊN TRONG hook_address callback.
    #
    # Luồng thực thi:
    #   1. ql.emu_start(target_addr, timeout=...) → Qiling bắt đầu thực thi
    #   2. CPU đến target_addr → hook start_afl được kích hoạt
    #   3. Trong hook, ql_afl_fuzz() thiết lập AFL fork server
    #   4. AFL fork server handshake thành công
    #   5. AFL bắt đầu vòng lặp: place_input → emu → đo coverage → lặp lại
    # ------------------------------------------------------------------
    def start_afl(ql: Qiling):
        print("[AFL] Hook fired at target_addr — khởi động fork server...",
              file=sys.stderr, flush=True)
        try:
            afl.ql_afl_fuzz(ql, input_file, place_input_callback, [end_addr])
        except TypeError as e:
            print(f"[AFL] TypeError: {e}, thử signature khác...",
                  file=sys.stderr, flush=True)
            afl.ql_afl_fuzz(ql, input_file, place_input_callback, [])
        except Exception as e:
            print(f"[AFL] Exception: {type(e).__name__}: {e}",
                  file=sys.stderr, flush=True)
            raise

    hook_handle = ql.hook_address(start_afl, target_addr)
    print(f"[main] Hook đã đăng ký tại {target_addr:#x} (handle={hook_handle})",
          file=sys.stderr, flush=True)

    # Gọi emu_start với 'end' là POSITIONAL argument bắt buộc trong version này
    # Truyền 0 làm end nghĩa là "không có địa chỉ dừng cụ thể, chạy đến timeout"
    print(f"[main] Bắt đầu emu_start tại {target_addr:#x}...",
          file=sys.stderr, flush=True)
    try:
        ql.emu_start(target_addr, 0, 5_000_000)   # begin, end, timeout (positional)
        print(f"[main] emu_start kết thúc bình thường",
              file=sys.stderr, flush=True)
    except Exception as e:
        print(f"[main] emu_start exception: {type(e).__name__}: {e}",
              file=sys.stderr, flush=True)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <target_function> <input_file>")
        print()
        print("Các target hợp lệ:")
        for name, offset in TARGET_FUNCTIONS.items():
            print(f"  {name:<30}  offset={offset:#x}")
        print()
        print("Ví dụ chạy AFL++:")
        print(f"  afl-fuzz -i in/ -o out_sendv/ -U -t 500 -- python3 {sys.argv[0]} qvm_vdevpeer_sendv @@")
        print(f"  afl-fuzz -i in/ -o out_tap/   -U -t 500 -- python3 {sys.argv[0]} vionet_thread_tap @@")
        print(f"  afl-fuzz -i in/ -o out_avail/ -U -t 500 -- python3 {sys.argv[0]} virtq_avail_get @@")
        print()
        print("Debug thủ công (không cần AFL):")
        print(f"  python3 {sys.argv[0]} qvm_vdevpeer_sendv in/arp_request.bin")
        sys.exit(1)

    setup_and_fuzz(sys.argv[1], sys.argv[2])
