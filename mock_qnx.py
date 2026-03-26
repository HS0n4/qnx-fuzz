"""
mock_qnx.py — Hook tất cả QNX-specific imports của vdev-shmem.so.

Mỗi hook nhận (ql: Qiling) và:
  - Đọc arguments theo x86_64 SysV ABI (rdi, rsi, rdx, rcx, r8, r9)
  - Ghi return value vào rax
  - Optionally log để debug

Import table của vdev-shmem.so (các symbol cần mock):
  pthread_mutex_lock / unlock / init / destroy
  shm_open, shm_unlink, ftruncate, shm_ctl
  mmap, munmap, mlock
  MsgSendPulsePtr_r
  ConnectAttach_r, ConnectDetach, ConnectServerInfo_r
  qvm_channel, qvm_callback_pulse, qvm_outff
  gasp_lock, gasp_unlock, gasp_find_free, gasp_region_set_soft
  guest_cpu_read
  hyp_shm_create, hyp_shm_attach, hyp_shm_detach, hyp_shm_size
  hyp_shm_client, hyp_shm_name, hyp_shm_data, hyp_shm_poke
  vpci_*, gfdt_*, guest_intr_signal, vdev_register_for_system_pulse
  mem_offset
"""

import struct
import logging

log = logging.getLogger("mock_qnx")

# ── Fake heap allocator ───────────────────────────────────────────────────────
_fake_heap_base = 0x70000000
_fake_heap_ptr  = _fake_heap_base
_fake_heap_size = 64 * 1024 * 1024   # 64 MB fake heap


def heap_init(ql):
    global _fake_heap_ptr
    _fake_heap_ptr = _fake_heap_base
    ql.mem.map(_fake_heap_base, _fake_heap_size, info="fake_heap")
    ql.mem.write(_fake_heap_base, b'\x00' * _fake_heap_size)


def heap_alloc(ql, size: int, zero: bool = True) -> int:
    global _fake_heap_ptr
    size = (size + 0xf) & ~0xf   # 16-byte align
    ptr = _fake_heap_ptr
    _fake_heap_ptr += size
    if _fake_heap_ptr > _fake_heap_base + _fake_heap_size:
        raise MemoryError("fake heap exhausted")
    if zero:
        ql.mem.write(ptr, b'\x00' * size)
    return ptr


# ── Fuzz data buffer (set by harness before each call) ────────────────────────
_fuzz_data = b""
_fuzz_pos   = 0


def set_fuzz_data(data: bytes):
    global _fuzz_data, _fuzz_pos
    _fuzz_data = data
    _fuzz_pos  = 0


def _read_fuzz(n: int) -> bytes:
    global _fuzz_pos
    chunk = _fuzz_data[_fuzz_pos:_fuzz_pos + n]
    _fuzz_pos += n
    return chunk.ljust(n, b'\x00')


# ── Saved state for cross-hook coordination ───────────────────────────────────
_fake_hyp_shm_pool  = {}   # hsp → (shm_buf_addr, size)
_fake_client_pool   = {}   # hsp → client_addr
_fake_shm_fd        = 3
_fake_shm_buf_addr  = 0    # set during heap_init


def _setup_fake_shm_buf(ql, size=4*1024*1024):
    """Allocate a persistent fake shared memory buffer."""
    global _fake_shm_buf_addr
    _fake_shm_buf_addr = heap_alloc(ql, size)
    return _fake_shm_buf_addr


# ── Hook registration ─────────────────────────────────────────────────────────

def register_all(ql):
    """Register all QNX mock hooks on ql. Call after ql.os.set_api() is ready."""

    # ── pthread ──────────────────────────────────────────────────────────────
    for name in ("pthread_mutex_lock", "pthread_mutex_unlock",
                 "pthread_mutex_init", "pthread_mutex_destroy",
                 "pthread_mutex_trylock"):
        def _mutex(ql, name=name):
            log.debug("mock %s", name)
            ql.arch.regs.rax = 0
        ql.os.set_api(name, _mutex)

    # ── POSIX shm ─────────────────────────────────────────────────────────────
    def _shm_open(ql):
        # rdi = name ptr, rsi = flags, rdx = mode
        name_ptr = ql.arch.regs.rdi
        name = ql.mem.string(name_ptr)
        log.debug("mock shm_open(%s)", name)
        ql.arch.regs.rax = _fake_shm_fd
    ql.os.set_api("shm_open", _shm_open)

    def _shm_unlink(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("shm_unlink", _shm_unlink)

    def _ftruncate(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("ftruncate", _ftruncate)

    def _shm_ctl(ql):
        # QNX shm_ctl — just return 0
        ql.arch.regs.rax = 0
    ql.os.set_api("shm_ctl", _shm_ctl)

    # ── mmap / munmap / mlock ─────────────────────────────────────────────────
    def _mmap(ql):
        # rdi=addr, rsi=size, rdx=prot, rcx=flags, r8=fd, r9=offset
        size = ql.arch.regs.rsi
        ptr  = heap_alloc(ql, max(size, 0x1000))
        log.debug("mock mmap(size=0x%x) → 0x%x", size, ptr)
        ql.arch.regs.rax = ptr
    ql.os.set_api("mmap", _mmap)

    def _munmap(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("munmap", _munmap)

    def _mlock(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("mlock", _mlock)

    def _mem_offset(ql):
        # int mem_offset(void *addr, int fd, size_t len, off_t *offset, size_t *contig)
        # rdi=addr, rsi=fd, rdx=len, rcx=offset_ptr, r8=contig_ptr
        rdx = ql.arch.regs.rdx
        rcx = ql.arch.regs.rcx   # off_t *offset
        r8  = ql.arch.regs.r8    # size_t *contig
        # Write fake physical offset and contiguous size
        ql.mem.write(rcx, struct.pack("<q", 0x40000000))   # fake phys offset
        ql.mem.write(r8,  struct.pack("<Q", rdx))           # all contiguous
        ql.arch.regs.rax = 0
    ql.os.set_api("mem_offset", _mem_offset)

    # ── QNX IPC ───────────────────────────────────────────────────────────────
    def _connect_attach(ql):
        # int ConnectAttach_r(uint32_t nd, pid_t pid, int chid, uint index, int flags)
        log.debug("mock ConnectAttach_r → fake coid=10")
        ql.arch.regs.rax = 10   # fake coid
    ql.os.set_api("ConnectAttach_r", _connect_attach)

    def _connect_detach(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("ConnectDetach", _connect_detach)

    def _connect_server_info(ql):
        # int ConnectServerInfo_r(pid_t pid, int coid, struct _server_info *info)
        ql.arch.regs.rax = 0
    ql.os.set_api("ConnectServerInfo_r", _connect_server_info)

    def _msg_send_pulse(ql):
        # int MsgSendPulsePtr_r(int coid, int priority, int code, void *value)
        coid  = ql.arch.regs.rdi
        code  = ql.arch.regs.rdx & 0xffffffff
        value = ql.arch.regs.rcx
        log.info("mock MsgSendPulsePtr_r(coid=%d, code=%d, value=0x%x)",
                 coid, code, value)
        ql.arch.regs.rax = 0
    ql.os.set_api("MsgSendPulsePtr_r", _msg_send_pulse)

    # ── qvm helpers ──────────────────────────────────────────────────────────
    def _qvm_channel(ql):
        ql.arch.regs.rax = 7   # fake channel id
    ql.os.set_api("qvm_channel", _qvm_channel)

    def _qvm_callback_pulse(ql):
        # qvm_callback_pulse(fn, arg, prio, sigevent*, flags)
        # fills in sigevent* with pulse info — write fake sigevent
        sigev_ptr = ql.arch.regs.rcx   # sigevent* (4th arg)
        if sigev_ptr:
            # sigevent layout (simplified):
            #   +0x00: sigev_notify (int)
            #   +0x08: union { sigev_signo, sigev_value.sival_ptr, ... }
            #   sigev_value.sival_ptr at +0x08 (pointer to callback arg)
            # Write a recognizable fake value
            ql.mem.write(sigev_ptr, b'\x00' * 0x20)
            ql.mem.write(sigev_ptr + 0x08, struct.pack("<Q", ql.arch.regs.rsi))
            # sigev_code at +0x14 (int): write -60 (SIGEV_PULSE_INIT typical code)
            ql.mem.write(sigev_ptr + 0x14, struct.pack("<i", -60))
        ql.arch.regs.rax = 0
    ql.os.set_api("qvm_callback_pulse", _qvm_callback_pulse)

    def _qvm_overlap(ql):
        # int qvm_overlap(long delta, int access_size, int field_offset, int field_size)
        # returns non-zero if [delta, delta+access_size) overlaps [field_offset, field_offset+field_size)
        delta      = ql.arch.regs.rdi
        acc_size   = ql.arch.regs.rsi & 0xffffffff
        field_off  = ql.arch.regs.rdx & 0xffffffff
        field_size = ql.arch.regs.rcx & 0xffffffff
        # delta is signed
        if delta > (1 << 63):
            delta -= (1 << 64)
        overlap = not (delta + acc_size <= field_off or delta >= field_off + field_size)
        ql.arch.regs.rax = 1 if overlap else 0
    ql.os.set_api("qvm_overlap", _qvm_overlap)

    def _qvm_outff(ql):
        # qvm_outff(flags, fmt, ...) — fatal error in hypervisor, exits
        # We convert this to a crash signal so AFL++ catches it
        fmt_ptr = ql.arch.regs.rsi
        try:
            fmt = ql.mem.string(fmt_ptr)
            log.warning("qvm_outff: %s", fmt)
        except Exception:
            pass
        # Simulate crash — write to unmapped addr
        ql.mem.write(0x0, b'\xcc')
    ql.os.set_api("qvm_outff", _qvm_outff)

    def _qvm_parse_num(ql):
        # qvm_parse_num(str, base, uint64_t *result)
        rdx = ql.arch.regs.rdx
        ql.mem.write(rdx, struct.pack("<Q", 1))   # fake: always parse as 1 page
        ql.arch.regs.rax = 0
    ql.os.set_api("qvm_parse_num", _qvm_parse_num)

    # ── GASP (guest address space protection) ────────────────────────────────
    def _gasp_lock(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("gasp_lock", _gasp_lock)

    def _gasp_unlock(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("gasp_unlock", _gasp_unlock)

    def _gasp_find_free(ql):
        # uint64_t gasp_find_free(gasp*, flags, size, align)
        # Return a fake GPA for the shmem region
        size = ql.arch.regs.rdx
        fake_gpa = heap_alloc(ql, size if size > 0 else 0x10000)
        log.debug("mock gasp_find_free(size=0x%x) → 0x%x", size, fake_gpa)
        ql.arch.regs.rax = fake_gpa
    ql.os.set_api("gasp_find_free", _gasp_find_free)

    def _gasp_region_set_soft(ql):
        # int gasp_region_set_soft(gasp*, int add, gasp_region*)
        ql.arch.regs.rax = 1   # 1 = success (non-zero means OK per do_create check)
    ql.os.set_api("gasp_region_set_soft", _gasp_region_set_soft)

    # ── guest_cpu_read ────────────────────────────────────────────────────────
    def _guest_cpu_read(ql):
        # int guest_cpu_read(guest_cpu*, int, qvm_state_block* oopnd, int, void* dst, uint size)
        # rdi=gcp, rsi=0, rdx=oopnd, rcx=1, r8=dst, r9=size
        dst  = ql.arch.regs.r8
        size = ql.arch.regs.r9 & 0xffffffff
        # Copy next 'size' bytes from fuzz input into dst
        data = _read_fuzz(size)
        if dst and size:
            ql.mem.write(dst, data)
        ql.arch.regs.rax = 0   # 0 = success
    ql.os.set_api("guest_cpu_read", _guest_cpu_read)

    # ── hyp_shm_* internal functions ─────────────────────────────────────────
    # These are INTERNAL to vdev-shmem.so (not imported), so they'll be
    # called at their actual addresses inside the emulated .so.
    # We only need to mock truly-external symbols.

    # ── vdev helpers ─────────────────────────────────────────────────────────
    def _vdev_register_for_system_pulse(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("vdev_register_for_system_pulse", _vdev_register_for_system_pulse)

    def _guest_intr_signal(ql):
        ql.arch.regs.rax = 0
    ql.os.set_api("guest_intr_signal", _guest_intr_signal)

    # ── vpci helpers ─────────────────────────────────────────────────────────
    for name in ("vpci_init_rw", "vpci_cfg_write", "vpci_region_update",
                 "vpci_ctrl_pci_bars"):
        def _vpci(ql, name=name):
            log.debug("mock %s", name)
            ql.arch.regs.rax = 0
        ql.os.set_api(name, _vpci)

    # ── gfdt helpers ─────────────────────────────────────────────────────────
    for name in ("gfdt_add_vdev", "gfdt_update_prop_string",
                 "gfdt_update_reg", "gfdt_update_interrupts"):
        def _gfdt(ql, name=name):
            log.debug("mock %s", name)
            ql.arch.regs.rax = 1
        ql.os.set_api(name, _gfdt)

    # ── strerror / __get_errno_ptr / __stack_chk_fail ────────────────────────
    _errno_buf_addr = None

    def _get_errno_ptr(ql):
        nonlocal _errno_buf_addr
        if _errno_buf_addr is None:
            _errno_buf_addr = heap_alloc(ql, 8)
            ql.mem.write(_errno_buf_addr, struct.pack("<i", 0))
        ql.arch.regs.rax = _errno_buf_addr
    ql.os.set_api("__get_errno_ptr", _get_errno_ptr)

    _strerror_buf_addr = None

    def _strerror(ql):
        nonlocal _strerror_buf_addr
        if _strerror_buf_addr is None:
            _strerror_buf_addr = heap_alloc(ql, 128)
        msg = b"mock error\x00"
        ql.mem.write(_strerror_buf_addr, msg)
        ql.arch.regs.rax = _strerror_buf_addr
    ql.os.set_api("strerror", _strerror)

    def _stack_chk_fail(ql):
        # Stack smash detected → treat as crash
        raise Exception("__stack_chk_fail: stack smashing detected")
    ql.os.set_api("__stack_chk_fail", _stack_chk_fail)

    log.debug("All QNX mocks registered.")
