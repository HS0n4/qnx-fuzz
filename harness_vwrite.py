#!/usr/bin/env python3
"""
harness_vwrite.py — Unicorn-based harness for fuzzing vdev-shmem.so::vdshmem_vwrite

Uses unicorn directly (no OS emulation needed) since all external calls are hooked.

Usage:
  python3 harness_vwrite.py [input_file] [--mode factory|data|full] [--debug]

AFL++ integration:
  afl-fuzz -i corpus/ -o findings/ -- python3 harness_vwrite.py @@ --mode full

Function addresses (Ghidra base 0x100000, .so mapped at LOAD_BASE):
  vdshmem_vwrite @ LOAD_BASE + 0x2530
"""

import os
import sys
import struct
import logging
import argparse
from collections import defaultdict

try:
    from unicorn import *
    from unicorn.x86_const import *
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection
except ImportError as e:
    print(f"[!] Missing: {e}  →  pip install unicorn pyelftools")
    sys.exit(1)

from structs import (
    VDEV_SIZE, STATE_SIZE_BYTES, VOPND_SIZE, CLIENT_SIZE,
    VDEV_V_DEVICE, VDEV_V_GSP, VDEV_V_BLOCK_LOC, VDEV_V_BLOCK_TYPE,
    VDEV_V_INTR_PARAM,
    STATE_CONNS, STATE_SIG, STATE_STATUS, STATE_SIZE, STATE_NAME,
    STATE_NCONNS, STATE_MIN_FREE,
    VOPND_LOCATION, VOPND_LENGTH, VOPND_TYPE,
    CLIENT_GPA, CLIENT_IS_ACTIVE,
    COOKIE_FACTORY, COOKIE_DATA_BASE,
    GUEST_SHM_SIGNATURE, MMIO_BASE_GPA, DATA_BASE_GPA,
    pack_vdev, pack_shmem_state, pack_vopnd, pack_client,
)

logging.basicConfig(level=logging.WARNING)
log = logging.getLogger("harness")

# ── Config ────────────────────────────────────────────────────────────────────
BINARY   = os.environ.get("VDEV_SHMEM_SO",
           "/home/hson/work/QNX/rev_files/vdev-shmem.so.sym")

# Memory layout
LOAD_BASE    = 0x00100000        # map .so here (matches Ghidra base exactly)
STACK_BASE   = 0x7fff0000
STACK_SIZE   = 0x10000
HEAP_BASE    = 0x20000000
HEAP_SIZE    = 64 * 1024 * 1024
SENTINEL     = 0xdeadc0de0000    # return address → triggers end of emulation

# Function offsets from LOAD_BASE
VWRITE_OFF   = 0x2530    # vdshmem_vwrite
CONTROL_OFF  = 0x2f30    # vdshmem_control
PULSE_OFF    = 0x2db0    # vdshmem_pulse

# _pulse struct layout (QNX):
#   +0x00 uint16 type
#   +0x02 uint16 subtype
#   +0x04 int8   code     ← -0x23 (0xdd) triggers handler
#   +0x05 uint8[3] zero
#   +0x08 int32  value
#   +0x0c int32  scoid
PULSE_SIZE   = 0x10

# Input mode selectors for run():
#   byte[0] = 0x00/0x01/0x02/0x03 → vwrite (existing, data/factory)
#   byte[0] = 0x20                 → vdshmem_control: byte[1]=ctrl, byte[2:]=arg
#   byte[0] = 0x40                 → vdshmem_pulse:   byte[1]=code (int8)

PAGE = 0x1000

def align_up(n, a=PAGE): return (n + a - 1) & ~(a - 1)


# ── ELF loader ────────────────────────────────────────────────────────────────

class ElfLoader:
    """Load ELF segments into unicorn and resolve PLT entries."""

    def __init__(self, path: str):
        self.path  = path
        self.syms  = {}   # name → addr (after relocation)
        self.plts  = {}   # name → plt_addr
        self._load_info()

    def _load_info(self):
        with open(self.path, "rb") as f:
            elf = ELFFile(f)
            # Collect dynamic symbols
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym:
                for sym in dynsym.iter_symbols():
                    if sym.name:
                        self.syms[sym.name] = sym.entry.st_value

    def load_into(self, mu: Uc, base: int) -> int:
        """Map all PT_LOAD segments. Returns highest mapped address."""
        with open(self.path, "rb") as f:
            elf = ELFFile(f)
            hi = base
            for seg in elf.iter_segments():
                if seg.header.p_type != "PT_LOAD":
                    continue
                vaddr = base + seg.header.p_vaddr
                fsize = seg.header.p_filesz
                msize = align_up(seg.header.p_memsz)
                if msize == 0:
                    continue
                lo = vaddr & ~(PAGE - 1)
                hi_seg = align_up(vaddr + msize)
                if hi_seg > hi:
                    hi = hi_seg
                mu.mem_map(lo, hi_seg - lo)
                mu.mem_write(vaddr, seg.data())
            return hi

    def apply_relocations(self, mu: Uc, base: int, hook_map: dict,
                          data_vars: dict = None):
        """
        Apply RELA relocations.
        hook_map:  { symbol_name: stub_addr }   — function stubs
        data_vars: { symbol_name: data_addr }   — global data vars (e.g. __stack_chk_guard)
        """
        if data_vars is None:
            data_vars = {}

        with open(self.path, "rb") as f:
            elf = ELFFile(f)
            dynsym = elf.get_section_by_name(".dynsym")
            if not dynsym:
                return

            for section in elf.iter_sections():
                if not isinstance(section, RelocationSection):
                    continue
                for rel in section.iter_relocations():
                    sym = dynsym.get_symbol(rel.entry.r_info_sym)
                    target = base + rel.entry.r_offset
                    r_type = rel.entry.r_info_type

                    # R_X86_64_RELATIVE (8): base + addend, no symbol needed
                    if r_type == 8:
                        addend = rel.entry.r_addend if rel.is_RELA() else 0
                        mu.mem_write(target, struct.pack("<Q", base + addend))
                        continue

                    if not sym or not sym.name:
                        continue

                    if sym.name in hook_map:
                        stub_addr = hook_map[sym.name]
                        if r_type in (6, 7):   # GLOB_DAT / JUMP_SLOT
                            mu.mem_write(target, struct.pack("<Q", stub_addr))
                            log.debug("hooked %-35s @ GOT 0x%x → stub 0x%x",
                                      sym.name, target, stub_addr)
                    elif sym.name in data_vars:
                        # Patch GOT entry to point to our fake data variable
                        if r_type in (6, 7):
                            mu.mem_write(target, struct.pack("<Q", data_vars[sym.name]))
                            log.debug("data  %-35s @ GOT 0x%x → 0x%x",
                                      sym.name, target, data_vars[sym.name])


# ── Fake heap ─────────────────────────────────────────────────────────────────

class FakeHeap:
    def __init__(self, mu: Uc, base: int, size: int):
        self.mu   = mu
        self.base = base
        self.ptr  = base
        self.end  = base + size
        mu.mem_map(base, size)
        mu.mem_write(base, b'\x00' * size)

    def alloc(self, size: int, zero: bool = True) -> int:
        size = align_up(size, 16)
        if self.ptr + size > self.end:
            raise MemoryError("fake heap exhausted")
        addr = self.ptr
        self.ptr += size
        if zero:
            self.mu.mem_write(addr, b'\x00' * size)
        return addr


# ── Hook stubs ────────────────────────────────────────────────────────────────
# Each external symbol gets a unique "stub" address in a dedicated page.
# When unicorn hits the stub, it fires a hook that sets rax and returns.

STUB_PAGE   = 0x0fff0000
STUB_SIZE   = PAGE
STUB_STEP   = 8   # each stub is 8 bytes (RET instruction)

_stub_counter = 0
_stub_map: dict[int, str] = {}   # stub_addr → symbol name


def _alloc_stub(mu: Uc) -> int:
    global _stub_counter
    addr = STUB_PAGE + _stub_counter * STUB_STEP
    _stub_counter += 1
    # Write RET (0xc3) so unicorn can step through if not hooked
    mu.mem_write(addr, b'\xc3')
    return addr


def _build_stubs(mu: Uc, symbols: list[str]) -> dict[str, int]:
    """Allocate one stub address per symbol. Returns name→addr."""
    return {name: _alloc_stub(mu) for name in symbols}


# ── Return value logic for each external function ────────────────────────────

_fuzz_data = bytearray()
_fuzz_pos  = 0
_errno_ptr = 0


def set_fuzz_data(data: bytes):
    global _fuzz_data, _fuzz_pos
    _fuzz_data = bytearray(data)
    _fuzz_pos  = 0


def _fuzz_read(n: int) -> bytes:
    global _fuzz_pos
    chunk = bytes(_fuzz_data[_fuzz_pos:_fuzz_pos + n])
    _fuzz_pos += n
    return chunk.ljust(n, b'\x00')


def make_hook_dispatch(heap: FakeHeap, stubs: dict[str, int],
                       on_mmap=None) -> callable:
    """
    Returns a unicorn hook function that dispatches on stub address.
    Sets rax (return value) and RIP = [rsp] then rsp += 8 (simulate RET).

    on_mmap: optional callback(ptr) called each time mmap returns an address.
             Used by ShmemHarness to track allocations for Bug #1 oracle.
    """
    # Build reverse map: stub_addr → handler
    handlers: dict[int, callable] = {}

    def reg(names, fn):
        for n in (names if isinstance(names, list) else [names]):
            if n in stubs:
                handlers[stubs[n]] = fn

    # ── pthread ──────────────────────────────────────────────────────────
    reg(["pthread_mutex_lock", "pthread_mutex_unlock",
         "pthread_mutex_init", "pthread_mutex_destroy"],
        lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))

    # ── shm / file ───────────────────────────────────────────────────────
    # shm_open behaviour:
    #   hyp_shm_attach first tries shm_open(name, O_RDWR=0x02) to open an
    #   existing shmem.  If that fails with ENOENT it retries with O_CREAT.
    #   Always returning success would put us on the "existing shmem" path
    #   which then calls fstat() and checks st_size > 0, causing a busy-wait
    #   loop that exhausts and returns EBUSY.  Instead: fail the plain open
    #   (set errno=ENOENT) so hyp_shm_attach takes the "create new" path.
    def _shm_open(mu, addr):
        flags = mu.reg_read(UC_X86_REG_RSI)
        if flags & 0x100:           # O_CREAT bit set → creation path
            mu.reg_write(UC_X86_REG_RAX, 3)
        else:                       # plain open → pretend ENOENT
            mu.mem_write(errno_buf, struct.pack("<i", 2))  # errno = ENOENT
            mu.reg_write(UC_X86_REG_RAX, 0xffffffffffffffff)  # -1
    reg(["shm_open"], _shm_open)

    reg(["shm_unlink"],  lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))
    reg(["ftruncate"],   lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))
    reg(["shm_ctl"],     lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))
    reg(["mlock"],       lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))
    reg(["munmap"],      lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))

    def _mmap(mu, addr):
        size = mu.reg_read(UC_X86_REG_RSI)
        # Cap size: large fuzz values would exhaust the fake heap.
        # The actual shmem header is small; cap at 1 MB.
        alloc_size = min(size, 1 << 20) if size else PAGE
        ptr  = heap.alloc(max(alloc_size, PAGE))
        if on_mmap:
            on_mmap(ptr)
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["mmap"], _mmap)

    def _mem_offset(mu, addr):
        rdx = mu.reg_read(UC_X86_REG_RDX)   # len
        rcx = mu.reg_read(UC_X86_REG_RCX)   # off_t *
        r8  = mu.reg_read(UC_X86_REG_R8)    # size_t * contig
        mu.mem_write(rcx, struct.pack("<q", 0x40000000))
        mu.mem_write(r8,  struct.pack("<Q", rdx))
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["mem_offset"], _mem_offset)

    # ── IPC ──────────────────────────────────────────────────────────────
    reg(["ConnectAttach_r"],    lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 10))
    reg(["ConnectDetach"],      lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))
    reg(["ConnectServerInfo_r"],lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))

    def _msg_pulse(mu, addr):
        coid = mu.reg_read(UC_X86_REG_RDI)
        code = mu.reg_read(UC_X86_REG_RDX) & 0xffffffff
        val  = mu.reg_read(UC_X86_REG_RCX)
        log.info("MsgSendPulsePtr_r(coid=%d, code=%d, val=0x%x)", coid, code, val)
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["MsgSendPulsePtr_r"], _msg_pulse)

    # ── qvm ──────────────────────────────────────────────────────────────
    reg(["qvm_channel"], lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 7))

    def _qvm_callback_pulse(mu, addr):
        # Fill sigevent* (4th arg = rcx) with fake values.
        # On QNX x86_64 the sigevent struct layout is:
        #   +0x00 sigev_notify (int)
        #   +0x04 __sigev_un (int/union)
        #   +0x08 padding (8 bytes — makes sigev_value 16-byte aligned)
        #   +0x10 sigev_value.sival_ptr (void*) ← confirmed by do_create assembly
        #   +0x14 __sigev_un2.__st.__sigev_code (int) ← used by do_create as 6th arg
        sigev = mu.reg_read(UC_X86_REG_RCX)
        arg   = mu.reg_read(UC_X86_REG_RSI)   # pvVar11 = client_connection*
        if sigev:
            mu.mem_write(sigev,        b'\x00' * 0x30)
            mu.mem_write(sigev + 0x10, struct.pack("<Q", arg))   # sigev_value.sival_ptr = pvVar11
            mu.mem_write(sigev + 0x18, struct.pack("<i", -60))   # __sigev_un2.__st.__sigev_code
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["qvm_callback_pulse"], _qvm_callback_pulse)

    def _qvm_overlap(mu, addr):
        # int qvm_overlap(long delta, int acc_size, int field_off, int field_size)
        delta      = mu.reg_read(UC_X86_REG_RDI)
        acc_size   = mu.reg_read(UC_X86_REG_RSI) & 0xffffffff
        field_off  = mu.reg_read(UC_X86_REG_RDX) & 0xffffffff
        field_size = mu.reg_read(UC_X86_REG_RCX) & 0xffffffff
        if delta >= (1 << 63): delta -= (1 << 64)
        overlap = not (delta + acc_size <= field_off or delta >= field_off + field_size)
        mu.reg_write(UC_X86_REG_RAX, 1 if overlap else 0)
    reg(["qvm_overlap"], _qvm_overlap)

    def _qvm_outff(mu, addr):
        # Fatal in real system (calls exit). Read the message and raise directly
        # so the fuzzer records a clean exception rather than a spurious UC_ERR.
        fmt = mu.reg_read(UC_X86_REG_RSI)
        msg = "qvm_outff"
        try:
            raw = bytes(mu.mem_read(fmt, 80)).split(b'\x00')[0]
            msg = raw.decode(errors='replace')
            log.warning("qvm_outff: %s", msg)
        except Exception:
            pass
        raise Exception(f"qvm_outff: {msg}")
    reg(["qvm_outff"], _qvm_outff)

    reg(["qvm_parse_num"], lambda mu, _: (
        mu.mem_write(mu.reg_read(UC_X86_REG_RDX), struct.pack("<Q", 1)),
        mu.reg_write(UC_X86_REG_RAX, 0)
    ))

    # ── GASP ─────────────────────────────────────────────────────────────
    reg(["gasp_lock"],   lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))
    reg(["gasp_unlock"], lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))

    def _gasp_find_free(mu, addr):
        # gasp_find_free just returns a guest VA; the size is not actually
        # allocated as RAM — cap it so oversized fuzz inputs don't exhaust heap.
        ptr  = heap.alloc(PAGE)
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["gasp_find_free"], _gasp_find_free)

    import random as _rnd
    def _gasp_rss(mu, addr):
        # 10% chance of failure → triggers qvm_outff("failed removing shmem region")
        mu.reg_write(UC_X86_REG_RAX, 0 if _rnd.random() < 0.10 else 1)
    reg(["gasp_region_set_soft"], _gasp_rss)

    # ── guest_cpu_read ────────────────────────────────────────────────────
    def _guest_cpu_read(mu, addr):
        dst  = mu.reg_read(UC_X86_REG_R8)
        size = mu.reg_read(UC_X86_REG_R9) & 0xffffffff
        data = _fuzz_read(size)
        if dst and size:
            mu.mem_write(dst, data)
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["guest_cpu_read"], _guest_cpu_read)

    # ── vdev / PCI / gfdt helpers + all remaining PLT symbols ──────────────
    for name in ["vdev_register_for_system_pulse", "guest_intr_signal",
                 "vpci_init_rw", "vpci_cfg_write", "vpci_region_update",
                 "vpci_ctrl_pci_bars", "vpci_cfg_read", "vdev_register_factory",
                 "gfdt_add_vdev", "gfdt_update_prop_string",
                 "gfdt_update_reg", "gfdt_update_interrupts",
                 "guest_cpu_write",
                 # pthread mutex attr
                 "pthread_mutexattr_init", "pthread_mutexattr_destroy",
                 "pthread_mutexattr_setpshared", "pthread_mutexattr_setrobust",
                 "pthread_mutex_consistent",
                 # QNX atomic ops
                 "atomic_clr_value", "atomic_set_value", "atomic_set",
                 # libc misc
                 "usleep", "getpid", "uname", "close", "kill",
                 "strcpy", "strtoul", "free",
                 ]:
        reg([name], lambda mu, _, n=name: (
            log.debug("hook %s", n),
            mu.reg_write(UC_X86_REG_RAX, 0)
        ))

    # malloc / calloc — return real heap memory
    def _malloc(mu, addr):
        size = mu.reg_read(UC_X86_REG_RDI)
        ptr  = heap.alloc(max(size, 8))
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["malloc"], _malloc)

    def _calloc(mu, addr):
        n    = mu.reg_read(UC_X86_REG_RDI)
        size = mu.reg_read(UC_X86_REG_RSI)
        ptr  = heap.alloc(max(n * size, 8))
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["calloc"], _calloc)

    # fstat — return success with a fake stat
    def _fstat(mu, addr):
        buf = mu.reg_read(UC_X86_REG_RSI)
        if buf:
            mu.mem_write(buf, b'\x00' * 0x60)
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["fstat"], _fstat)

    # ── errno / strerror ──────────────────────────────────────────────────
    errno_buf = heap.alloc(8)   # zero-initialized by FakeHeap (errno = 0)

    def _get_errno_ptr(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, errno_buf)
    reg(["__get_errno_ptr"], _get_errno_ptr)

    strerror_buf = heap.alloc(128)
    mu_ref = [None]

    def _strerror(mu, addr):
        mu.mem_write(strerror_buf, b"mock error\x00")
        mu.reg_write(UC_X86_REG_RAX, strerror_buf)
    reg(["strerror"], _strerror)

    def _stack_chk_fail(mu, addr):
        raise Exception("__stack_chk_fail: stack smash detected → CRASH")
    reg(["__stack_chk_fail"], _stack_chk_fail)

    # ── fnmatch / memchr / strchr / strcmp / strlen / memcpy ─────────────
    # These are libc functions — implement them ourselves since no libc
    def _fnmatch(mu, addr):
        # int fnmatch(pattern, str, flags)
        mu.reg_write(UC_X86_REG_RAX, 0)   # always match → allow all names
    reg(["fnmatch"], _fnmatch)

    def _memchr(mu, addr):
        ptr = mu.reg_read(UC_X86_REG_RDI)
        c   = mu.reg_read(UC_X86_REG_RSI) & 0xff
        n   = mu.reg_read(UC_X86_REG_RDX)
        data = bytes(mu.mem_read(ptr, min(n, 4096)))
        idx = data.find(c)
        mu.reg_write(UC_X86_REG_RAX, (ptr + idx) if idx >= 0 else 0)
    reg(["memchr"], _memchr)

    def _strchr(mu, addr):
        ptr = mu.reg_read(UC_X86_REG_RDI)
        c   = mu.reg_read(UC_X86_REG_RSI) & 0xff
        data = bytes(mu.mem_read(ptr, 256))
        idx = data.find(c)
        mu.reg_write(UC_X86_REG_RAX, (ptr + idx) if idx >= 0 else 0)
    reg(["strchr"], _strchr)

    def _strcmp(mu, addr):
        p1 = bytes(mu.mem_read(mu.reg_read(UC_X86_REG_RDI), 256)).split(b'\x00')[0]
        p2 = bytes(mu.mem_read(mu.reg_read(UC_X86_REG_RSI), 256)).split(b'\x00')[0]
        mu.reg_write(UC_X86_REG_RAX, 0 if p1 == p2 else (1 if p1 > p2 else 0xffffffffffffffff))
    reg(["strcmp"], _strcmp)

    def _strlen(mu, addr):
        ptr  = mu.reg_read(UC_X86_REG_RDI)
        data = bytes(mu.mem_read(ptr, 4096))
        mu.reg_write(UC_X86_REG_RAX, data.index(0) if 0 in data else 4096)
    reg(["strlen"], _strlen)

    def _memcpy(mu, addr):
        dst = mu.reg_read(UC_X86_REG_RDI)
        src = mu.reg_read(UC_X86_REG_RSI)
        n   = mu.reg_read(UC_X86_REG_RDX)
        if n > 0:
            mu.mem_write(dst, bytes(mu.mem_read(src, n)))
        mu.reg_write(UC_X86_REG_RAX, dst)
    reg(["memcpy"], _memcpy)

    def _memcmp(mu, addr):
        p1 = bytes(mu.mem_read(mu.reg_read(UC_X86_REG_RDI),
                                mu.reg_read(UC_X86_REG_RDX)))
        p2 = bytes(mu.mem_read(mu.reg_read(UC_X86_REG_RSI),
                                mu.reg_read(UC_X86_REG_RDX)))
        mu.reg_write(UC_X86_REG_RAX, 0 if p1 == p2 else 1)
    reg(["memcmp"], _memcmp)

    def _memmove(mu, addr):
        dst = mu.reg_read(UC_X86_REG_RDI)
        src = mu.reg_read(UC_X86_REG_RSI)
        n   = mu.reg_read(UC_X86_REG_RDX)
        if n > 0:
            mu.mem_write(dst, bytes(mu.mem_read(src, n)))
        mu.reg_write(UC_X86_REG_RAX, dst)
    reg(["memmove"], _memmove)

    def _memset(mu, addr):
        dst = mu.reg_read(UC_X86_REG_RDI)
        c   = mu.reg_read(UC_X86_REG_RSI) & 0xff
        n   = mu.reg_read(UC_X86_REG_RDX)
        if n > 0:
            mu.mem_write(dst, bytes([c]) * n)
        mu.reg_write(UC_X86_REG_RAX, dst)
    reg(["memset"], _memset)

    def _strlcpy(mu, addr):
        dst = mu.reg_read(UC_X86_REG_RDI)
        src = mu.reg_read(UC_X86_REG_RSI)
        n   = mu.reg_read(UC_X86_REG_RDX)
        data = bytes(mu.mem_read(src, min(n, 256))).split(b'\x00')[0]
        copy = data[:n-1] + b'\x00' if n > 0 else b''
        mu.mem_write(dst, copy)
        mu.reg_write(UC_X86_REG_RAX, len(data))
    reg(["strlcpy"], _strlcpy)

    def _memccpy(mu, addr):
        dst = mu.reg_read(UC_X86_REG_RDI)
        src = mu.reg_read(UC_X86_REG_RSI)
        c   = mu.reg_read(UC_X86_REG_RDX) & 0xff
        n   = mu.reg_read(UC_X86_REG_RCX)
        data = bytes(mu.mem_read(src, min(n, 4096)))
        idx = data.find(c)
        if idx >= 0:
            copy = data[:idx+1]
            mu.mem_write(dst, copy)
            mu.reg_write(UC_X86_REG_RAX, dst + idx + 1)
        else:
            mu.mem_write(dst, data[:n])
            mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["memccpy"], _memccpy)

    def _realloc(mu, addr):
        ptr  = mu.reg_read(UC_X86_REG_RDI)
        size = mu.reg_read(UC_X86_REG_RSI)
        new  = heap.alloc(max(size, 8))
        if ptr:
            try:
                old_data = bytes(mu.mem_read(ptr, size))
                mu.mem_write(new, old_data)
            except Exception:
                pass
        mu.reg_write(UC_X86_REG_RAX, new)
    reg(["realloc"], _realloc)

    # ── Dispatcher ───────────────────────────────────────────────────────
    def dispatch(mu, pc, size, user_data):
        if pc not in handlers:
            return
        fn = handlers[pc]
        try:
            fn(mu, pc)
        except Exception as e:
            raise
        # Simulate RET: rip = [rsp], rsp += 8
        rsp = mu.reg_read(UC_X86_REG_RSP)
        ret = struct.unpack("<Q", bytes(mu.mem_read(rsp, 8)))[0]
        mu.reg_write(UC_X86_REG_RSP, rsp + 8)
        mu.reg_write(UC_X86_REG_RIP, ret)

    return dispatch, set(handlers.keys())


# ── Main harness class ────────────────────────────────────────────────────────

class ShmemHarness:
    def __init__(self, mode: str = "full"):
        self.mode = mode
        self.mu: Uc = None
        self.heap: FakeHeap = None
        self.vdev_addr = self.state_addr = self.conns_addr = 0
        self.client_addr = self.vopnd_addr = self.oopnd_addr = self.gcp_addr = 0
        self.fn_vwrite   = LOAD_BASE + VWRITE_OFF
        self.fn_control  = LOAD_BASE + CONTROL_OFF
        self.fn_pulse    = LOAD_BASE + PULSE_OFF
        # Reusable arg buffer for control calls (allocated once in setup)
        self._arg_buf     = 0
        self._arg_buf_sz  = 256
        # Track last mmap return value for Bug #1 oracle
        self._last_mmap   = [0]   # list wrapper so lambda can mutate it

    def setup(self):
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.mu = mu

        # Map stub page
        mu.mem_map(STUB_PAGE, STUB_SIZE)
        mu.mem_write(STUB_PAGE, b'\xc3' * STUB_SIZE)

        # Map sentinel page (return address trap)
        mu.mem_map(SENTINEL & ~(PAGE-1), PAGE)

        # Stack
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_write(STACK_BASE, b'\x00' * STACK_SIZE)

        # Heap
        self.heap = FakeHeap(mu, HEAP_BASE, HEAP_SIZE)

        # Load .so
        loader = ElfLoader(BINARY)
        loader.load_into(mu, LOAD_BASE)

        # Collect external symbols needed
        needed = [
            "pthread_mutex_lock", "pthread_mutex_unlock",
            "pthread_mutex_init", "pthread_mutex_destroy",
            "shm_open", "shm_unlink", "ftruncate", "shm_ctl",
            "mmap", "munmap", "mlock", "mem_offset",
            "ConnectAttach_r", "ConnectDetach", "ConnectServerInfo_r",
            "MsgSendPulsePtr_r",
            "qvm_channel", "qvm_callback_pulse", "qvm_overlap", "qvm_outff",
            "qvm_parse_num",
            "gasp_lock", "gasp_unlock", "gasp_find_free", "gasp_region_set_soft",
            "guest_cpu_read",
            "vdev_register_for_system_pulse", "guest_intr_signal",
            "vpci_init_rw", "vpci_cfg_write", "vpci_region_update",
            "vpci_ctrl_pci_bars", "vpci_cfg_read", "vdev_register_factory",
            "gfdt_add_vdev", "gfdt_update_prop_string",
            "gfdt_update_reg", "gfdt_update_interrupts",
            "guest_cpu_write",
            "__get_errno_ptr", "strerror", "__stack_chk_fail",
            "fnmatch", "memchr", "strchr", "strcmp", "strlen",
            "memcpy", "memcmp", "memmove", "memset", "strlcpy",
            "memccpy", "realloc",
            "malloc", "calloc", "free", "fstat",
            "pthread_mutexattr_init", "pthread_mutexattr_destroy",
            "pthread_mutexattr_setpshared", "pthread_mutexattr_setrobust",
            "pthread_mutex_consistent",
            "atomic_clr_value", "atomic_set_value", "atomic_set",
            "usleep", "getpid", "uname", "close", "kill",
            "strcpy", "strtoul",
        ]

        stubs = _build_stubs(mu, needed)
        dispatch, hooked = make_hook_dispatch(
            self.heap, stubs,
            on_mmap=lambda ptr: self._last_mmap.__setitem__(0, ptr),
        )

        # Fake global data vars that are NOT functions:
        # __stack_chk_guard: allocate a canary qword, write a non-zero value
        canary_ptr  = self.heap.alloc(8)   # address of the canary value
        canary_val  = self.heap.alloc(8)   # the canary value itself
        mu.mem_write(canary_val, struct.pack("<Q", 0xdeadbeefcafe1234))
        mu.mem_write(canary_ptr, struct.pack("<Q", canary_val))
        data_vars = {
            "__stack_chk_guard": canary_val,  # GOT[__stack_chk_guard] → canary_val
        }

        loader.apply_relocations(mu, LOAD_BASE, stubs, data_vars)

        # Install instruction hook for dispatch
        mu.hook_add(UC_HOOK_CODE, dispatch)

        # Install invalid mem hook → detect crashes
        _last_pcs = []
        def _trace_pc(mu, pc, size, ud):
            _last_pcs.append(pc)
            if len(_last_pcs) > 40: _last_pcs.pop(0)
        mu.hook_add(UC_HOOK_CODE, _trace_pc)

        def _mem_err(mu, access, addr, size, value, user_data):
            rip = mu.reg_read(UC_X86_REG_RIP)
            rdi = mu.reg_read(UC_X86_REG_RDI)
            rsi = mu.reg_read(UC_X86_REG_RSI)
            r12 = mu.reg_read(UC_X86_REG_R12)
            # Read key globals for diagnosis
            try:
                qvm2hsp = struct.unpack("<I", bytes(mu.mem_read(0x3060d0, 4)))[0]
            except Exception:
                qvm2hsp = 0xdeaddead
            log.warning("CRASH mem type=%d addr=0x%x rip=0x%x rdi=0x%x rsi=0x%x r12=0x%x qvm2hsp=0x%x",
                        access, addr, rip, rdi, rsi, r12, qvm2hsp)
            log.warning("last PCs: %s", [hex(p) for p in _last_pcs[-15:]])
            raise Exception(f"CRASH: invalid mem access type={access} addr=0x{addr:x}")
        mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                    UC_HOOK_MEM_FETCH_UNMAPPED, _mem_err)

        self._setup_structs()
        log.debug("setup complete, vwrite @ 0x%x", self.fn_vwrite)

    def _setup_structs(self):
        heap = self.heap
        mu   = self.mu

        # ── shmem_hdr (the structure hyp_shm->hdr points to) ─────────────────
        # Layout (from disassembly of hyp_shm_poke):
        #   [0x000 .. 0x3ff]: client array, stride 0x40 bytes each
        #     client[i].pid      @ i*0x40 + 0x10 (int32, must be >0 to fire pulse)
        #     client[i].gones    @ i*0x40 + 0x1c (uint32, 0 = connected)
        #     client[i].pulse_*  @ i*0x40 + 0x00..0x0f (used by pulse_one)
        #   [0x400]: pthread_mutex_t
        #   [0x408]: connect_map (uint32, bit i = slot i is connected)
        SHMEM_HDR_SIZE  = 0x500
        shmem_hdr_addr  = heap.alloc(SHMEM_HDR_SIZE)
        # Slot 0 is active: set bit 0 of connect_map
        mu.mem_write(shmem_hdr_addr + 0x408, struct.pack("<I", 0x1))
        # client[0].pid at shmem_hdr+0x10 — must be >0 for pulse_one to fire
        mu.mem_write(shmem_hdr_addr + 0x10,  struct.pack("<i", 1337))

        # ── hyp_shm + client_connection (laid out consecutively) ──────────────
        # hyp_shm size = qvm2hsp_distance = 0x50 bytes
        #   [0x00]: hdr*       → shmem_hdr_addr
        #   [0x08]: idx        = 0  (which slot this connection occupies)
        #   [0x0c]: coid_map   = 0
        #   [0x10]: coid[0..15] (4 bytes each, 16 × 4 = 0x40 bytes)
        # client_connection starts at hyp_shm_base + 0x50:
        #   [+0x10]: gpa       = DATA_BASE_GPA
        #   [+0x18]: is_first  = 0
        #   [+0x19]: is_active = 1
        # conns[slot] stores the client_connection* = hyp_shm_base + 0x50
        HSP_SIZE       = 0x50          # == qvm2hsp_distance
        hsc_block      = heap.alloc(HSP_SIZE + CLIENT_SIZE)
        hsp_addr       = hsc_block
        client_addr    = hsc_block + HSP_SIZE
        self.client_addr = client_addr

        mu.mem_write(hsp_addr + 0x00, struct.pack("<Q", shmem_hdr_addr))  # hdr*
        mu.mem_write(hsp_addr + 0x08, struct.pack("<I", 0))               # idx=0
        # coid[0] = 0 (non-negative → skip ConnectAttach, go straight to MsgSendPulsePtr_r)

        mu.mem_write(client_addr + 0x10, struct.pack("<Q", DATA_BASE_GPA))
        mu.mem_write(client_addr + 0x18, struct.pack("B", 0))   # is_first
        mu.mem_write(client_addr + 0x19, struct.pack("B", 1))   # is_active

        # conns array: slot 0 → client_connection* (= hsp_addr + HSP_SIZE)
        self.conns_addr = heap.alloc(8 * 4)
        mu.mem_write(self.conns_addr, struct.pack("<Q", client_addr))

        # ── shmem_state (factory page registers) ─────────────────────────────
        self.state_addr = heap.alloc(STATE_SIZE_BYTES)
        mu.mem_write(self.state_addr, pack_shmem_state(
            conns_ptr=self.conns_addr, name=b"hc_shmem", nconns=1))

        # ── vdev ─────────────────────────────────────────────────────────────
        self.vdev_addr = heap.alloc(VDEV_SIZE)
        mu.mem_write(self.vdev_addr, pack_vdev(
            state_ptr=self.state_addr, gsp_ptr=0x60000000,
            mmio_base=MMIO_BASE_GPA))

        self.vopnd_addr = heap.alloc(VOPND_SIZE)
        self.oopnd_addr = heap.alloc(VOPND_SIZE)
        self.gcp_addr   = heap.alloc(0x100)

        # ── patch qvm2hsp_distance global ────────────────────────────────────
        # BSS global at Ghidra 0x3060d0 → emulator 0x3060d0 (LOAD_BASE=0x100000
        # matches Ghidra base exactly, so Ghidra_addr == emulator_addr).
        # Must be 0x50 so that: hsp = conns[slot] - qvm2hsp_distance = client* - 0x50 = hsp_addr
        mu.mem_write(0x3060d0, struct.pack("<I", HSP_SIZE))

        # ── pre-allocated arg buffer for control calls ────────────────────────
        self._arg_buf = self.heap.alloc(self._arg_buf_sz)

        # ── take snapshot for per-run reset ──────────────────────────────────
        self._save_snapshot()

    def _save_snapshot(self):
        """Snapshot writable state so each run() starts from a clean slate."""
        mu = self.mu
        self._snap_heap_ptr = self.heap.ptr
        heap_used = self.heap.ptr - HEAP_BASE
        self._snap_heap = bytes(mu.mem_read(HEAP_BASE, heap_used))
        # .so data/BSS segment: [0x305000, 0x307000) — contains subst[], restrictions[], GOT
        self._snap_bss = bytes(mu.mem_read(0x305000, 0x2000))

    def _restore_snapshot(self):
        """Restore writable state to its post-setup values."""
        mu = self.mu
        mu.mem_write(HEAP_BASE, self._snap_heap)
        self.heap.ptr = self._snap_heap_ptr
        mu.mem_write(0x305000, self._snap_bss)
        self._last_mmap[0] = 0

    def _call_vwrite(self, cookie: int):
        mu  = self.mu
        rsp = STACK_BASE + STACK_SIZE - 0x100

        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.reg_write(UC_X86_REG_RDI, self.vdev_addr)
        mu.reg_write(UC_X86_REG_RSI, cookie)
        mu.reg_write(UC_X86_REG_RDX, self.vopnd_addr)
        mu.reg_write(UC_X86_REG_RCX, self.oopnd_addr)
        mu.reg_write(UC_X86_REG_R8,  self.gcp_addr)

        # Push sentinel return address
        rsp -= 8
        mu.mem_write(rsp, struct.pack("<Q", SENTINEL))
        mu.reg_write(UC_X86_REG_RSP, rsp)

        mu.emu_start(self.fn_vwrite, SENTINEL, timeout=5_000_000)

    def _setup_factory_write(self, data: bytes) -> bool:
        if len(data) < 4:
            return False
        off  = struct.unpack_from("<H", data, 0)[0] % 0x60
        size = [1, 2, 4, 8][(data[2] >> 6) & 0x3]
        set_fuzz_data(data[4:4 + size])
        self.mu.mem_write(self.vopnd_addr,
            pack_vopnd(MMIO_BASE_GPA + off, size, 0))
        self.mu.mem_write(self.oopnd_addr, pack_vopnd(0, size, 0))
        return True

    def _setup_data_write(self, data: bytes) -> bool:
        if len(data) < 4:
            return False
        off  = struct.unpack_from("<H", data, 0)[0] % 0x10
        size = [1, 2, 4, 8][(data[2] >> 6) & 0x3]
        set_fuzz_data(data[4:4 + size])
        self.mu.mem_write(self.vopnd_addr,
            pack_vopnd(DATA_BASE_GPA + off, size, 0))
        self.mu.mem_write(self.oopnd_addr, pack_vopnd(0, size, 0))
        return True

    def _call_control(self, ctrl: int, arg_bytes: bytes):
        """
        Call vdshmem_control(vdp, ctrl, arg).

        Interesting ctrl values (from Ghidra decompile):
          0    — init: register system pulse, set signature
          3    — detach all: iterates conns[], calls hyp_shm_detach for each active conn
          8    — vpci_ctrl_pci_bars (PCI BAR control)
          0x10 — parse "name,size" arg string, call do_create  ← Bug #4 path
          0x11 — add_restriction (allow)
          0x12 — add_restriction (deny)
          0x13 — set subst_prefix
        """
        mu  = self.mu
        # Write arg into pre-allocated buffer (truncate to fit)
        payload = arg_bytes[:self._arg_buf_sz - 1]
        mu.mem_write(self._arg_buf, payload + b'\x00')

        rsp = STACK_BASE + STACK_SIZE - 0x100
        rsp -= 8
        mu.mem_write(rsp, struct.pack("<Q", SENTINEL))
        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.reg_write(UC_X86_REG_RDI, self.vdev_addr)
        mu.reg_write(UC_X86_REG_RSI, ctrl & 0xffffffff)
        mu.reg_write(UC_X86_REG_RDX, self._arg_buf)
        mu.emu_start(self.fn_control, SENTINEL, timeout=5_000_000)

    def _call_pulse(self, code: int):
        """
        Call vdshmem_pulse(vdp, pulse).

        Only pulses with code == -0x23 (0xdd) are processed; others return 0 immediately.
        The handler iterates active connections and signals the guest interrupt if
        hyp_shm_verify passes — useful for triggering the interrupt path.
        """
        mu = self.mu
        # Build _pulse on heap
        pulse_buf = self.heap.alloc(PULSE_SIZE)
        pulse_data = bytearray(PULSE_SIZE)
        # type=0, subtype=0, code at +0x04 (int8), value at +0x08, scoid at +0x0c
        struct.pack_into("<b", pulse_data, 0x04, code if code >= -128 else -128)
        mu.mem_write(pulse_buf, bytes(pulse_data))

        rsp = STACK_BASE + STACK_SIZE - 0x100
        rsp -= 8
        mu.mem_write(rsp, struct.pack("<Q", SENTINEL))
        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.reg_write(UC_X86_REG_RDI, self.vdev_addr)
        mu.reg_write(UC_X86_REG_RSI, pulse_buf)
        mu.emu_start(self.fn_pulse, SENTINEL, timeout=5_000_000)

    def _check_bug1_oracle(self):
        """
        Bug #1 oracle: after a factory attach (do_create → hyp_shm_attach),
        check if a heap pointer was written into the guest-readable shmem buffer.

        hyp_shm_attach writes pulse_ptr (= ev.sigev_value.sival_ptr, a pointer
        to the client_connection on the qvm heap) into shmem_hdr->client[].
        The exact offset depends on the shmem_hdr struct layout inside the binary;
        rather than hardcoding an offset we scan the first 0x200 bytes of the
        mmap'd buffer for any qword that falls in our fake heap range.

        The mmap'd buffer address is tracked in self._last_mmap[0] via the
        on_mmap callback installed in make_hook_dispatch.

        Raises Exception (treated as "crash" / finding by the fuzzer) when a
        heap pointer is found in the shmem buffer.
        """
        shm = self._last_mmap[0]
        if not shm:
            return
        try:
            raw = bytes(self.mu.mem_read(shm, 0x200))
        except Exception:
            return
        for off in range(0, len(raw) - 7, 8):
            val = struct.unpack_from("<Q", raw, off)[0]
            if HEAP_BASE <= val < HEAP_BASE + HEAP_SIZE:
                log.info("BUG-1 oracle: heap ptr 0x%x @ shmem+0x%x (mmap=0x%x)",
                         val, off, shm)
                raise Exception(
                    f"BUG-1: ASLR leak — heap ptr=0x{val:016x} "
                    f"written to guest-readable shmem @ 0x{shm:x}+0x{off:x}"
                )

    def run(self, data: bytes):
        if len(data) < 2:
            return

        self._restore_snapshot()
        selector = data[0]

        # ── vdshmem_control path ─────────────────────────────────────────────
        if selector == 0x20:
            ctrl     = data[1]
            arg_data = data[2:]
            self._call_control(ctrl, arg_data)
            return

        # ── vdshmem_pulse path ───────────────────────────────────────────────
        if selector == 0x40:
            code = struct.unpack_from("<b", data, 1)[0] if len(data) > 1 else -0x23
            self._call_pulse(code)
            return

        # ── vdshmem_vwrite path (existing) ───────────────────────────────────
        if len(data) < 4:
            return
        if self.mode == "factory" or (self.mode == "full" and selector & 1):
            self._last_mmap[0] = 0
            if self._setup_factory_write(data[1:]):
                self._call_vwrite(COOKIE_FACTORY)
                self._check_bug1_oracle()
        if self.mode == "data" or (self.mode == "full" and not (selector & 1)):
            if self._setup_data_write(data[1:]):
                slot = (selector >> 1) & 0x3
                self._call_vwrite(COOKIE_DATA_BASE + slot)


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", nargs="?", default=None)
    parser.add_argument("--mode", choices=["factory", "data", "full"], default="full")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.input:
        with open(args.input, "rb") as f:
            data = f.read()
    else:
        data = sys.stdin.buffer.read()

    harness = ShmemHarness(mode=args.mode)
    harness.setup()

    try:
        harness.run(data)
        sys.exit(0)
    except Exception as e:
        print(f"[CRASH] {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
