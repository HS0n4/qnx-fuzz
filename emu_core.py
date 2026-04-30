"""
emu_core.py - Shared Unicorn emulation primitives for QNX fuzz harnesses.
"""

from __future__ import annotations

import ctypes
import os
import struct
from dataclasses import dataclass

from unicorn import Uc, UC_ARCH_X86, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_64
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection


def align_up(n: int, a: int = 0x1000) -> int:
    return (n + a - 1) & ~(a - 1)


class ElfLoader:
    def __init__(self, path: str, page_size: int = 0x1000):
        self.path = path
        self.page_size = page_size
        self.syms = {}

    def load_into(self, mu: Uc, base: int) -> int:
        with open(self.path, "rb") as f:
            elf = ELFFile(f)
            hi = base
            for seg in elf.iter_segments():
                if seg.header.p_type != "PT_LOAD":
                    continue
                vaddr = base + seg.header.p_vaddr
                msize = align_up(seg.header.p_memsz, self.page_size)
                if msize == 0:
                    continue
                lo = vaddr & ~(self.page_size - 1)
                hi_seg = align_up(vaddr + msize, self.page_size)
                if hi_seg > hi:
                    hi = hi_seg
                mu.mem_map(lo, hi_seg - lo)
                mu.mem_write(vaddr, seg.data())
            return hi

    def apply_relocations(self, mu: Uc, base: int, hook_map: dict,
                          data_vars: dict | None = None):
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
                    if r_type == 8:
                        addend = rel.entry.r_addend if rel.is_RELA() else 0
                        mu.mem_write(target, struct.pack("<Q", base + addend))
                        continue
                    if not sym or not sym.name:
                        continue
                    if sym.name in hook_map and r_type in (6, 7):
                        mu.mem_write(target, struct.pack("<Q", hook_map[sym.name]))
                    elif sym.name in data_vars and r_type in (6, 7):
                        mu.mem_write(target, struct.pack("<Q", data_vars[sym.name]))


class FakeHeap:
    def __init__(self, mu: Uc, base: int, size: int, page_size: int = 0x1000):
        self.mu = mu
        self.base = base
        self.ptr = base
        self.end = base + size
        self.page_size = page_size
        mu.mem_map(base, size)
        mu.mem_write(base, b"\x00" * size)

    def alloc(self, size: int, zero: bool = True) -> int:
        size = align_up(size, 16)
        if self.ptr + size > self.end:
            raise MemoryError("fake heap exhausted")
        addr = self.ptr
        self.ptr += size
        if zero:
            self.mu.mem_write(addr, b"\x00" * size)
        return addr


class StubManager:
    def __init__(self, mu: Uc, stub_page: int, stub_size: int, step: int = 8):
        self.mu = mu
        self.stub_page = stub_page
        self.stub_size = stub_size
        self.step = step
        self.counter = 0
        mu.mem_map(stub_page, stub_size)
        mu.mem_write(stub_page, b"\xc3" * stub_size)

    def alloc(self) -> int:
        addr = self.stub_page + self.counter * self.step
        if addr + self.step > self.stub_page + self.stub_size:
            raise MemoryError("stub page exhausted")
        self.counter += 1
        self.mu.mem_write(addr, b"\xc3")
        return addr

    def build(self, symbols: list[str]) -> dict[str, int]:
        return {name: self.alloc() for name in symbols}


class FuzzStream:
    def __init__(self):
        self._data = bytearray()
        self._pos = 0

    def set(self, data: bytes):
        self._data = bytearray(data)
        self._pos = 0

    def read(self, n: int) -> bytes:
        chunk = bytes(self._data[self._pos:self._pos + n])
        self._pos += n
        return chunk.ljust(n, b"\x00")


@dataclass
class EmuSnapshot:
    heap_ptr: int
    heap_base: int
    heap_data: bytes
    extra_regions: list[tuple[int, bytes]]

    @classmethod
    def capture(cls, mu: Uc, heap: FakeHeap, extra_regions: list[tuple[int, int]]):
        heap_used = heap.ptr - heap.base
        regions = []
        for base, size in extra_regions:
            try:
                regions.append((base, bytes(mu.mem_read(base, size))))
            except Exception:
                continue
        return cls(
            heap_ptr=heap.ptr,
            heap_base=heap.base,
            heap_data=bytes(mu.mem_read(heap.base, heap_used)),
            extra_regions=regions,
        )

    def restore(self, mu: Uc, heap: FakeHeap):
        mu.mem_write(self.heap_base, self.heap_data)
        heap.ptr = self.heap_ptr
        for base, data in self.extra_regions:
            mu.mem_write(base, data)


class CoverageTracker:
    def __init__(self, map_size: int = 1 << 16):
        self.map_size = map_size
        self.prev_loc = 0
        self.local_map = bytearray(map_size)
        self.shm_map = None
        self._attach_afl_shared_memory()

    def _attach_afl_shared_memory(self):
        shm_id = os.environ.get("__AFL_SHM_ID")
        if not shm_id:
            return
        libc = ctypes.CDLL(None)
        libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        libc.shmat.restype = ctypes.c_void_p
        addr = libc.shmat(int(shm_id), None, 0)
        if addr in (ctypes.c_void_p(-1).value, None):
            return
        self.shm_map = (ctypes.c_uint8 * self.map_size).from_address(addr)

    def reset(self):
        self.prev_loc = 0
        self.local_map[:] = b"\x00" * self.map_size
        if self.shm_map is not None:
            ctypes.memset(ctypes.addressof(self.shm_map), 0, self.map_size)

    def _mark(self, idx: int):
        self.local_map[idx] = (self.local_map[idx] + 1) & 0xFF
        if self.shm_map is not None:
            self.shm_map[idx] = (self.shm_map[idx] + 1) & 0xFF

    def trace_block(self, pc: int):
        cur_loc = ((pc >> 4) ^ (pc << 8)) & (self.map_size - 1)
        idx = (cur_loc ^ self.prev_loc) & (self.map_size - 1)
        self._mark(idx)
        self.prev_loc = (cur_loc >> 1) & (self.map_size - 1)


class BaseHarness:
    def __init__(self, mode: str, *, binary_path: str, load_base: int,
                 stub_page: int, stub_size: int, stub_step: int,
                 stack_base: int, stack_size: int, heap_base: int,
                 heap_size: int, sentinel: int, page_size: int = 0x1000,
                 snapshot_regions: list[tuple[int, int]] | None = None):
        self.mode = mode
        self.binary_path = binary_path
        self.load_base = load_base
        self.stub_page = stub_page
        self.stub_size = stub_size
        self.stub_step = stub_step
        self.stack_base = stack_base
        self.stack_size = stack_size
        self.heap_base = heap_base
        self.heap_size = heap_size
        self.sentinel = sentinel
        self.page_size = page_size
        self.snapshot_regions = list(snapshot_regions or [])
        self.mu: Uc | None = None
        self.heap: FakeHeap | None = None
        self.loader: ElfLoader | None = None
        self.stub_manager: StubManager | None = None
        self._snapshot: EmuSnapshot | None = None
        self._last_pcs: list[int] = []
        self.oracles = []
        self.coverage = CoverageTracker(
            map_size=int(os.environ.get("AFL_MAP_SIZE", str(1 << 16)))
        )
        self.loaded_hi = load_base

    def setup_runtime(self):
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.mu = mu
        self.stub_manager = StubManager(mu, self.stub_page, self.stub_size, self.stub_step)
        mu.mem_map(self.sentinel & ~(self.page_size - 1), self.page_size)
        mu.mem_map(self.stack_base, self.stack_size)
        mu.mem_write(self.stack_base, b"\x00" * self.stack_size)
        self.heap = FakeHeap(mu, self.heap_base, self.heap_size, self.page_size)
        self.loader = ElfLoader(self.binary_path, self.page_size)
        self.loaded_hi = self.loader.load_into(mu, self.load_base)
        self.install_coverage_hook()

    def build_stubs(self, symbols: list[str]) -> dict[str, int]:
        return self.stub_manager.build(symbols)

    def apply_relocations(self, stubs: dict[str, int], data_vars: dict | None = None):
        self.loader.apply_relocations(self.mu, self.load_base, stubs, data_vars)

    def install_trace_hook(self):
        def _trace_pc(mu, pc, size, ud):
            self._last_pcs.append(pc)
            if len(self._last_pcs) > 40:
                self._last_pcs.pop(0)
        self.mu.hook_add(UC_HOOK_CODE, _trace_pc)

    def install_coverage_hook(self):
        def _trace_block(mu, pc, size, ud):
            if self.load_base <= pc < self.loaded_hi:
                self.coverage.trace_block(pc)
        self.mu.hook_add(UC_HOOK_BLOCK, _trace_block)

    def capture_snapshot(self, extra_regions: list[tuple[int, int]] | None = None):
        regions = self.snapshot_regions if extra_regions is None else extra_regions
        self._snapshot = EmuSnapshot.capture(self.mu, self.heap, regions)

    def restore_snapshot(self):
        self._snapshot.restore(self.mu, self.heap)
        self.coverage.reset()
        # zero the stack to prevent stale values leaking between persistent rounds
        self.mu.mem_write(self.stack_base, b"\x00" * self.stack_size)

    def save_snapshot(self):
        self.capture_snapshot()

    def call_function(self, fn_addr: int, registers: dict[int, int],
                      *, timeout: int = 5_000_000, stack_bias: int = 0x100):
        mu = self.mu
        rsp = self.stack_base + self.stack_size - stack_bias
        mu.reg_write(UC_X86_REG_RSP, rsp)
        for reg, value in registers.items():
            mu.reg_write(reg, value)
        rsp -= 8
        mu.mem_write(rsp, struct.pack("<Q", self.sentinel))
        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.emu_start(fn_addr, self.sentinel, timeout=timeout)

    def call_vdev_entry(self, fn_addr: int, vdev_addr: int, cookie: int,
                        vopnd_addr: int, oopnd_addr: int, gcp_addr: int,
                        *, timeout: int = 5_000_000):
        self.call_function(
            fn_addr,
            {
                UC_X86_REG_RDI: vdev_addr,
                UC_X86_REG_RSI: cookie,
                UC_X86_REG_RDX: vopnd_addr,
                UC_X86_REG_RCX: oopnd_addr,
                UC_X86_REG_R8: gcp_addr,
            },
            timeout=timeout,
        )

    def call_control_entry(self, fn_addr: int, vdev_addr: int, ctrl: int,
                           arg_ptr: int, *, timeout: int = 5_000_000):
        self.call_function(
            fn_addr,
            {
                UC_X86_REG_RDI: vdev_addr,
                UC_X86_REG_RSI: ctrl & 0xffffffff,
                UC_X86_REG_RDX: arg_ptr,
            },
            timeout=timeout,
        )

    def call_two_arg_entry(self, fn_addr: int, arg0: int, arg1: int,
                           *, timeout: int = 5_000_000):
        self.call_function(
            fn_addr,
            {
                UC_X86_REG_RDI: arg0,
                UC_X86_REG_RSI: arg1,
            },
            timeout=timeout,
        )

    def is_heap_pointer(self, value: int) -> bool:
        return self.heap_base <= value < (self.heap_base + self.heap_size)

    def register_oracles(self, *oracles):
        self.oracles.extend(oracles)

    def run_oracles(self):
        for oracle in self.oracles:
            oracle.check(self)
