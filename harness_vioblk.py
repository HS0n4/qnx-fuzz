#!/usr/bin/env python3
"""
harness_vioblk.py - Unicorn-based harness for fuzzing vdev-virtio-blk.so

Fuzz entry points:
  - vioblk_vwrite(vdp, cookie, vopnd, oopnd, gcp) — guest MMIO write
  - vioblk_vread(vdp, cookie, vopnd, oopnd, gcp)  — guest MMIO read

The thin wrapper calls vio_write/vio_read (external virtio framework) then
handles the return status.  We mock vio_write/vio_read to return
fuzz-controlled status values, exercising all status-handling paths:
  0x10000 = activate, 0x30000 = reset, 0x40000 = continue/kick,
  0x50000 = read config (vread), 0x60000 = bus error, 0x70000 = errno.

Usage:
  python3 harness_vioblk.py [input_file] [--mode vwrite|vread|full] [--debug]

AFL++ integration:
  afl-fuzz -i corpus_vioblk/ -o findings_vioblk/ -- python3 harness_vioblk.py @@ --mode full
"""

import os
from pathlib import Path
import sys
import struct
import logging
import argparse

try:
    from unicorn import *
    from unicorn.x86_const import *
except ImportError as e:
    print(f"[!] Missing: {e}  ->  pip install unicorn pyelftools")
    sys.exit(1)

from structs_vioblk import (
    VDEV_SIZE, STATE_SIZE_BYTES, VOPND_SIZE,
    VDEV_V_DEVICE, VDEV_V_GSP, VDEV_V_BLOCK_LOC, VDEV_V_BLOCK_TYPE,
    STATE_FD, STATE_FLAGS, STATE_CAPACITY, STATE_NUM_THREADS,
    STATE_QUEUE_PTR, STATE_GENERATION, STATE_THREAD_MASK,
    STATE_NEG_FEAT_W0,
    VOPND_LOCATION, VOPND_LENGTH, VOPND_TYPE,
    VIOBLK_F_ACTIVE, VIOBLK_F_DIO, VIOBLK_F_ERROR,
    VRS_NORMAL, VRS_ACTIVATE, VRS_RESET, VRS_CONTINUE,
    VRS_READ_CONFIG, VRS_BUS_ERROR, VRS_ERRNO, VRS_STATUS_MASK,
    VIOBLK_VWRITE_OFF, VIOBLK_VREAD_OFF, VIOBLK_CONTROL_OFF,
    MMIO_BASE_GPA,
    pack_vdev, pack_vioblk_state, pack_vopnd,
)
from input_schema import ControlInput, MmioInput
from target_oracles import VioblkIntegrityOracle
from emu_core import BaseHarness, FakeHeap, FuzzStream
from oracle_common import raise_oracle
from hooks_common import (
    reg_clock_gettime_hook,
    reg_errno_hooks,
    reg_guest_helpers,
    reg_heap_alloc_hooks,
    reg_pthread_hooks,
    reg_qvm_outff_hook,
    reg_return_zero,
)

logging.basicConfig(level=logging.WARNING)
log = logging.getLogger("harness_vioblk")

# Config
BINARY = os.environ.get("VDEV_VIOBLK_SO",
         str(Path(__file__).parent / "bin_files" / "vdev-virtio-blk.so.sym"))

# Memory layout
LOAD_BASE    = 0x00100000
STACK_BASE   = 0x7fff0000
STACK_SIZE   = 0x10000
HEAP_BASE    = 0x20000000
HEAP_SIZE    = 64 * 1024 * 1024
SENTINEL     = 0xdeadc0de0000

PAGE = 0x1000
STUB_PAGE  = 0x0fff0000
STUB_SIZE  = PAGE * 2
STUB_STEP  = 8
_fuzz = FuzzStream()

def set_fuzz_data(data: bytes):
    _fuzz.set(data)

def _fuzz_read(n: int) -> bytes:
    return _fuzz.read(n)


def _raise_vioblk_qvm_outff(msg: str) -> None:
    raise_oracle(
        "oracle",
        "vioblk qvm_outff failure",
        msg,
    )


# ---- Hook dispatch builder ----

def make_hook_dispatch(heap: FakeHeap, stubs: dict[str, int]) -> tuple:
    handlers: dict[int, callable] = {}

    def reg(names, fn):
        for n in (names if isinstance(names, list) else [names]):
            if n in stubs:
                handlers[stubs[n]] = fn

    # -- pthread --
    reg_pthread_hooks(reg, [
        "pthread_mutex_lock", "pthread_mutex_unlock",
        "pthread_mutex_init", "pthread_mutex_destroy",
        "pthread_cond_init", "pthread_cond_destroy",
        "pthread_cond_signal", "pthread_cond_broadcast",
        "pthread_cond_wait", "pthread_cond_timedwait",
        "pthread_condattr_init", "pthread_condattr_setclock",
        "pthread_join", "pthread_self",
    ])

    # -- vio_write: return fuzz-controlled status --
    def _vio_write(mu, addr):
        """Mock vio_write: consume 4 bytes from fuzz input as return status.
        This is the core of the harness — we exercise all status-handling paths
        in vioblk_vwrite by controlling vio_write's return value."""
        raw = _fuzz_read(4)
        status = struct.unpack("<I", raw)[0]
        log.debug("mock vio_write -> status=0x%x", status)
        mu.reg_write(UC_X86_REG_RAX, status)
    reg(["vio_write"], _vio_write)

    # -- vio_read: return fuzz-controlled status --
    def _vio_read(mu, addr):
        raw = _fuzz_read(4)
        status = struct.unpack("<I", raw)[0]
        log.debug("mock vio_read -> status=0x%x", status)
        mu.reg_write(UC_X86_REG_RAX, status)
    reg(["vio_read"], _vio_read)

    # -- vio helpers --
    reg(["vio_reset"], lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))

    def _vio_setup_queues(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 0)  # 0 = success
    reg(["vio_setup_queues"], _vio_setup_queues)

    reg(["vio_init", "vio_init_queue", "vio_ctrl_pci_bars",
         "vio_device_status", "vio_get_iov", "vio_put_iov",
         "vio_iov_set_flags"],
        lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))

    # -- guest_cpu_write: the target writes config data back to guest --
    reg_guest_helpers(reg, log)

    # -- qvm --
    reg_qvm_outff_hook(reg, log, failure_handler=_raise_vioblk_qvm_outff)

    reg_return_zero(reg, [
        "qvm_outf", "qvm_report", "qvm_parse_num",
        "qvm_msgblock_start", "qvm_msgblock_stop",
        "qvm_msgblock_oneshot",
    ])

    # -- gasp --
    reg_return_zero(reg, ["gasp_walk_init", "gasp_walk_next"])

    def _gasp_walk_count(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 1)  # 1 region
    reg(["gasp_walk_count"], _gasp_walk_count)

    # -- gfdt / vdev --
    reg_return_zero(reg, [
        "gfdt_add_vdev", "gfdt_update_prop_string",
        "gfdt_update_reg", "gfdt_update_interrupts",
        "vdev_register_factory", "vdev_thread_create",
    ])

    # -- file I/O (vioblk_open path) --
    def _open_ext(mu, addr):
        """Mock open_ext: return fake fd=3 (success)."""
        mu.reg_write(UC_X86_REG_RAX, 3)
    reg(["open_ext"], _open_ext)

    def _openfd(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 3)
    reg(["openfd"], _openfd)

    def _fstat(mu, addr):
        buf = mu.reg_read(UC_X86_REG_RSI)
        if buf:
            # Write a minimal stat struct: st_mode=0x8000 (regular file),
            # st_size=0x10000000 (256MB)
            data = bytearray(0x80)
            struct.pack_into("<I", data, 0x18, 0x8000)  # st_mode = S_IFREG
            struct.pack_into("<q", data, 0x30, 0x10000000)  # st_size
            mu.mem_write(buf, bytes(data))
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["fstat"], _fstat)

    def _fstatvfs(mu, addr):
        buf = mu.reg_read(UC_X86_REG_RSI)
        if buf:
            data = bytearray(0x80)
            struct.pack_into("<Q", data, 0x00, 0x200)    # f_bsize = 512
            struct.pack_into("<Q", data, 0x08, 0x200)    # f_frsize = 512
            struct.pack_into("<Q", data, 0x10, 0x100000) # f_blocks
            struct.pack_into("<Q", data, 0x38, 0)        # f_flag
            mu.mem_write(buf, bytes(data))
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["fstatvfs"], _fstatvfs)

    reg_return_zero(reg, ["close", "fsync", "fcntl", "msync"])

    # -- IPC (MsgSend*) --
    reg_return_zero(reg, ["MsgSend", "MsgSendv", "MsgSendsv"])

    reg_return_zero(reg, ["devctl", "devctlv"])

    reg_clock_gettime_hook(reg)

    # -- memory --
    reg_heap_alloc_hooks(reg, heap, with_calloc=False, free_names=["free"])

    def _memcpyv(mu, addr):
        # QNX memcpyv — just return 0 (success). The actual copy isn't needed
        # for the vwrite/vread paths we're fuzzing.
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["memcpyv"], _memcpyv)

    def _stackavail(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 0x100000)  # plenty of stack
    reg(["__stackavail"], _stackavail)

    # -- errno / strerror --
    reg_errno_hooks(reg, heap, "__stack_chk_fail: stack smash -> CRASH")

    # -- Dispatcher --
    def dispatch(mu, pc, size, user_data):
        if pc not in handlers:
            return
        fn = handlers[pc]
        try:
            fn(mu, pc)
        except Exception:
            raise
        rsp = mu.reg_read(UC_X86_REG_RSP)
        ret = struct.unpack("<Q", bytes(mu.mem_read(rsp, 8)))[0]
        mu.reg_write(UC_X86_REG_RSP, rsp + 8)
        mu.reg_write(UC_X86_REG_RIP, ret)

    return dispatch, set(handlers.keys())


# ---- Main harness ----

class VioblkHarness(BaseHarness):
    VDEV_V_DEVICE = VDEV_V_DEVICE
    STATE_QUEUE_PTR = STATE_QUEUE_PTR

    def __init__(self, mode: str = "full"):
        super().__init__(
            mode,
            binary_path=BINARY,
            load_base=LOAD_BASE,
            stub_page=STUB_PAGE,
            stub_size=STUB_SIZE,
            stub_step=STUB_STEP,
            stack_base=STACK_BASE,
            stack_size=STACK_SIZE,
            heap_base=HEAP_BASE,
            heap_size=HEAP_SIZE,
            sentinel=SENTINEL,
            page_size=PAGE,
            snapshot_regions=[(LOAD_BASE + 0x204000, 0x2000)],
        )
        self.vdev_addr = self.state_addr = 0
        self.vopnd_addr = self.oopnd_addr = self.gcp_addr = 0
        self.fn_vwrite  = LOAD_BASE + VIOBLK_VWRITE_OFF
        self.fn_vread   = LOAD_BASE + VIOBLK_VREAD_OFF
        self.fn_control = LOAD_BASE + VIOBLK_CONTROL_OFF
        self._arg_buf = 0
        self._arg_buf_sz = 256
        self._afl_mode = False
        self.register_oracles(VioblkIntegrityOracle())

    def setup(self):
        self.setup_runtime()
        mu = self.mu

        # External symbols to mock
        needed = [
            # pthread
            "pthread_mutex_lock", "pthread_mutex_unlock",
            "pthread_mutex_init", "pthread_mutex_destroy",
            "pthread_cond_init", "pthread_cond_destroy",
            "pthread_cond_signal", "pthread_cond_broadcast",
            "pthread_cond_wait", "pthread_cond_timedwait",
            "pthread_condattr_init", "pthread_condattr_setclock",
            "pthread_join", "pthread_self",
            # vio (virtio framework)
            "vio_write", "vio_read", "vio_reset",
            "vio_setup_queues", "vio_init", "vio_init_queue",
            "vio_ctrl_pci_bars", "vio_device_status",
            "vio_get_iov", "vio_put_iov", "vio_iov_set_flags",
            # guest
            "guest_cpu_write", "guest_terminate",
            # qvm
            "qvm_outff", "qvm_outf", "qvm_report", "qvm_parse_num",
            "qvm_msgblock_start", "qvm_msgblock_stop",
            "qvm_msgblock_oneshot",
            # gasp
            "gasp_walk_init", "gasp_walk_next", "gasp_walk_count",
            # gfdt / vdev
            "gfdt_add_vdev", "gfdt_update_prop_string",
            "gfdt_update_reg", "gfdt_update_interrupts",
            "vdev_register_factory", "vdev_thread_create",
            # file I/O
            "open_ext", "openfd", "fstat", "fstatvfs",
            "close", "fsync", "fcntl", "msync",
            # IPC
            "MsgSend", "MsgSendv", "MsgSendsv",
            "devctl", "devctlv",
            "clock_gettime",
            # memory
            "malloc", "free", "memcpyv",
            "__stackavail",
            # libc
            "__get_errno_ptr", "strerror", "__stack_chk_fail",
        ]

        stubs = self.build_stubs(needed)
        dispatch_fn, hooked = make_hook_dispatch(self.heap, stubs)

        # Data vars
        canary_val = self.heap.alloc(8)
        mu.mem_write(canary_val, struct.pack("<Q", 0xdeadbeefcafe1234))
        data_vars = {"__stack_chk_guard": canary_val}

        self.apply_relocations(stubs, data_vars)

        # Hooks
        mu.hook_add(UC_HOOK_CODE, dispatch_fn)

        self.install_trace_hook()

        def _mem_err(mu, access, addr, size, value, user_data):
            rip = mu.reg_read(UC_X86_REG_RIP)
            log.warning("CRASH mem type=%d addr=0x%x rip=0x%x", access, addr, rip)
            log.warning("last PCs: %s", [hex(p) for p in self._last_pcs[-15:]])
            if self._afl_mode:
                mu.reg_write(UC_X86_REG_RIP, self.sentinel)
                mu.emu_stop()
                return True
            raise Exception(f"CRASH: invalid mem access type={access} addr=0x{addr:x}")
        mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                    UC_HOOK_MEM_FETCH_UNMAPPED, _mem_err)

        self._setup_structs()
        log.debug("setup complete, vwrite @ 0x%x, vread @ 0x%x",
                  self.fn_vwrite, self.fn_vread)

    def _setup_structs(self):
        heap = self.heap
        mu   = self.mu

        # hostdev path string
        hostdev_str = heap.alloc(64)
        mu.mem_write(hostdev_str, b"/dev/hd0\x00")

        # vioblk_state
        self.state_addr = heap.alloc(STATE_SIZE_BYTES)
        mu.mem_write(self.state_addr, pack_vioblk_state(
            fd=3,
            capacity=0x100000,
            flags=VIOBLK_F_ACTIVE | VIOBLK_F_DIO,
            num_threads=1,
            hostdev_ptr=hostdev_str,
        ))
        # fd = 3 means "already opened" — vioblk_open won't be called
        # unless we set fd = -1 (to test the open path)

        # Fake virtq pointer (state+0x08 must point to virtq array)
        fake_virtq = heap.alloc(0x100)
        mu.mem_write(self.state_addr + STATE_QUEUE_PTR,
                     struct.pack("<Q", fake_virtq))

        # vdev_t
        self.vdev_addr = heap.alloc(VDEV_SIZE)
        mu.mem_write(self.vdev_addr, pack_vdev(
            state_ptr=self.state_addr,
            gsp_ptr=0x60000000,
            mmio_base=MMIO_BASE_GPA,
        ))

        # qvm_state_block args
        self.vopnd_addr = heap.alloc(VOPND_SIZE)
        self.oopnd_addr = heap.alloc(VOPND_SIZE)
        self.gcp_addr   = heap.alloc(0x100)
        self._arg_buf   = heap.alloc(self._arg_buf_sz)

        # Snapshot
        self.save_snapshot()

    def _restore_snapshot(self):
        self.restore_snapshot()

    def _call_fn(self, fn_addr: int, cookie: int):
        self.call_vdev_entry(
            fn_addr,
            self.vdev_addr,
            cookie,
            self.vopnd_addr,
            self.oopnd_addr,
            self.gcp_addr,
        )

    def _prime_call(self, fn_addr: int, registers: dict[int, int], *, stack_bias: int = 0x100):
        mu = self.mu
        rsp = self.stack_base + self.stack_size - stack_bias
        mu.reg_write(UC_X86_REG_RSP, rsp)
        for reg, value in registers.items():
            mu.reg_write(reg, value)
        rsp -= 8
        mu.mem_write(rsp, struct.pack("<Q", self.sentinel))
        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.reg_write(UC_X86_REG_RIP, fn_addr)

    def _prime_vdev_entry(self, fn_addr: int, cookie: int):
        self._prime_call(
            fn_addr,
            {
                UC_X86_REG_RDI: self.vdev_addr,
                UC_X86_REG_RSI: cookie,
                UC_X86_REG_RDX: self.vopnd_addr,
                UC_X86_REG_RCX: self.oopnd_addr,
                UC_X86_REG_R8: self.gcp_addr,
            },
        )

    def _prime_control_entry(self, ctrl: int, arg_bytes: bytes):
        mu = self.mu
        payload = arg_bytes[:self._arg_buf_sz - 1]
        mu.mem_write(self._arg_buf, payload + b'\x00')
        self._prime_call(
            self.fn_control,
            {
                UC_X86_REG_RDI: self.vdev_addr,
                UC_X86_REG_RSI: ctrl & 0xffffffff,
                UC_X86_REG_RDX: self._arg_buf,
            },
        )

    def _select_entrypoint(self, selector: int) -> int | None:
        is_vread = selector >= 0x10
        if self.mode == "vwrite":
            return None if is_vread else self.fn_vwrite
        if self.mode == "vread":
            return self.fn_vread if is_vread else None
        if self.mode == "full":
            return self.fn_vread if is_vread else self.fn_vwrite
        return None

    def run(self, data: bytes):
        """
        Input format:
          byte[0]: selector
            0x00..0x0f  -> vioblk_vwrite with cookie=(byte[0] & 0xf)
            0x10..0x1f  -> vioblk_vread  with cookie=(byte[0] & 0xf)
            0x20        -> vioblk_control (byte[1]=ctrl, byte[2:]=arg)
          byte[1:3]: MMIO offset (uint16, mod 0x200) — for vwrite/vread
          byte[3]:   access size selector (top 2 bits)
          byte[4:]:  fuzz data (consumed by vio_write/vio_read mock
                     and guest_cpu_read mock)
        """
        if not self.prepare_input(data):
            return
        self.mu.emu_start(self.mu.reg_read(UC_X86_REG_RIP), self.sentinel, timeout=5_000_000)
        self.run_oracles()

    def prepare_input(self, data: bytes) -> bool:
        self._restore_snapshot()

        control = ControlInput.decode(data)
        if control is not None:
            self._prime_control_entry(control.ctrl, control.arg)
            return True

        mmio = MmioInput.decode(data)
        if mmio is None:
            return False

        selector = mmio.selector
        off = mmio.offset % 0x200
        size = mmio.size
        set_fuzz_data(mmio.payload)

        self.mu.mem_write(self.vopnd_addr, pack_vopnd(MMIO_BASE_GPA + off, size, 0))
        self.mu.mem_write(self.oopnd_addr, pack_vopnd(0, size, 0))

        cookie = selector & 0xf
        fn_addr = self._select_entrypoint(selector)
        if fn_addr is None:
            return False

        self._prime_vdev_entry(fn_addr, cookie)
        return True

    def _call_control(self, ctrl: int, arg_bytes: bytes):
        """Call vioblk_control(vdp, ctrl, arg)."""
        mu = self.mu
        payload = arg_bytes[:self._arg_buf_sz - 1]
        mu.mem_write(self._arg_buf, payload + b'\x00')
        self.call_control_entry(self.fn_control, self.vdev_addr, ctrl, self._arg_buf)


# ---- Entry point ----

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", nargs="?", default=None)
    parser.add_argument("--mode", choices=["vwrite", "vread", "full"], default="full")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.input:
        with open(args.input, "rb") as f:
            data = f.read()
    else:
        data = sys.stdin.buffer.read()

    harness = VioblkHarness(mode=args.mode)
    harness.setup()

    try:
        harness.run(data)
        sys.exit(0)
    except Exception as e:
        print(f"[CRASH] {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
