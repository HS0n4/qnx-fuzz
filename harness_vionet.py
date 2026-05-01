#!/usr/bin/env python3
"""
harness_vionet.py - Unicorn-based harness for fuzzing vdev-virtio-net.so

Fuzz entry points:
  - vionet_vwrite(vdp, cookie, vopnd, oopnd, gcp) - guest MMIO write
  - vionet_vread(vdp, cookie, vopnd, oopnd, gcp)  - guest MMIO read

The entry points call vio_write/vio_read (external virtio framework) then
handle the return status.  We mock vio_write/vio_read to return
fuzz-controlled status values, exercising all status-handling paths.

Note: vdev-virtio-net.so contains qvm_vdevpeer_* functions compiled in.
These execute natively in Unicorn but call external QNX IPC functions
(ConnectAttach_r, MsgSendv_r, ChannelCreate, etc.) which we mock.

Usage:
  python3 harness_vionet.py [input_file] [--mode vwrite|vread|full] [--debug]

AFL++ integration:
  afl-fuzz -i corpus_vionet/ -o findings_vionet/ -- python3 harness_vionet.py @@ --mode full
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

from structs_vionet import (
    VDEV_SIZE, STATE_SIZE_BYTES, VOPND_SIZE,
    VDEV_V_DEVICE, VDEV_V_GSP, VDEV_V_BLOCK_LOC, VDEV_V_BLOCK_TYPE,
    STATE_QUEUE_PTR, STATE_FLAGS, STATE_GENERATION, STATE_TAP_FD,
    STATE_DUP_FD, STATE_PEER_HANDLE, STATE_PEER_NAME,
    VOPND_LOCATION, VOPND_LENGTH, VOPND_TYPE,
    VIONET_VWRITE_OFF, VIONET_VREAD_OFF, VIONET_CONTROL_OFF,
    MMIO_BASE_GPA,
    pack_vdev, pack_vionet_state, pack_vopnd,
)
from input_schema import ControlInput, MmioInput
from target_oracles import VionetIntegrityOracle
from emu_core import BaseHarness, FakeHeap, FuzzStream
from hooks_common import (
    reg_errno_hooks,
    reg_guest_helpers,
    reg_heap_alloc_hooks,
    reg_pthread_hooks,
    reg_qvm_outff_hook,
    reg_return_zero,
)

logging.basicConfig(level=logging.WARNING)
log = logging.getLogger("harness_vionet")

# Config
BINARY = os.environ.get("VDEV_VIONET_SO",
         str(Path(__file__).parent / "bin_files" / "vdev-virtio-net.so.sym"))

# Memory layout
LOAD_BASE    = 0x00100000
STACK_BASE   = 0x7fff0000
STACK_SIZE   = 0x10000
HEAP_BASE    = 0x20000000
HEAP_SIZE    = 64 * 1024 * 1024
SENTINEL     = 0xdeadc0de0000

PAGE = 0x1000
STUB_PAGE  = 0x0fff0000
STUB_SIZE  = PAGE * 4   # more stubs needed for vionet
STUB_STEP  = 8
_fuzz = FuzzStream()

def set_fuzz_data(data: bytes):
    _fuzz.set(data)

def _fuzz_read(n: int) -> bytes:
    return _fuzz.read(n)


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
        "pthread_create", "pthread_join", "pthread_self",
        "pthread_setname_np",
    ])

    # -- vio_write: return fuzz-controlled status --
    def _vio_write(mu, addr):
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
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["vio_setup_queues"], _vio_setup_queues)

    reg(["vio_init", "vio_init_queue", "vio_ctrl_pci_bars",
         "vio_device_status", "vio_get_iov", "vio_put_iov",
         "vio_append_iov"],
        lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))

    # -- guest_cpu_write: target writes config data back to guest --
    reg_guest_helpers(reg, log)

    # -- qvm --
    reg_qvm_outff_hook(reg, log)

    reg_return_zero(reg, [
        "qvm_outf", "qvm_report",
        "qvm_msgblock_start", "qvm_msgblock_stop",
        "qvm_msgblock_oneshot",
    ])

    def _qvm_parse_num(mu, addr):
        # arg1=string, arg2=base, arg3=out_ptr
        # Write a safe default value (0x200) to *out_ptr
        out_ptr = mu.reg_read(UC_X86_REG_RDX)
        if out_ptr:
            mu.mem_write(out_ptr, struct.pack("<Q", 0x200))
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["qvm_parse_num"], _qvm_parse_num)

    # -- gasp --
    reg_return_zero(reg, ["gasp_walk_init", "gasp_walk_next"])

    def _gasp_walk_count(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 1)
    reg(["gasp_walk_count"], _gasp_walk_count)

    # -- gfdt / vdev --
    reg_return_zero(reg, [
        "gfdt_add_vdev", "gfdt_update_prop_string",
        "gfdt_update_reg", "gfdt_update_interrupts",
        "vdev_register_factory",
    ])

    def _vdev_thread_create(mu, addr):
        # Returns 0 = success. We don't actually spawn a thread.
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["vdev_thread_create"], _vdev_thread_create)

    def _vdev_get_vdevpeer(mu, addr):
        # Returns a fake vdevpeer handle pointer
        ptr = heap.alloc(0x100)
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["vdev_get_vdevpeer"], _vdev_get_vdevpeer)

    def _vdev_path(mu, addr):
        # rdi=vdp, rsi=buf, rdx=bufsize. Write a fake path, return 0.
        buf = mu.reg_read(UC_X86_REG_RSI)
        if buf:
            mu.mem_write(buf, b"/dev/vdevpeer0\x00")
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["vdev_path"], _vdev_path)

    # -- file I/O --
    def _open_ext(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 3)
    reg(["open_ext"], _open_ext)

    def _open(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 3)
    reg(["open"], _open)

    def _dup(mu, addr):
        fd = mu.reg_read(UC_X86_REG_RDI)
        mu.reg_write(UC_X86_REG_RAX, fd + 1 if fd >= 0 else 4)
    reg(["dup"], _dup)

    def _read(mu, addr):
        # rdi=fd, rsi=buf, rdx=count. Write random bytes, return count.
        buf = mu.reg_read(UC_X86_REG_RSI)
        count = mu.reg_read(UC_X86_REG_RDX)
        count = min(count, 256)
        if buf:
            data = _fuzz_read(count)
            mu.mem_write(buf, data)
        mu.reg_write(UC_X86_REG_RAX, count)
    reg(["read"], _read)

    def _readv(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["readv"], _readv)

    def _writev(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["writev"], _writev)

    reg_return_zero(reg, ["close", "fsync", "fcntl", "msync"])

    # -- QNX IPC (used by qvm_vdevpeer_* internal functions) --
    def _connect_attach(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 5)  # fake connection id
    reg(["ConnectAttach_r"], _connect_attach)

    reg_return_zero(reg, ["ConnectDetach_r"])

    def _connect_server_info(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["ConnectServerInfo_r"], _connect_server_info)

    def _channel_create(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 1)  # fake channel id
    reg(["ChannelCreate", "ChannelCreate_r"], _channel_create)

    reg_return_zero(reg, ["ChannelDestroy_r"])

    reg_return_zero(reg, ["MsgSendv_r", "MsgSend", "MsgSendPulse"])

    def _msg_receive(mu, addr):
        # Return a pulse (negative value = pulse)
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["MsgReceive"], _msg_receive)

    reg_return_zero(reg, [
        "MsgReply", "MsgError", "MsgReadv",
        "MsgRegisterEvent_r", "MsgUnregisterEvent",
    ])

    # -- QNX resmgr / dispatch (used by vdevpeer) --
    def _dispatch_create_channel(mu, addr):
        ptr = heap.alloc(0x100)
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["dispatch_create_channel"], _dispatch_create_channel)

    reg_return_zero(reg, ["dispatch_destroy"])

    def _resmgr_attach(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["resmgr_attach"], _resmgr_attach)

    def _resmgr_context_alloc(mu, addr):
        ptr = heap.alloc(0x200)
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["resmgr_context_alloc"], _resmgr_context_alloc)

    reg_return_zero(reg, ["resmgr_handler", "resmgr_block"])

    reg_return_zero(reg, [
        "iofunc_attr_init_sized", "iofunc_func_init",
        "iofunc_devctl_default",
    ])

    reg_return_zero(reg, ["procmgr_event_notify_add", "procmgr_event_notify_delete"])

    # -- devctl --
    reg_return_zero(reg, ["devctl", "devctlv"])

    # -- memory --
    reg_heap_alloc_hooks(reg, heap, with_calloc=True, free_names=["free"])

    def _memcpyv(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["memcpyv"], _memcpyv)

    def _strdup(mu, addr):
        src = mu.reg_read(UC_X86_REG_RDI)
        try:
            raw = bytes(mu.mem_read(src, 256)).split(b'\x00')[0]
        except Exception:
            raw = b""
        ptr = heap.alloc(len(raw) + 16)
        mu.mem_write(ptr, raw + b'\x00')
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["strdup"], _strdup)

    def _snprintf(mu, addr):
        # Return 0 (number of chars written, simplified)
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["snprintf"], _snprintf)

    def _sscanf(mu, addr):
        # For MAC address parsing: "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx%n"
        # Args: rdi=str, rsi=fmt, rdx..r9=mac[0..3], stack=mac[4],mac[5],&n
        # Return 6 to indicate all 6 hex fields parsed.
        # Also write string length to %n output (7th variadic arg, on stack).
        # After sscanf's 6 register args (rdi,rsi,rdx,rcx,r8,r9), the 7th-9th
        # variadic args are at rsp+8, rsp+16, rsp+24 (past return addr).
        rsp = mu.reg_read(UC_X86_REG_RSP)
        # The call site pushes 3 extra args onto stack before call:
        # [rsp+0] = ret addr, [rsp+8] = mac[4], [rsp+16] = mac[5], [rsp+24] = &n
        try:
            n_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 24, 8)))[0]
            if n_ptr:
                # Read input string to compute actual length
                src = mu.reg_read(UC_X86_REG_RDI)
                raw = bytes(mu.mem_read(src, 256)).split(b'\x00')[0]
                mu.mem_write(n_ptr, struct.pack("<i", len(raw)))
        except Exception:
            pass
        mu.reg_write(UC_X86_REG_RAX, 6)
    reg(["sscanf"], _sscanf)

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

class VionetHarness(BaseHarness):
    VDEV_V_DEVICE = VDEV_V_DEVICE
    STATE_QUEUE_PTR = STATE_QUEUE_PTR
    STATE_PEER_NAME = STATE_PEER_NAME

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
            snapshot_regions=[(LOAD_BASE + 0x205000, 0x2000)],
        )
        self.vdev_addr = self.state_addr = 0
        self.vopnd_addr = self.oopnd_addr = self.gcp_addr = 0
        self.fn_vwrite  = LOAD_BASE + VIONET_VWRITE_OFF
        self.fn_vread   = LOAD_BASE + VIONET_VREAD_OFF
        self.fn_control = LOAD_BASE + VIONET_CONTROL_OFF
        self._arg_buf = 0
        self._arg_buf_sz = 256
        self._afl_mode = False
        self.register_oracles(VionetIntegrityOracle())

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
            "pthread_create", "pthread_join", "pthread_self",
            "pthread_setname_np",
            # vio (virtio framework)
            "vio_write", "vio_read", "vio_reset",
            "vio_setup_queues", "vio_init", "vio_init_queue",
            "vio_ctrl_pci_bars", "vio_device_status",
            "vio_get_iov", "vio_put_iov", "vio_append_iov",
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
            "vdev_get_vdevpeer", "vdev_path",
            # file I/O
            "open_ext", "open", "dup", "read", "readv", "writev",
            "close", "fsync", "fcntl", "msync",
            # QNX IPC (used by internal qvm_vdevpeer_* code)
            "ConnectAttach_r", "ConnectDetach_r", "ConnectServerInfo_r",
            "ChannelCreate", "ChannelCreate_r", "ChannelDestroy_r",
            "MsgSendv_r", "MsgSend", "MsgSendPulse",
            "MsgReceive", "MsgReply", "MsgError", "MsgReadv",
            "MsgRegisterEvent_r", "MsgUnregisterEvent",
            # QNX resmgr / dispatch
            "dispatch_create_channel", "dispatch_destroy",
            "resmgr_attach", "resmgr_handler", "resmgr_block",
            "resmgr_context_alloc",
            "iofunc_attr_init_sized", "iofunc_func_init",
            "iofunc_devctl_default",
            "procmgr_event_notify_add", "procmgr_event_notify_delete",
            # devctl
            "devctl", "devctlv",
            # memory
            "malloc", "calloc", "free", "memcpyv", "strdup",
            "snprintf", "sscanf",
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

        # peer name string
        peer_name_str = heap.alloc(64)
        mu.mem_write(peer_name_str, b"vdevpeer0\x00")

        # Fake peer handle (needed by shutdown path to avoid null deref
        # in qvm_vdevpeer_destroy which is compiled into the .so)
        fake_peer = heap.alloc(0x200)

        # vionet_state — flags=0 (not activated, no MAC_SET) prevents
        # complex teardown in vwrite VRS_RESET and avoids config conflicts.
        # tap_fd=-1, dup_fd=-1: no backend device opened.
        self.state_addr = heap.alloc(STATE_SIZE_BYTES)
        mu.mem_write(self.state_addr, pack_vionet_state(
            tap_fd=-1,
            dup_fd=-1,
            flags=0,
            mtu=0x180,
            peer_handle=fake_peer,
        ))

        # peer name pointer
        mu.mem_write(self.state_addr + STATE_PEER_NAME,
                     struct.pack("<Q", peer_name_str))

        # Fake virtq pointer (state+0x08 must point to virtq array)
        fake_virtq = heap.alloc(0x200)
        # Set up minimal virtq header so vionet_activate can read
        # queue size at [virtq+0x48]
        struct.pack_into("<H", (data := bytearray(0x200)), 0x48, 0x100)
        mu.mem_write(fake_virtq, bytes(data))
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

    def _select_entrypoint(self, selector: int) -> int | None:
        is_vread = selector >= 0x10
        if self.mode == "vwrite":
            return None if is_vread else self.fn_vwrite
        if self.mode == "vread":
            return self.fn_vread if is_vread else None
        if self.mode == "full":
            return self.fn_vread if is_vread else self.fn_vwrite
        return None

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
        self._prime_call(fn_addr, {
            UC_X86_REG_RDI: self.vdev_addr,
            UC_X86_REG_RSI: cookie,
            UC_X86_REG_RDX: self.vopnd_addr,
            UC_X86_REG_RCX: self.oopnd_addr,
            UC_X86_REG_R8: self.gcp_addr,
        })

    def _prime_control_entry(self, ctrl: int, arg_bytes: bytes):
        mu = self.mu
        payload = arg_bytes[:self._arg_buf_sz - 1]
        mu.mem_write(self._arg_buf, payload + b'\x00')
        self._prime_call(self.fn_control, {
            UC_X86_REG_RDI: self.vdev_addr,
            UC_X86_REG_RSI: ctrl & 0xffffffff,
            UC_X86_REG_RDX: self._arg_buf,
        })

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

        self.mu.mem_write(self.vopnd_addr,
                          pack_vopnd(MMIO_BASE_GPA + off, size, 0))
        self.mu.mem_write(self.oopnd_addr, pack_vopnd(0, size, 0))

        cookie = selector & 0xf
        fn_addr = self._select_entrypoint(selector)
        if fn_addr is None:
            return False

        self._prime_vdev_entry(fn_addr, cookie)
        return True

    def run(self, data: bytes):
        if not self.prepare_input(data):
            return
        self.mu.emu_start(self.mu.reg_read(UC_X86_REG_RIP), self.sentinel, timeout=5_000_000)
        self.run_oracles()

    def _call_control(self, ctrl: int, arg_bytes: bytes):
        """Call vionet_control(vdp, ctrl, arg)."""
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

    harness = VionetHarness(mode=args.mode)
    harness.setup()

    try:
        harness.run(data)
        sys.exit(0)
    except Exception as e:
        print(f"[CRASH] {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
