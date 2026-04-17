"""
hooks_common.py - Shared hook helpers for Unicorn QNX harnesses.
"""

from __future__ import annotations

import struct

from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RSI


def reg_return_zero(reg, names):
    reg(names, lambda mu, _: mu.reg_write(UC_X86_REG_RAX, 0))


def reg_heap_alloc_hooks(reg, heap, *, with_calloc: bool = True, free_names=None):
    def _malloc(mu, addr):
        size = mu.reg_read(UC_X86_REG_RDI)
        ptr = heap.alloc(max(size, 8))
        mu.reg_write(UC_X86_REG_RAX, ptr)
    reg(["malloc"], _malloc)

    if with_calloc:
        def _calloc(mu, addr):
            n = mu.reg_read(UC_X86_REG_RDI)
            size = mu.reg_read(UC_X86_REG_RSI)
            ptr = heap.alloc(max(n * size, 8))
            mu.reg_write(UC_X86_REG_RAX, ptr)
        reg(["calloc"], _calloc)

    if free_names:
        reg_return_zero(reg, free_names)


def reg_errno_hooks(reg, heap, stack_smash_message: str = "__stack_chk_fail: stack smash -> CRASH"):
    errno_buf = heap.alloc(8)
    strerror_buf = heap.alloc(128)

    def _get_errno_ptr(mu, addr):
        mu.reg_write(UC_X86_REG_RAX, errno_buf)
    reg(["__get_errno_ptr"], _get_errno_ptr)

    def _strerror(mu, addr):
        mu.mem_write(strerror_buf, b"mock error\x00")
        mu.reg_write(UC_X86_REG_RAX, strerror_buf)
    reg(["strerror"], _strerror)

    def _stack_chk_fail(mu, addr):
        raise Exception(stack_smash_message)
    reg(["__stack_chk_fail"], _stack_chk_fail)

    return errno_buf


def reg_qvm_outff_hook(reg, log, *, read_size: int = 80, failure_handler=None):
    def _qvm_outff(mu, addr):
        fmt = mu.reg_read(UC_X86_REG_RSI)
        msg = "qvm_outff"
        try:
            raw = bytes(mu.mem_read(fmt, read_size)).split(b"\x00")[0]
            msg = raw.decode(errors="replace")
            log.warning("qvm_outff: %s", msg)
        except Exception:
            pass
        if failure_handler is not None:
            failure_handler(msg)
            raise RuntimeError("qvm_outff failure handler returned unexpectedly")
        raise Exception(f"qvm_outff: {msg}")
    reg(["qvm_outff"], _qvm_outff)


def reg_guest_helpers(reg, log, *, include_terminate: bool = True):
    def _guest_cpu_write(mu, addr):
        log.debug("mock guest_cpu_write")
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["guest_cpu_write"], _guest_cpu_write)

    if include_terminate:
        def _guest_terminate(mu, addr):
            log.warning("mock guest_terminate called")
            mu.reg_write(UC_X86_REG_RAX, 0)
        reg(["guest_terminate"], _guest_terminate)


def reg_pthread_hooks(reg, names):
    reg_return_zero(reg, names)


def reg_clock_gettime_hook(reg):
    def _clock_gettime(mu, addr):
        buf = mu.reg_read(UC_X86_REG_RSI)
        if buf:
            mu.mem_write(buf, struct.pack("<qq", 1000, 0))
        mu.reg_write(UC_X86_REG_RAX, 0)
    reg(["clock_gettime"], _clock_gettime)
