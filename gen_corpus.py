#!/usr/bin/env python3
"""
gen_corpus.py — Tạo seed corpus cho AFL++ fuzzing vdshmem_vwrite.

Mỗi input file có format:
  byte[0]    — mode selector: bit0=1 → factory path, bit0=0 → data path
               bits[2:1]  → conn slot (0-3) cho data path
  byte[1:]   — sub-input:
               [0:2] uint16 offset trong factory/control page
               [2:4] uint16 access size hint (bit[7:6] → index vào [1,2,4,8])
               [4:]  payload bytes

Seeds cover:
  - Factory page: ghi vào size field (offset 0x18) → trigger do_create
  - Factory page: ghi vào name field (offset 0x0c) → setup name before create
  - Factory page: ghi vào status field (read-only attempt)
  - Factory page: ghi vào signature field → corrupt
  - Control page: ghi vào notify field (offset 0x08) → trigger pulse
  - Control page: ghi vào detach field (offset 0x0c) → trigger detach
  - Control page: ghi vào mutex area (offset 0x00) → Bug #3
  - Boundary values: size=0, size=0xffffffff, size=1
  - Invalid name: tên quá dài, tên chứa ký tự đặc biệt
"""

import os
import struct
import pathlib

OUT_DIR = pathlib.Path(__file__).parent / "corpus"
OUT_DIR.mkdir(exist_ok=True)


def write_seed(name: str, data: bytes):
    (OUT_DIR / name).write_bytes(data)
    print(f"  {name:40s}  {len(data)} bytes")


def make_factory(offset: int, size: int, payload: bytes,
                 conn_slot: int = 0) -> bytes:
    """mode=1 (factory), conn_slot bits, offset, size_hint, payload."""
    mode = 0x01 | ((conn_slot & 0x3) << 1)
    size_idx = {1: 0, 2: 0x40, 4: 0x80, 8: 0xc0}.get(size, 0x80)
    sub = struct.pack("<HH", offset, size_idx) + payload.ljust(size, b'\x00')[:size]
    return bytes([mode]) + sub


def make_data(offset: int, size: int, payload: bytes,
              conn_slot: int = 0) -> bytes:
    """mode=0 (data/control page), conn_slot bits, offset, size_hint, payload."""
    mode = 0x00 | ((conn_slot & 0x3) << 1)
    size_idx = {1: 0, 2: 0x40, 4: 0x80, 8: 0xc0}.get(size, 0x80)
    sub = struct.pack("<HH", offset, size_idx) + payload.ljust(size, b'\x00')[:size]
    return bytes([mode]) + sub


# ── Factory page seeds ────────────────────────────────────────────────────────
print("[*] Factory page seeds:")

# Trigger do_create: write size=1 (1 page request)
write_seed("factory_create_1page",
    make_factory(0x18, 4, struct.pack("<I", 1)))

# Trigger do_create: write size=0 (edge case)
write_seed("factory_create_size0",
    make_factory(0x18, 4, struct.pack("<I", 0)))

# Trigger do_create: write size=0xffffffff (overflow)
write_seed("factory_create_overflow",
    make_factory(0x18, 4, struct.pack("<I", 0xffffffff)))

# Write name "hc_shmem" then size=1 (normal attach flow)
name_data = b"hc_shmem\x00" + b'\x00' * 23
write_seed("factory_name_then_create",
    make_factory(0x0c, 4, b"hc_s") +
    make_factory(0x18, 4, struct.pack("<I", 1)))

# Write long name (exactly 32 bytes, no null terminator → GSS_ILLEGAL_NAME)
write_seed("factory_name_no_null",
    make_factory(0x0c, 4, b"AAAA") +
    make_factory(0x10, 4, b"AAAA") +
    make_factory(0x14, 4, b"AAAA") +
    make_factory(0x18, 4, struct.pack("<I", 1)))

# Write bad name with path traversal
write_seed("factory_name_traversal",
    make_factory(0x0c, 4, b"/../"))

# Corrupt signature field (→ verify signature check)
write_seed("factory_corrupt_signature",
    make_factory(0x00, 8, b'\xde\xad\xbe\xef\xde\xad\xbe\xef'))

# Write to shmem PA field (read-only, should be ignored or rejected)
write_seed("factory_write_shmem_pa",
    make_factory(0x08, 8, struct.pack("<Q", 0x4141414141414141)))

# Write to status field (should be read-only)
write_seed("factory_write_status",
    make_factory(0x14, 4, struct.pack("<I", 0xdeadbeef)))

# Trigger re-attach (write size=1 twice → double-attach TOCTOU setup)
write_seed("factory_double_create",
    make_factory(0x18, 4, struct.pack("<I", 1)) +
    make_factory(0x18, 4, struct.pack("<I", 1)))

# Maximum valid size (0xfffffe00 pages → should trigger size check)
write_seed("factory_create_max_pages",
    make_factory(0x18, 4, struct.pack("<I", 0x000fffff)))

# ── Control page seeds ────────────────────────────────────────────────────────
print("[*] Control page (data path) seeds:")

# Notify client 0 (bitmask = 0x1) → trigger pulse_one
write_seed("data_notify_client0",
    make_data(0x08, 4, struct.pack("<I", 0x00000001)))

# Notify all clients (0xffff) → trigger pulse_one for all
write_seed("data_notify_all",
    make_data(0x08, 4, struct.pack("<I", 0x0000ffff)))

# Notify with bitmask 0 (NOP)
write_seed("data_notify_zero",
    make_data(0x08, 4, struct.pack("<I", 0x00000000)))

# Detach → trigger hyp_shm_detach + gasp_region_set_soft removal
write_seed("data_detach",
    make_data(0x0c, 4, struct.pack("<I", 1)))

# Detach with value 0 (should be NOP, but test it)
write_seed("data_detach_zero",
    make_data(0x0c, 4, struct.pack("<I", 0)))

# ── Bug #3: Mutex corruption seeds ──────────────────────────────────────────
print("[*] Bug #3 — mutex corruption seeds:")

# Corrupt pthread_mutex_t at offset 0x00 of control page
write_seed("bug3_mutex_all_ff",
    make_data(0x00, 4, b'\xff\xff\xff\xff'))

write_seed("bug3_mutex_zero",
    make_data(0x00, 4, b'\x00\x00\x00\x00'))

write_seed("bug3_mutex_owner_field",
    make_data(0x04, 4, b'\xde\xad\xbe\xef'))

# ── Bug #1: ASLR leak probe ──────────────────────────────────────────────────
print("[*] Bug #1 — ASLR leak probe (factory attach then read pulse_ptr):")

# This seed causes attach (size=1) — after which pulse_ptr is written.
# The harness should be extended to READ back offset 0x40 and check non-zero.
write_seed("bug1_attach_for_leak",
    make_factory(0x18, 4, struct.pack("<I", 1)))

# ── Bug #2: IPC hijack setup ─────────────────────────────────────────────────
print("[*] Bug #2 — IPC hijack setup:")

# Overwrite pid (at shmem_hdr+0x30) then trigger notify
# (This targets the HOST-side shmem_hdr, not the guest_shm_control.
#  From guest, the control page offset differs. Test boundary write.)
write_seed("bug2_ipc_hijack_then_notify",
    make_data(0x00, 4, struct.pack("<I", 1)) +   # write at offset 0 (status)
    make_data(0x08, 4, struct.pack("<I", 0x1)))   # then notify=1

# ── Multi-step sequences ──────────────────────────────────────────────────────
print("[*] Multi-step sequences:")

# Full flow: name → size → notify → detach
write_seed("seq_full_flow",
    make_factory(0x0c, 4, b"hc_s") +
    make_factory(0x18, 4, struct.pack("<I", 1)) +
    make_data(0x08, 4, struct.pack("<I", 0x1)) +
    make_data(0x0c, 4, struct.pack("<I", 1)))

# Rapid detach-then-create (TOCTOU setup for Bug #4)
write_seed("seq_detach_then_create",
    make_data(0x0c, 4, struct.pack("<I", 1)) +
    make_factory(0x18, 4, struct.pack("<I", 1)))

# ── Random/edge case ─────────────────────────────────────────────────────────
print("[*] Edge cases:")

import random
random.seed(0x1337)
for i in range(10):
    off  = random.randint(0, 0x5f)
    size = random.choice([1, 2, 4])
    val  = random.randint(0, (1 << (size * 8)) - 1)
    data = make_factory(off, size, val.to_bytes(size, "little"))
    write_seed(f"random_factory_{i:02d}", data)

for i in range(10):
    off  = random.randint(0, 0x0f)
    size = random.choice([1, 2, 4])
    val  = random.randint(0, (1 << (size * 8)) - 1)
    data = make_data(off, size, val.to_bytes(size, "little"))
    write_seed(f"random_data_{i:02d}", data)

# ── vdshmem_control path seeds ───────────────────────────────────────────────
print("[*] vdshmem_control seeds:")


def make_control(ctrl: int, arg: bytes = b"") -> bytes:
    """mode=0x20, ctrl byte, arg bytes (null-terminated)."""
    return bytes([0x20, ctrl & 0xff]) + arg + b'\x00'


# ctrl=0: init path (register system pulse, set signature)
write_seed("ctrl_init",
    make_control(0))

# ctrl=3: detach-all path → iterates conns[], calls hyp_shm_detach
# Key path for Bug #4 (TOCTOU): ctrl=3 racing with factory size write
write_seed("ctrl_detach_all",
    make_control(3))

# ctrl=8: vpci_ctrl_pci_bars
write_seed("ctrl_pci_bars",
    make_control(8, b"bar0=0x1000"))

# ctrl=0x10: parse "name,size" → do_create (triggers Bug #4 race path)
write_seed("ctrl_create_normal",
    make_control(0x10, b"hc_shmem,4096"))

write_seed("ctrl_create_large_size",
    make_control(0x10, b"hc_shmem,99999999999"))

# ctrl=0x10: no comma → qvm_outff (fatal, treated as crash by harness)
write_seed("ctrl_create_no_comma",
    make_control(0x10, b"noseparatorhere"))

# ctrl=0x10: empty name before comma
write_seed("ctrl_create_empty_name",
    make_control(0x10, b",4096"))

# ctrl=0x10: name exactly 31 bytes (max valid)
write_seed("ctrl_create_max_name",
    make_control(0x10, b"A" * 31 + b",1"))

# ctrl=0x10: name 32 bytes → qvm_outff("name exceeds maximum length")
write_seed("ctrl_create_overlong_name",
    make_control(0x10, b"A" * 32 + b",1"))

# ctrl=0x11/0x12: add_restriction allow/deny
write_seed("ctrl_restrict_allow",
    make_control(0x11, b"hc_shmem"))

write_seed("ctrl_restrict_deny",
    make_control(0x12, b"hc_shmem"))

# ctrl=0x13: subst "match,prefix"
write_seed("ctrl_subst_normal",
    make_control(0x13, b"match,prefix"))

# ctrl=0x13: no comma → qvm_outff
write_seed("ctrl_subst_no_comma",
    make_control(0x13, b"nomatch"))

# ctrl=0x13: overlong → qvm_outff
write_seed("ctrl_subst_overlong",
    make_control(0x13, b"A" * 32 + b",prefix"))

# ctrl=0x13: empty prefix → qvm_outff
write_seed("ctrl_subst_empty_prefix",
    make_control(0x13, b"match,"))

# Sequence: init → create → detach-all
write_seed("ctrl_seq_init_create_detach",
    make_control(0) +
    make_control(0x10, b"hc_shmem,4096") +
    make_control(3))

# ── vdshmem_pulse path seeds ─────────────────────────────────────────────────
print("[*] vdshmem_pulse seeds:")


def make_pulse(code: int) -> bytes:
    """mode=0x40, code byte (signed int8)."""
    return bytes([0x40, code & 0xff])


# code = -0x23 (0xdd) — the only value that triggers handler body
write_seed("pulse_trigger",       make_pulse(-0x23))
write_seed("pulse_zero_code",     make_pulse(0))
write_seed("pulse_max_code",      make_pulse(0x7f))
write_seed("pulse_minus1",        make_pulse(-1))
write_seed("pulse_minus0x24",     make_pulse(-0x24))  # adjacent to trigger value

print(f"\n[+] Corpus written to {OUT_DIR}/")
print(f"[+] Total seeds: {len(list(OUT_DIR.iterdir()))}")
