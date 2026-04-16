#!/usr/bin/env python3
"""
gen_corpus_vionet.py - Generate initial corpus seeds for vionet harness.

Seeds exercise each status path returned by vio_write/vio_read:
  VRS_NORMAL=0x00000, VRS_ACTIVATE=0x10000, VRS_RESET=0x30000,
  VRS_CONTINUE=0x40000, VRS_READ_CONFIG=0x50000, VRS_BUS_ERROR=0x60000,
  VRS_ERRNO=0x70000

Also exercises vionet_control with various ctrl codes.
"""

import struct
from pathlib import Path

from input_schema import ControlInput, MmioInput

CORPUS_DIR = Path(__file__).parent / "corpus_vionet"
CORPUS_DIR.mkdir(exist_ok=True)


def make_seed(selector: int, mmio_off: int, size_sel: int,
              fuzz_payload: bytes, name: str):
    """Build a seed file for the harness."""
    size = [1, 2, 4, 8][size_sel]
    data = MmioInput(selector=selector, offset=mmio_off, size=size, payload=fuzz_payload).encode()
    (CORPUS_DIR / name).write_bytes(data)


# ---- vwrite seeds (selector 0x00..0x0f) ----
# Each seed provides 4 bytes consumed by mock vio_write as return status

# VRS_NORMAL (0x00000) — no action
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x00000), "vwrite_normal")

# VRS_ACTIVATE (0x10000) — triggers vionet_activate + cond_signal
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x10000), "vwrite_activate")

# VRS_RESET (0x30000) — triggers vio_reset + generation bump
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x30000), "vwrite_reset")

# VRS_CONTINUE (0x40000) — check bit 0x4 for activate
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x40000), "vwrite_continue_noact")
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x40004), "vwrite_continue_act")

# VRS_BUS_ERROR (0x60000)
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x60000), "vwrite_buserror")

# VRS_ERRNO (0x70000) with errno value
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x70001), "vwrite_errno_eperm")
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x7000c), "vwrite_errno_enomem")

# Different cookies (queue indices)
for cookie in range(4):
    make_seed(cookie, 0x10 * cookie, 2, struct.pack("<I", 0x10000),
              f"vwrite_cookie{cookie}")

# Different MMIO offsets
for off in [0x00, 0x10, 0x50, 0x100, 0x1ff]:
    make_seed(0x00, off, 2, struct.pack("<I", 0x00000), f"vwrite_off{off:03x}")

# Different access sizes (1, 2, 4, 8)
for sz in range(4):
    make_seed(0x00, 0x00, sz, struct.pack("<I", 0x00000), f"vwrite_size{sz}")

# VRS_ACTIVATE with PCI config type (vopnd.type=5)
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x10000) + b'\x05',
          "vwrite_pci_activate")


# ---- vread seeds (selector 0x10..0x1f) ----
# VRS_READ_CONFIG (0x50000) + offset — triggers guest_cpu_write with net config
# Config area starts at state+0x40 (MAC, status, etc.)
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x50000), "vread_config_off0")  # MAC[0:3]
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x50004), "vread_config_off4")  # MAC[4:5]+status
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x50006), "vread_config_status")

# VRS_BUS_ERROR / ERRNO for vread
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x60000), "vread_buserror")
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x70001), "vread_errno")

# VRS_NORMAL for vread
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x00000), "vread_normal")


# ---- control seeds (selector 0x20) ----
# ctrl=0 (init) — initializes state, sets defaults
(CORPUS_DIR / "ctrl_init").write_bytes(ControlInput(0).encode())

# ctrl=1 (setup: init queues + start threads)
# Note: requires prior init (ctrl=0) + hostdev/peer config to succeed.
# With default state (no tap, no peer) this triggers "tapdev or peer mandatory"
# which is a benign config validation error, not a bug.
# Omit from initial corpus; fuzzer will discover this path.

# ctrl=3 (shutdown)
# Note: calls qvm_vdevpeer_destroy on peer handle, joins threads.
# With default state this exercises the shutdown path.

# ctrl=4 (report)
(CORPUS_DIR / "ctrl_report").write_bytes(ControlInput(4).encode())

# ctrl=6 (gfdt)
(CORPUS_DIR / "ctrl_gfdt").write_bytes(ControlInput(6).encode())

# ctrl=8 (pci bars)
(CORPUS_DIR / "ctrl_pci").write_bytes(ControlInput(8, b'bar_args').encode())

# ctrl=0x10 (hostdev / TAP device path)
(CORPUS_DIR / "ctrl_hostdev_tap").write_bytes(ControlInput(0x10, b'/dev/tap0').encode())

# ctrl=0x11 (vdevpeer name)
(CORPUS_DIR / "ctrl_vdevpeer").write_bytes(ControlInput(0x11, b'peer0').encode())

# ctrl=0x12 (MAC address — sscanf "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx%n")
(CORPUS_DIR / "ctrl_mac").write_bytes(
    ControlInput(0x12, b'56:4d:51:01:02:03').encode())

# ctrl=0x13 (mtu — qvm_parse_num -> state+0xb8)
(CORPUS_DIR / "ctrl_mtu").write_bytes(ControlInput(0x13, b'1500').encode())

# ctrl=0x14 (thread_flags — qvm_parse_num -> state+0x34)
(CORPUS_DIR / "ctrl_threads").write_bytes(ControlInput(0x14, b'3').encode())

# ctrl=0x15 (peer flag)
(CORPUS_DIR / "ctrl_peer_flag").write_bytes(ControlInput(0x15).encode())

print(f"Generated {len(list(CORPUS_DIR.iterdir()))} seeds in {CORPUS_DIR}")
