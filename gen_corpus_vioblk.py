#!/usr/bin/env python3
"""
gen_corpus_vioblk.py - Generate initial corpus seeds for vioblk harness.

Seeds exercise each status path returned by vio_write/vio_read:
  VRS_NORMAL=0x00000, VRS_ACTIVATE=0x10000, VRS_RESET=0x30000,
  VRS_CONTINUE=0x40000, VRS_READ_CONFIG=0x50000, VRS_BUS_ERROR=0x60000,
  VRS_ERRNO=0x70000
"""

from pathlib import Path
import struct

from input_schema import ControlInput, MmioInput, encode_size_selector

CORPUS_DIR = Path(__file__).parent / "corpus_vioblk"
CORPUS_DIR.mkdir(exist_ok=True)


def make_seed(selector: int, mmio_off: int, size_sel: int,
              fuzz_payload: bytes, name: str):
    """Build a seed file for the harness."""
    size = [1, 2, 4, 8][size_sel]
    data = MmioInput(selector=selector, offset=mmio_off, size=size, payload=fuzz_payload).encode()
    (CORPUS_DIR / name).write_bytes(data)


# vwrite seeds (selector 0x00..0x0f)
# Each seed provides 4 bytes consumed by mock vio_write as return status

# VRS_NORMAL (0x00000) — no action
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x00000), "vwrite_normal")

# VRS_ACTIVATE (0x10000) — triggers vioblk_activate + cond_signal
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x10000), "vwrite_activate")

# VRS_RESET (0x30000) — triggers vio_reset + generation bump
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x30000), "vwrite_reset")

# VRS_CONTINUE (0x40000) with VRS_CONTINUE flag — triggers activate
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x40000), "vwrite_continue_noact")
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x40001), "vwrite_continue_act")

# VRS_BUS_ERROR (0x60000)
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x60000), "vwrite_buserror")

# VRS_ERRNO (0x70000) with errno value
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x70001), "vwrite_errno_eperm")
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x7000c), "vwrite_errno_enomem")

# vwrite with PCI config type (vopnd.type=5, might skip open)
make_seed(0x00, 0x00, 2, struct.pack("<I", 0x10000) + b'\x05', "vwrite_pci_activate")

# Different cookie values (0-15 for different device registers)
for cookie in range(4):
    make_seed(cookie, 0x10 * cookie, 2, struct.pack("<I", 0x10000),
              f"vwrite_cookie{cookie}")

# Different MMIO offsets
for off in [0x00, 0x10, 0x50, 0x100, 0x1ff]:
    make_seed(0x00, off, 2, struct.pack("<I", 0x00000), f"vwrite_off{off:03x}")

# Different access sizes (1, 2, 4, 8)
for sz in range(4):
    make_seed(0x00, 0x00, sz, struct.pack("<I", 0x00000), f"vwrite_size{sz}")


# vread seeds (selector 0x10..0x1f)
# VRS_READ_CONFIG (0x50000) + offset — triggers guest_cpu_write with config data
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x50000), "vread_config_off0")
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x50008), "vread_config_off8")
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x50030), "vread_config_capacity")

# VRS_BUS_ERROR / ERRNO for vread
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x60000), "vread_buserror")
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x70001), "vread_errno")

# VRS_NORMAL for vread
make_seed(0x10, 0x00, 2, struct.pack("<I", 0x00000), "vread_normal")


# control seeds (selector 0x20)
# ctrl=0 (init)
(CORPUS_DIR / "ctrl_init").write_bytes(ControlInput(0).encode())
# ctrl=1 (setup)
(CORPUS_DIR / "ctrl_setup").write_bytes(ControlInput(1).encode())
# ctrl=4 (report)
(CORPUS_DIR / "ctrl_report").write_bytes(ControlInput(4).encode())
# ctrl=6 (gfdt)
(CORPUS_DIR / "ctrl_gfdt").write_bytes(ControlInput(6).encode())
# ctrl=8 (pci bars)
(CORPUS_DIR / "ctrl_pci").write_bytes(ControlInput(8, b'bar_args').encode())
# ctrl=0x10 (hostdev)
(CORPUS_DIR / "ctrl_hostdev").write_bytes(ControlInput(0x10, b'/dev/hd0').encode())
# ctrl=0x11 (readonly)
(CORPUS_DIR / "ctrl_readonly").write_bytes(ControlInput(0x11).encode())
# ctrl=0x12 (delay)
(CORPUS_DIR / "ctrl_delay").write_bytes(ControlInput(0x12, b'100').encode())
(CORPUS_DIR / "ctrl_delay_forever").write_bytes(ControlInput(0x12, b'forever').encode())
# ctrl=0x13 (dio enable/disable)
(CORPUS_DIR / "ctrl_dio_enable").write_bytes(ControlInput(0x13, b'enable').encode())
(CORPUS_DIR / "ctrl_dio_disable").write_bytes(ControlInput(0x13, b'disable').encode())
# ctrl=0x14 (threads)
(CORPUS_DIR / "ctrl_threads").write_bytes(ControlInput(0x14, b'4').encode())
# ctrl=0x15 (vmid)
(CORPUS_DIR / "ctrl_vmid").write_bytes(ControlInput(0x15, b'1').encode())
# ctrl=3 (shutdown)
(CORPUS_DIR / "ctrl_shutdown").write_bytes(ControlInput(3).encode())

print(f"Generated {len(list(CORPUS_DIR.iterdir()))} seeds in {CORPUS_DIR}")
