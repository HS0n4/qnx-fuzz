"""
structs.py — Confirmed memory layout for vdev-shmem.so fuzzing harness.

All offsets verified from Ghidra disassembly of vdev-shmem.so (base 0x100000).

vdshmem_vwrite @ 0x102530:
  00102551: MOV R12,qword ptr [RDI]        → vdev+0x00 = v_device
  0010256a: LEA RAX,[RDI + 0x38]           → vdev+0x38 = v_mtx
  00102741: MOV RDI,qword ptr [RBX + 0x10] → vdev+0x10 = v_gsp
  00102590: MOV RAX,qword ptr [RBX + 0x18] → vdev+0x18 = v_block.location
  00102585: CMP word ptr [RBX + 0x24],0x5  → vdev+0x24 = v_block.type
  001025d1: MOV EAX,dword ptr [RBX + 0x30] → vdev+0x30 = v_intr.param

vdshmem_control case 0 @ 0x103020:
  00103045: MOV qword ptr [RBX + 0x10],RAX → shmem_state+0x10 = signature
  00103036: MOV qword ptr [R12 + 0x18],-1  → vdev+0x18  = v_block.location
  0010303f: MOV word ptr [R12 + 0x24],CX   → vdev+0x24  = v_block.type

vdshmem_vwrite factory-page path:
  001025e3: MOV qword ptr [R12 + 0x10],RAX → shmem_state+0x10 = signature (matches above)
  R12 + 0x18 → regs.shmem (PA)
  R12 + 0x20 → regs.vector
  R12 + 0x24 → regs.status
  R12 + 0x28 → regs.size   (write triggers do_create)
  R12 + 0x2c → regs.name[32]
  R12 + 0x4c → conn_index
  R12 + 0x50 → PCI cfg struct (vpci_init_rw: ADD R12,0x50)
  R12 + 0x1a8 → notify_counter
  R12 + 0x1b0 → nconns (capacity)
  R12 + 0x1b4 → min_free_slot

qvm_state_block (vopnd):
  [R14 + 0x00] → location (uint64)
  [R14 + 0x08] → length (uint32)
  [R14 + 0x0c] → type (uint16)  — 0x5 = PCI config space

client_connection (conns[i]):
  [R12 + 0x10] → guest PA (uint64)   ← shmem mapped address
  [R12 + 0x18] → is_first_byte_flag  ← byte, checked for 0
  [R12 + 0x19] → is_active_flag      ← byte, set to 1 after successful attach
"""

import struct
import ctypes

# ── vdev_t field offsets ──────────────────────────────────────────────────────
VDEV_V_DEVICE       = 0x00   # void*           → shmem_state*
VDEV_V_GSP          = 0x10   # gasp*
VDEV_V_BLOCK_LOC    = 0x18   # uint64          → MMIO base GPA
VDEV_V_BLOCK_LEN    = 0x20   # uint32
VDEV_V_BLOCK_TYPE   = 0x24   # uint16  (5 = PCI, 0 = MMIO)
VDEV_V_INTR         = 0x28   # intr struct start
VDEV_V_INTR_PARAM   = 0x30   # uint32          → interrupt vector number
VDEV_V_MTX          = 0x38   # pthread_mutex_t (~40 bytes)
VDEV_SIZE           = 0x200  # generous upper bound

# ── shmem_state field offsets ────────────────────────────────────────────────
STATE_CONNS         = 0x00   # long*           → conns[] array pointer
STATE_RESTRICT      = 0x08   # void*           → restrictions list
STATE_SIG           = 0x10   # uint64          → GUEST_SHM_SIGNATURE
STATE_SHMEM_PA      = 0x18   # uint64          → PA of control+data pages
STATE_VECTOR        = 0x20   # uint32          → interrupt vector
STATE_STATUS        = 0x24   # uint32          → GSS_* result code
STATE_SIZE          = 0x28   # uint32          → pages requested (write triggers do_create)
STATE_NAME          = 0x2c   # char[32]        → region name
STATE_CONN_IDX      = 0x4c   # uint32          → conn index for attach
STATE_PCI_CFG       = 0x50   # vpci_cfg_t      → PCI config struct
STATE_NOTIFY_CTR    = 0x1a8  # uint32          → interrupt notify counter
STATE_NCONNS        = 0x1b0  # uint32          → number of connection slots
STATE_MIN_FREE      = 0x1b4  # uint32          → next free slot index
STATE_SIZE_BYTES    = 0x400  # generous allocation

# ── qvm_state_block field offsets ────────────────────────────────────────────
VOPND_LOCATION      = 0x00   # uint64          → GPA of MMIO access
VOPND_LENGTH        = 0x08   # uint32          → access size (1/2/4/8)
VOPND_TYPE          = 0x0c   # uint16          → 0=MMIO, 5=PCI cfg
VOPND_SIZE          = 0x10   # block size

# ── client_connection field offsets ──────────────────────────────────────────
CLIENT_VDEV         = 0x08   # vdev_t*         → owning vdev (set by do_create)
CLIENT_GPA          = 0x10   # uint64          → guest PA of mapped region
CLIENT_IS_FIRST     = 0x18   # uint8           → first-create flag
CLIENT_IS_ACTIVE    = 0x19   # uint8           → 1 after successful attach
CLIENT_SIZE         = 0x40   # allocation size

# ── Fuzz modes (cookie values) ───────────────────────────────────────────────
COOKIE_FACTORY      = 0x00   # writes to factory page (BAR0): triggers do_create
COOKIE_DATA_BASE    = 0x10   # writes to data/control page: notify, detach

# ── Known constants ──────────────────────────────────────────────────────────
GUEST_SHM_SIGNATURE = 0x4d534732474d5651
MMIO_BASE_GPA       = 0x100000000   # arbitrary guest PA for factory page
DATA_BASE_GPA       = 0x200000000   # arbitrary guest PA for data pages
GSS_OK              = 0
GSS_UNKNOWN_FAIL    = 1
GSS_NOMEM           = 2
GSS_CLIENT_MAX      = 3
GSS_ILLEGAL_NAME    = 4


def pack_vdev(state_ptr: int, gsp_ptr: int = 0xdeadbeef00,
              mmio_base: int = MMIO_BASE_GPA, intr_param: int = 5) -> bytes:
    """Build a vdev_t blob with key fields set. Returns VDEV_SIZE bytes."""
    buf = bytearray(VDEV_SIZE)
    struct.pack_into("<Q", buf, VDEV_V_DEVICE,    state_ptr)
    struct.pack_into("<Q", buf, VDEV_V_GSP,       gsp_ptr)
    struct.pack_into("<Q", buf, VDEV_V_BLOCK_LOC, mmio_base)
    struct.pack_into("<I", buf, VDEV_V_BLOCK_LEN, 0x1000)
    struct.pack_into("<H", buf, VDEV_V_BLOCK_TYPE, 0)      # 0 = MMIO
    struct.pack_into("<I", buf, VDEV_V_INTR_PARAM, intr_param)
    # v_mtx: leave as zeros (mocked)
    return bytes(buf)


def pack_shmem_state(conns_ptr: int = 0, name: bytes = b"hc_shmem",
                     nconns: int = 0) -> bytes:
    """Build a shmem_state blob. Returns STATE_SIZE_BYTES bytes."""
    buf = bytearray(STATE_SIZE_BYTES)
    struct.pack_into("<Q", buf, STATE_CONNS,       conns_ptr)
    struct.pack_into("<Q", buf, STATE_SIG,         GUEST_SHM_SIGNATURE)
    struct.pack_into("<Q", buf, STATE_SHMEM_PA,    0)
    struct.pack_into("<I", buf, STATE_VECTOR,      5)
    struct.pack_into("<I", buf, STATE_STATUS,      GSS_OK)
    struct.pack_into("<I", buf, STATE_SIZE,        0)
    n = name[:31]
    buf[STATE_NAME:STATE_NAME + len(n)] = n
    buf[STATE_NAME + len(n)] = 0
    struct.pack_into("<I", buf, STATE_NCONNS,      nconns)
    struct.pack_into("<I", buf, STATE_MIN_FREE,    0)
    struct.pack_into("<I", buf, STATE_NOTIFY_CTR,  0)
    return bytes(buf)


def pack_vopnd(location: int, length: int = 4, typ: int = 0) -> bytes:
    """Build a qvm_state_block."""
    buf = bytearray(VOPND_SIZE)
    struct.pack_into("<Q", buf, VOPND_LOCATION, location)
    struct.pack_into("<I", buf, VOPND_LENGTH,   length)
    struct.pack_into("<H", buf, VOPND_TYPE,     typ)
    return bytes(buf)


def pack_client(vdev_ptr: int, gpa: int = DATA_BASE_GPA,
                is_active: int = 1) -> bytes:
    """Build a client_connection blob."""
    buf = bytearray(CLIENT_SIZE)
    struct.pack_into("<Q", buf, CLIENT_VDEV,    vdev_ptr)
    struct.pack_into("<Q", buf, CLIENT_GPA,     gpa)
    buf[CLIENT_IS_FIRST]  = 0
    buf[CLIENT_IS_ACTIVE] = is_active
    return bytes(buf)
