"""
structs_vioblk.py - Memory layout for vdev-virtio-blk.so fuzzing harness.

All offsets verified from Ghidra decompilation of vdev-virtio-blk.so.sym
(Ghidra base 0x100000).

Key functions:
  vioblk_vwrite   @ 0x102380  - guest MMIO write handler
  vioblk_vread    @ 0x103600  - guest MMIO read handler
  vioblk_control  @ 0x101cf0  - control ops (init, setup, start thread, etc.)
  vioblk_io       @ 0x102500  - actual block I/O dispatch
  vioblk_thread   @ 0x102ea0  - worker thread loop
  vioblk_open     @ 0x101a70  - open backend block device
  vioblk_activate @ 0x102310  - activate virtio device

vioblk_vwrite decompilation references:
  vdp->v_device              @ vdp+0x00  (void* -> vioblk_state*)
  vdp->v_mtx                 @ vdp+0x38  (pthread_mutex_t)
  vdp->v_gsp                 @ vdp+0x10  (gasp*)
  vdp->v_block.location      @ vdp+0x18  (uint64, MMIO base GPA)
  vdp->v_block.type          @ vdp+0x24  (uint16)
  vdp->v_intr                @ vdp+0x28

vioblk_state layout (from decompilation of vioblk_vwrite, vioblk_open,
vioblk_control, vioblk_thread):
  +0x08   queue_ptr*         (vio internal, ptr to virtq array)
  +0x11   flags_byte1        (bit 1 = need O_DSYNC)
  +0x12   features_byte      (bit 7 = ICE feature negotiated)
  +0x20   fd                 (int, -1 = not opened)
  +0x24   delay              (int, retry delay for open)
  +0x28   hostdev            (char*, path to backend device)
  +0x30   capacity           (uint64, disk size in 512-byte sectors)
  +0x38   config             (uint64)
  +0x44   block_size         (uint32)
  +0x58   flags              (uint32, see VIOBLK_F_* below)
  +0x59   flags_byte2        (bit 0 = strict DIO error handling)
  +0x5c   generation         (uint32, incremented on reset)
  +0x60   thread_id          (uint32 / pthread_t)
  +0x64   cond               (pthread_cond_t, ~40 bytes)
  +0x6c   virtio_features[0] (feature word, includes capacity bits)
  +0x70   virtio_features[1]
  +0x7c   neg_features[0]    (negotiated features)
  +0x80   neg_features[1]
  +0x8c   num_threads        (uint32)
  +0x90   thread_bitmask     (uint32, bit per idle thread)
  +0x94   vmid               (uint32, for ICE/DIO)

vio_write / vio_read return status encoding (vdev_ref_status):
  upper nibble (& 0xf0000):
    0x00000 = VRS_NORMAL (no action needed)
    0x10000 = activate (call vioblk_activate, signal cond)
    0x30000 = reset (call vio_reset, bump generation)
    0x40000 = continue/kick (check VRS_CONTINUE bit)
    0x50000 = read config data (vread only: guest_cpu_write offset)
    0x60000 = bus error
    0x70000 = errno (lower bits = errno value)
  lower bits (& 0xfff0ffff):
    for 0x50000: offset into state+0x30 for config read
    for 0x40000: VRS_CONTINUE flag
    for 0x70000: errno value

virtio_blk_req (from vioblk_thread parsing):
  +0x00  type     (uint32: 0=read, 1=write, 4=flush)
  +0x04  reserved (uint32)
  +0x08  sector   (uint64)
"""

import struct

# Function offsets from Ghidra base (LOAD_BASE = 0x100000 for Ghidra,
# but actual ELF has p_vaddr=0 for text segment, so we use raw offsets)
VIOBLK_VWRITE_OFF      = 0x2380    # vioblk_vwrite
VIOBLK_VREAD_OFF       = 0x3600    # vioblk_vread
VIOBLK_CONTROL_OFF     = 0x1cf0    # vioblk_control
VIOBLK_IO_OFF          = 0x2500    # vioblk_io
VIOBLK_THREAD_OFF      = 0x2ea0    # vioblk_thread
VIOBLK_OPEN_OFF        = 0x1a70    # vioblk_open
VIOBLK_ACTIVATE_OFF    = 0x2310    # vioblk_activate

# vdev_t field offsets (shared with shmem — same QNX hypervisor framework)
VDEV_V_DEVICE       = 0x00   # void* -> vioblk_state*
VDEV_V_GSP          = 0x10   # gasp*
VDEV_V_BLOCK_LOC    = 0x18   # uint64  MMIO base GPA
VDEV_V_BLOCK_LEN    = 0x20   # uint32
VDEV_V_BLOCK_TYPE   = 0x24   # uint16  (0=MMIO, 5=PCI cfg)
VDEV_V_INTR         = 0x28   # intr struct
VDEV_V_INTR_PARAM   = 0x30   # uint32  interrupt vector
VDEV_V_MTX          = 0x38   # pthread_mutex_t
VDEV_SIZE           = 0x200  # generous upper bound

# vioblk_state field offsets
STATE_QUEUE_PTR     = 0x08   # void**  -> virtq array
STATE_FLAGS_BYTE1   = 0x11   # uint8   (bit 1 = O_DSYNC)
STATE_FEATURES_BYTE = 0x12   # uint8   (bit 7 = ICE)
STATE_FD            = 0x20   # int32   (-1 = not opened)
STATE_DELAY         = 0x24   # int32
STATE_HOSTDEV       = 0x28   # char*   (path to backend device)
STATE_CAPACITY      = 0x30   # uint64  (sectors)
STATE_CONFIG        = 0x38   # uint64
STATE_BLOCK_SIZE    = 0x44   # uint32
STATE_FLAGS         = 0x58   # uint32  (bitmask, see VIOBLK_F_*)
STATE_FLAGS_BYTE2   = 0x59   # uint8   (bit 0 = strict DIO)
STATE_GENERATION    = 0x5c   # uint32
STATE_THREAD_ID     = 0x60   # uint32
STATE_COND          = 0x64   # pthread_cond_t (~40 bytes)
STATE_FEAT_W0       = 0x6c   # uint32  virtio feature word 0
STATE_FEAT_W1       = 0x70   # uint32  virtio feature word 1
STATE_NEG_FEAT_W0   = 0x7c   # uint32  negotiated features 0
STATE_NEG_FEAT_W1   = 0x80   # uint32  negotiated features 1
STATE_NUM_THREADS   = 0x8c   # uint32
STATE_THREAD_MASK   = 0x90   # uint32  (bitmask, bit per idle thread)
STATE_VMID          = 0x94   # uint32
STATE_SIZE_BYTES    = 0x100  # generous allocation

# vioblk_state flags (at STATE_FLAGS)
VIOBLK_F_READONLY   = 0x01   # ctrl 0x11 sets this
VIOBLK_F_RO_CFG     = 0x02   # '<' prefix in hostdev
VIOBLK_F_ACTIVE     = 0x08   # virtio device activated
VIOBLK_F_SHUTDOWN   = 0x10   # teardown in progress
VIOBLK_F_DELAY      = 0x20   # delay retry on open
VIOBLK_F_ERROR      = 0x40   # open/activate failed
VIOBLK_F_DIO        = 0x80   # Direct I/O enabled
VIOBLK_F_ICE        = 0x100  # Inline Crypto Engine

# qvm_state_block (same as shmem)
VOPND_LOCATION      = 0x00   # uint64  GPA
VOPND_LENGTH        = 0x08   # uint32  access size
VOPND_TYPE          = 0x0c   # uint16  (0=MMIO, 5=PCI cfg)
VOPND_SIZE          = 0x10

# vio_write / vio_read return status
VRS_NORMAL          = 0x00000
VRS_ACTIVATE        = 0x10000
VRS_RESET           = 0x30000
VRS_CONTINUE        = 0x40000
VRS_READ_CONFIG     = 0x50000
VRS_BUS_ERROR       = 0x60000
VRS_ERRNO           = 0x70000
VRS_STATUS_MASK     = 0xf0000
VRS_VALUE_MASK      = 0xfff0ffff

# virtio_blk_req
VIRTIO_BLK_T_IN    = 0   # read
VIRTIO_BLK_T_OUT   = 1   # write
VIRTIO_BLK_T_FLUSH = 4   # flush

MMIO_BASE_GPA      = 0x100000000   # arbitrary guest PA


def pack_vdev(state_ptr: int, gsp_ptr: int = 0xdeadbeef00,
              mmio_base: int = MMIO_BASE_GPA) -> bytes:
    """Build a vdev_t blob."""
    buf = bytearray(VDEV_SIZE)
    struct.pack_into("<Q", buf, VDEV_V_DEVICE,    state_ptr)
    struct.pack_into("<Q", buf, VDEV_V_GSP,       gsp_ptr)
    struct.pack_into("<Q", buf, VDEV_V_BLOCK_LOC, mmio_base)
    struct.pack_into("<I", buf, VDEV_V_BLOCK_LEN, 0x1000)
    struct.pack_into("<H", buf, VDEV_V_BLOCK_TYPE, 0)  # MMIO
    return bytes(buf)


def pack_vioblk_state(fd: int = 3, capacity: int = 0x100000,
                      flags: int = VIOBLK_F_ACTIVE | VIOBLK_F_DIO,
                      num_threads: int = 1, hostdev_ptr: int = 0) -> bytes:
    """Build a vioblk_state blob with typical runtime values."""
    buf = bytearray(STATE_SIZE_BYTES)
    struct.pack_into("<i", buf, STATE_FD,          fd)
    struct.pack_into("<i", buf, STATE_DELAY,       0)
    struct.pack_into("<Q", buf, STATE_HOSTDEV,     hostdev_ptr)
    struct.pack_into("<Q", buf, STATE_CAPACITY,    capacity)
    struct.pack_into("<I", buf, STATE_BLOCK_SIZE,  0x200)  # 512
    struct.pack_into("<I", buf, STATE_FLAGS,       flags)
    struct.pack_into("<I", buf, STATE_GENERATION,  0)
    struct.pack_into("<I", buf, STATE_NUM_THREADS, num_threads)
    struct.pack_into("<I", buf, STATE_THREAD_MASK, 0)
    # Feature words: capacity (bit 1), seg_max, blk_size (bit 6)
    struct.pack_into("<I", buf, STATE_FEAT_W0,     0x00000044)
    struct.pack_into("<I", buf, STATE_NEG_FEAT_W0, 0x00000044)
    return bytes(buf)


def pack_vopnd(location: int, length: int = 4, typ: int = 0) -> bytes:
    """Build a qvm_state_block."""
    buf = bytearray(VOPND_SIZE)
    struct.pack_into("<Q", buf, VOPND_LOCATION, location)
    struct.pack_into("<I", buf, VOPND_LENGTH,   length)
    struct.pack_into("<H", buf, VOPND_TYPE,     typ)
    return bytes(buf)
