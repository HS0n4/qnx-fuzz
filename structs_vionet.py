"""
structs_vionet.py - Memory layout for vdev-virtio-net.so fuzzing harness.

All offsets verified from disassembly of vdev-virtio-net.so.sym.

Key functions:
  vionet_vwrite    @ 0x31d0  - guest MMIO write handler
  vionet_vread     @ 0x2350  - guest MMIO read handler
  vionet_control   @ 0x2970  - control ops (init, setup, start threads, etc.)
  vionet_activate  @ 0x30c0  - activate virtio device
  vionet_tx        @ 0x2420  - TX path (worker thread)
  vionet_rx        @ 0x33b0  - RX path (worker thread)
  vionet_thread_tap@ 0x3a90  - TAP backend thread (GLOBAL export)

vionet_vwrite references:
  vdp->v_device          @ vdp+0x00  (void* -> vionet_state*)
  vdp->v_mtx             @ vdp+0x38  (pthread_mutex_t)

vionet_state layout (from disassembly of vionet_vwrite, vionet_activate,
vionet_control, vionet_rx):
  +0x08   queue_ptr*        (vio internal, ptr to virtq array)
  +0x10   neg_features      (uint32, negotiated feature bits)
  +0x20   peer_handle       (vdevpeer*, vdevpeer channel handle)
  +0x28   flags             (uint32, see VIONET_F_* below)
  +0x2c   status            (uint32, set to 0x0c on activate)
  +0x30   generation        (uint32, incremented on reset)
  +0x34   thread_flags      (uint32, parsed from arg in control)
  +0x38   peer_name_ptr     (char*, vdevpeer name from config)
  +0x40   mac[0..5]         (virtio_net_config.mac, 6 bytes)
                             default: 56 4d 51 xx xx xx ("VMQ" + random)
  +0x46   config_status     (uint16, virtio_net_config.status)
  +0x50   virtq_info[0]     (rx queue, 0x20-byte struct)
    +0x50   vdp_ptr         (vdev_t*)
    +0x58   thread_id       (uint32, pthread_t for rx thread)
    +0x5c   cond            (pthread_cond_t)
  +0x70   virtq_info[1]     (tx queue, 0x20-byte struct)
    +0x70   vdp_ptr
    +0x78   thread_id       (uint32, pthread_t for tx thread)
    +0x7c   cond            (pthread_cond_t)
  +0x90   feat_w0           (uint32, virtio feature word 0)
  +0x94   feat_w1           (uint32, feat data 0x28000)
  +0x98   feat_w2           (uint32)
  +0x9c   feat_w3           (uint32)
  +0xa0   neg_feat_w0       (uint32, negotiated feature word 0)
  +0xa4   neg_feat_w1       (uint32)
  +0xb0   wait_cond         (pthread_cond_t, ~40 bytes)
  +0xb8   mtu               (uint32, default 0x180=384)
  +0xbc   link_cfg_lo       (uint32, link status config)
  +0xbe   link_cfg_hi       (uint16, overlapping)
  +0xc0   rx_buf_size       (uint32)
  +0xc8   tap_fd            (int32, -1 = not opened; raw/original fd)
  +0xcc   dup_fd            (int32, dup'd fd for I/O; -1 = not opened)

vio_write / vio_read return status encoding (same as vioblk):
  upper nibble (& 0xf0000):
    0x00000 = VRS_NORMAL
    0x10000 = activate
    0x30000 = reset (vio_reset, bump generation)
    0x40000 = continue/kick (check bit 0x4)
    0x50000 = read config data (vread: guest_cpu_write at state+0x40+offset)
    0x60000 = bus error
    0x70000 = errno
"""

import struct

# Function offsets (raw offsets from ELF base, p_vaddr=0)
VIONET_VWRITE_OFF     = 0x31d0
VIONET_VREAD_OFF      = 0x2350
VIONET_CONTROL_OFF    = 0x2970
VIONET_ACTIVATE_OFF   = 0x30c0
VIONET_TX_OFF         = 0x2420
VIONET_RX_OFF         = 0x33b0
VIONET_THREAD_TAP_OFF = 0x3a90

# vdev_t field offsets (shared across QNX hypervisor vdevs)
VDEV_V_DEVICE       = 0x00   # void* -> vionet_state*
VDEV_V_GSP          = 0x10   # gasp*
VDEV_V_BLOCK_LOC    = 0x18   # uint64  MMIO base GPA
VDEV_V_BLOCK_LEN    = 0x20   # uint32
VDEV_V_BLOCK_TYPE   = 0x24   # uint16  (0=MMIO, 5=PCI cfg)
VDEV_V_INTR         = 0x28   # intr struct
VDEV_V_INTR_PARAM   = 0x30   # uint32  interrupt vector
VDEV_V_MTX          = 0x38   # pthread_mutex_t
VDEV_SIZE           = 0x200  # generous upper bound

# vionet_state field offsets
STATE_QUEUE_PTR     = 0x08   # void**  -> virtq array
STATE_NEG_FEATURES  = 0x10   # uint32  negotiated features
STATE_PEER_HANDLE   = 0x20   # vdevpeer*
STATE_FLAGS         = 0x28   # uint32  (bitmask, see VIONET_F_*)
STATE_STATUS        = 0x2c   # uint32  (0x0c on activate)
STATE_GENERATION    = 0x30   # uint32
STATE_THREAD_FLAGS  = 0x34   # uint32
STATE_PEER_NAME     = 0x38   # char*   (peer name string)
STATE_MAC           = 0x40   # uint8[6] (virtio_net_config.mac)
STATE_CONFIG_STATUS = 0x46   # uint16   (virtio_net_config.status)
STATE_VIRTQ0        = 0x50   # virtq_info[0] (rx), 0x20 bytes
STATE_VIRTQ0_VDP    = 0x50   # vdev_t*
STATE_VIRTQ0_TID    = 0x58   # uint32  (pthread_t)
STATE_VIRTQ0_COND   = 0x5c   # pthread_cond_t
STATE_VIRTQ1        = 0x70   # virtq_info[1] (tx), 0x20 bytes
STATE_VIRTQ1_VDP    = 0x70   # vdev_t*
STATE_VIRTQ1_TID    = 0x78   # uint32
STATE_VIRTQ1_COND   = 0x7c   # pthread_cond_t
STATE_FEAT_W0       = 0x90   # uint32  virtio feature word 0
STATE_FEAT_W1       = 0x94   # uint32
STATE_NEG_FEAT_W0   = 0xa0   # uint32  negotiated feature word 0
STATE_WAIT_COND     = 0xb0   # pthread_cond_t (~40 bytes)
STATE_MTU           = 0xb8   # uint32  (default 0x180)
STATE_LINK_CFG_LO   = 0xbc   # uint32  link status config
STATE_LINK_CFG_HI   = 0xbe   # uint16  (overlapping)
STATE_RX_BUF_SIZE   = 0xc0   # uint32
STATE_TAP_FD        = 0xc8   # int32   (-1 = not opened)
STATE_DUP_FD        = 0xcc   # int32   (dup'd fd, -1 = not opened)
STATE_SIZE_BYTES    = 0x100  # generous allocation

# vionet_state flags (at STATE_FLAGS)
VIONET_F_ACTIVATED  = 0x02   # set after vionet_activate succeeds
VIONET_F_PEER       = 0x04   # peer mode flag
VIONET_F_SIGNALED   = 0x08   # thread signal/ready
VIONET_F_MAC_SET    = 0x20   # MAC address configured
VIONET_F_VDEVPEER   = 0x40   # vdevpeer networking mode (vs TAP)
VIONET_F_SHUTDOWN   = 0x80   # teardown in progress

# qvm_state_block (same as shmem/vioblk)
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

MMIO_BASE_GPA       = 0x100000000   # arbitrary guest PA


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


def pack_vionet_state(tap_fd: int = -1, dup_fd: int = -1,
                      flags: int = 0,
                      mtu: int = 0x180,
                      peer_handle: int = 0) -> bytes:
    """Build a vionet_state blob with safe initial values.

    flags=0 means NOT activated. This keeps vionet_vwrite's VRS_RESET
    path from entering the complex teardown (close fd, cond_wait, vdevpeer).
    """
    buf = bytearray(STATE_SIZE_BYTES)
    struct.pack_into("<i", buf, STATE_TAP_FD,       tap_fd)
    struct.pack_into("<i", buf, STATE_DUP_FD,       dup_fd)
    struct.pack_into("<I", buf, STATE_FLAGS,         flags)
    struct.pack_into("<I", buf, STATE_STATUS,        0)
    struct.pack_into("<I", buf, STATE_GENERATION,    0)
    struct.pack_into("<Q", buf, STATE_PEER_HANDLE,   peer_handle)
    struct.pack_into("<I", buf, STATE_MTU,           mtu)
    # Default MAC: "VMQ\x01\x02\x03"
    buf[STATE_MAC:STATE_MAC+6] = b'\x56\x4d\x51\x01\x02\x03'
    # Feature words (from init path in vionet_control)
    struct.pack_into("<H", buf, STATE_FEAT_W0,       0x0001)
    struct.pack_into("<I", buf, STATE_FEAT_W1,       0x28000)
    struct.pack_into("<Q", buf, STATE_NEG_FEAT_W0,   0x100000020)
    return bytes(buf)


def pack_vopnd(location: int, length: int = 4, typ: int = 0) -> bytes:
    """Build a qvm_state_block."""
    buf = bytearray(VOPND_SIZE)
    struct.pack_into("<Q", buf, VOPND_LOCATION, location)
    struct.pack_into("<I", buf, VOPND_LENGTH,   length)
    struct.pack_into("<H", buf, VOPND_TYPE,     typ)
    return bytes(buf)
