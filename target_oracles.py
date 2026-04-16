"""
target_oracles.py - Target-specific oracle implementations.
"""

from __future__ import annotations

import struct

from oracle_common import raise_oracle


class ShmemBug1Oracle:
    name = "shmem_bug1_aslr_leak"

    def check(self, harness) -> None:
        shm = harness._last_mmap[0]
        if not shm:
            return
        try:
            raw = bytes(harness.mu.mem_read(shm, 0x200))
        except Exception:
            return
        for off in range(0, len(raw) - 7, 8):
            val = struct.unpack_from("<Q", raw, off)[0]
            if harness.is_heap_pointer(val):
                raise_oracle(
                    "oracle",
                    "BUG-1 ASLR leak",
                    f"heap ptr=0x{val:016x} written to guest-readable shmem @ 0x{shm:x}+0x{off:x}",
                )


class VioblkIntegrityOracle:
    name = "vioblk_integrity"

    def check(self, harness) -> None:
        vdev_device = struct.unpack("<Q", bytes(
            harness.mu.mem_read(harness.vdev_addr + harness.VDEV_V_DEVICE, 8)
        ))[0]
        if vdev_device != harness.state_addr:
            raise_oracle(
                "oracle",
                "vioblk state pointer corruption",
                f"vdev->v_device changed to 0x{vdev_device:x}, expected 0x{harness.state_addr:x}",
            )

        queue_ptr = struct.unpack("<Q", bytes(
            harness.mu.mem_read(harness.state_addr + harness.STATE_QUEUE_PTR, 8)
        ))[0]
        if not harness.is_heap_pointer(queue_ptr):
            raise_oracle(
                "oracle",
                "vioblk queue pointer corruption",
                f"state->queue_ptr escaped fake heap: 0x{queue_ptr:x}",
            )


class VionetIntegrityOracle:
    name = "vionet_integrity"

    def check(self, harness) -> None:
        vdev_device = struct.unpack("<Q", bytes(
            harness.mu.mem_read(harness.vdev_addr + harness.VDEV_V_DEVICE, 8)
        ))[0]
        if vdev_device != harness.state_addr:
            raise_oracle(
                "oracle",
                "vionet state pointer corruption",
                f"vdev->v_device changed to 0x{vdev_device:x}, expected 0x{harness.state_addr:x}",
            )

        queue_ptr = struct.unpack("<Q", bytes(
            harness.mu.mem_read(harness.state_addr + harness.STATE_QUEUE_PTR, 8)
        ))[0]
        if not harness.is_heap_pointer(queue_ptr):
            raise_oracle(
                "oracle",
                "vionet queue pointer corruption",
                f"state->queue_ptr escaped fake heap: 0x{queue_ptr:x}",
            )

        peer_name = struct.unpack("<Q", bytes(
            harness.mu.mem_read(harness.state_addr + harness.STATE_PEER_NAME, 8)
        ))[0]
        if peer_name != 0 and not harness.is_heap_pointer(peer_name):
            raise_oracle(
                "oracle",
                "vionet peer-name pointer corruption",
                f"state->peer_name escaped fake heap: 0x{peer_name:x}",
            )
