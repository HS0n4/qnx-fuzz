"""
input_schema.py - Shared input schema for harnesses and corpus generators.
"""

from __future__ import annotations

from dataclasses import dataclass


ACCESS_SIZES = (1, 2, 4, 8)
CONTROL_SELECTOR = 0x20
PULSE_SELECTOR = 0x40


def decode_size_selector(size_byte: int) -> int:
    return ACCESS_SIZES[(size_byte >> 6) & 0x3]


def encode_size_selector(size: int) -> int:
    try:
        idx = ACCESS_SIZES.index(size)
    except ValueError as exc:
        raise ValueError(f"unsupported access size: {size}") from exc
    return idx << 6


@dataclass(frozen=True)
class MmioInput:
    selector: int
    offset: int
    size: int
    payload: bytes

    def encode(self) -> bytes:
        return bytes([
            self.selector & 0xff,
            self.offset & 0xff,
            (self.offset >> 8) & 0xff,
            encode_size_selector(self.size),
        ]) + self.payload

    @classmethod
    def decode(cls, data: bytes) -> "MmioInput | None":
        if len(data) < 5:
            return None
        offset = data[1] | (data[2] << 8)
        size = decode_size_selector(data[3])
        return cls(
            selector=data[0],
            offset=offset,
            size=size,
            payload=data[4:],
        )


@dataclass(frozen=True)
class ControlInput:
    ctrl: int
    arg: bytes = b""

    def encode(self) -> bytes:
        return bytes([CONTROL_SELECTOR, self.ctrl & 0xff]) + self.arg

    @classmethod
    def decode(cls, data: bytes) -> "ControlInput | None":
        if len(data) < 2 or data[0] != CONTROL_SELECTOR:
            return None
        return cls(ctrl=data[1], arg=data[2:])


@dataclass(frozen=True)
class PulseInput:
    code: int

    def encode(self) -> bytes:
        return bytes([PULSE_SELECTOR, self.code & 0xff])

    @classmethod
    def decode(cls, data: bytes) -> "PulseInput | None":
        if not data or data[0] != PULSE_SELECTOR:
            return None
        code = data[1] if len(data) > 1 else 0xDD
        if code >= 0x80:
            code -= 0x100
        return cls(code=code)


@dataclass(frozen=True)
class ShmemWriteInput:
    selector: int
    offset: int
    size: int
    payload: bytes

    def encode(self) -> bytes:
        size_field = encode_size_selector(self.size)
        body = bytes([
            self.offset & 0xff,
            (self.offset >> 8) & 0xff,
            size_field,
            0x00,
        ]) + self.payload.ljust(self.size, b"\x00")[:self.size]
        return bytes([self.selector & 0xff]) + body

    @classmethod
    def decode(cls, data: bytes) -> "ShmemWriteInput | None":
        if len(data) < 5:
            return None
        offset = data[1] | (data[2] << 8)
        size = decode_size_selector(data[3])
        return cls(
            selector=data[0],
            offset=offset,
            size=size,
            payload=data[5:5 + size],
        )
