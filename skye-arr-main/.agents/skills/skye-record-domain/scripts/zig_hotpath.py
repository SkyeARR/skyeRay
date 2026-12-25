"""ctypes loader for the zero-allocation Record Domain Zig C ABI."""
from __future__ import annotations

import ctypes
from pathlib import Path


class RecordHotpath:
    def __init__(self, shared_library: str | Path) -> None:
        self.lib = ctypes.CDLL(str(shared_library))
        u8p = ctypes.POINTER(ctypes.c_uint8)
        self.lib.skye_record_chain_hash.argtypes = [u8p, ctypes.c_uint64, u8p, ctypes.c_size_t, u8p]
        self.lib.skye_record_chain_hash.restype = None
        self.lib.skye_record_frame_encode.argtypes = [ctypes.c_uint64, u8p, ctypes.c_size_t, u8p, ctypes.c_size_t]
        self.lib.skye_record_frame_encode.restype = ctypes.c_size_t

    def chain_hash(self, prev_hash: bytes, tick_id: int, payload: bytes) -> bytes:
        if len(prev_hash) != 32 or not (0 <= tick_id < 2**64):
            raise ValueError("prev_hash must be 32 bytes and tick_id an unsigned 64-bit integer")
        prev_buf = (ctypes.c_uint8 * 32).from_buffer_copy(prev_hash)
        payload_buf = (ctypes.c_uint8 * max(1, len(payload))).from_buffer_copy(payload or b"\x00")
        out = (ctypes.c_uint8 * 32)()
        self.lib.skye_record_chain_hash(prev_buf, tick_id, payload_buf, len(payload), out)
        return bytes(out)

    def encode_frame(self, tick_id: int, payload: bytes, *, capacity: int | None = None) -> bytes:
        cap = capacity if capacity is not None else 12 + len(payload)
        if cap < 0:
            raise ValueError("capacity must be nonnegative")
        payload_buf = (ctypes.c_uint8 * max(1, len(payload))).from_buffer_copy(payload or b"\x00")
        out = (ctypes.c_uint8 * max(1, cap))()
        written = self.lib.skye_record_frame_encode(tick_id, payload_buf, len(payload), out, cap)
        if written == 0:
            return b""
        return bytes(out[:written])
