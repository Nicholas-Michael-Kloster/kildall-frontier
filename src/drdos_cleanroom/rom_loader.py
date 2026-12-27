"""Clean-room ROM-resident split-segment loader & bounded zero-run codec verifier.

Models two clean-room boot mechanisms inspired by ROM-executable DOS kernels:
  1. Bounded 16-bit control-word zero-run codec (msb=1 -> zero run, msb=0 ->
     literal bytes, 0x0000 -> EOF) enforcing strict output-size upper bounds
     (never exceeding declared data_cap) and rejecting truncated streams.
  2. Split-segment XIP loader separating immutable ROM code from mutable RAM
     data (anchored via an explicit segment-vector table slot) with deterministic
     ROM-vs-disk boot selection.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct

from kildall_core.halbwachs import VerificationWrapper


def encode_zero_run(raw: bytes, min_zero_run: int = 3) -> bytes:
    """Encode raw bytes using 16-bit control words (0x8000|n zeros, n literals, 0 EOF)."""
    if min_zero_run < 1:
        raise ValueError("min_zero_run must be >= 1")
    out = bytearray()
    lit = bytearray()
    n = len(raw)
    i = 0

    def flush_lit() -> None:
        if not lit:
            return
        pos = 0
        while pos < len(lit):
            chunk = lit[pos : pos + 0x7FFF]
            out.extend(struct.pack("<H", len(chunk)))
            out.extend(chunk)
            pos += len(chunk)
        lit.clear()

    while i < n:
        if raw[i] == 0:
            j = i
            while j < n and raw[j] == 0 and (j - i) < 0x7FFF:
                j += 1
            if (j - i) >= min_zero_run:
                flush_lit()
                out.extend(struct.pack("<H", 0x8000 | (j - i)))
                i = j
                continue
        lit.append(raw[i])
        i += 1

    flush_lit()
    out.extend(struct.pack("<H", 0))
    return bytes(out)


def decode_zero_run_bounded(stream: bytes, max_output_bytes: int) -> bytes:
    """Decode 16-bit zero-run stream while strictly enforcing output <= max_output_bytes."""
    if max_output_bytes < 0:
        raise ValueError("max_output_bytes must be >= 0")
    out = bytearray()
    pos = 0
    found_eof = False

    while pos + 2 <= len(stream):
        ctrl = struct.unpack_from("<H", stream, pos)[0]
        pos += 2
        if ctrl == 0:
            found_eof = True
            break
        if ctrl & 0x8000:
            run = ctrl & 0x7FFF
            if len(out) + run > max_output_bytes:
                raise OverflowError(f"Zero run ({run} B) exceeds declared cap ({max_output_bytes} B)")
            out.extend(b"\x00" * run)
        else:
            run = ctrl
            if pos + run > len(stream):
                raise ValueError(f"Truncated literal run: need {run} B, have {len(stream) - pos} B")
            if len(out) + run > max_output_bytes:
                raise OverflowError(f"Literal run ({run} B) exceeds declared cap ({max_output_bytes} B)")
            out.extend(stream[pos : pos + run])
            pos += run

    if not found_eof:
        raise ValueError("Compressed stream missing 0x0000 EOF terminator")
    return bytes(out)


@dataclass(frozen=True)
class RomImageSpec:
    code_bytes: bytes
    compressed_data: bytes
    declared_data_bytes: int
    rom_xip_segment: int = 0xE000


@dataclass(frozen=True)
class LoadedKernelState:
    boot_source: str
    code_segment: int
    code_immutable: bool
    data_segment: int
    vector_slot_seg: int
    code_sha384: str
    data_bytes: bytes
    data_sha384: str


class RomSplitLoader:
    """Clean-room split-segment XIP/RAM boot loader with bounded decompression verification."""

    def __init__(self, ram_base_seg: int = 0x0070, ram_top_seg: int = 0xA000) -> None:
        if ram_base_seg >= ram_top_seg:
            raise ValueError("ram_base_seg must be strictly less than ram_top_seg")
        self.ram_base_seg = ram_base_seg
        self.ram_top_seg = ram_top_seg
        self._tick = 0
        self.wrapper = VerificationWrapper(("I_data_cap_respected", "I_rom_code_unmodified", "I_segment_bounds"))

    def load(self, image: RomImageSpec, rom_xip: bool = True, override_boot_disk: bool = False) -> LoadedKernelState:
        """Load kernel image, unpack data under strict cap, and enforce code/data separation."""
        use_rom = rom_xip and not override_boot_disk
        code_sha_before = hashlib.sha384(image.code_bytes).hexdigest()

        try:
            unpacked = decode_zero_run_bounded(image.compressed_data, image.declared_data_bytes)
        except (OverflowError, ValueError):
            self.wrapper.check(
                self._tick,
                {"I_data_cap_respected": True, "I_rom_code_unmodified": False, "I_segment_bounds": False},
            )
            self._tick += 1
            raise

        cap_mismatch = len(unpacked) != image.declared_data_bytes
        if cap_mismatch:
            self.wrapper.check(
                self._tick,
                {"I_data_cap_respected": True, "I_rom_code_unmodified": False, "I_segment_bounds": False},
            )
            self._tick += 1
            raise ValueError(f"Unpacked size {len(unpacked)} != declared {image.declared_data_bytes}")

        code_paras = (len(image.code_bytes) + 15) // 16
        data_paras = (len(unpacked) + 15) // 16

        if use_rom:
            code_seg = image.rom_xip_segment
            data_seg = self.ram_base_seg
        else:
            code_seg = self.ram_base_seg
            data_seg = code_seg + code_paras

        seg_bad = (data_seg + data_paras) > self.ram_top_seg
        code_sha_after = hashlib.sha384(image.code_bytes).hexdigest()
        rom_mutated = code_sha_before != code_sha_after

        self.wrapper.check(
            self._tick,
            {
                "I_data_cap_respected": False,
                "I_rom_code_unmodified": rom_mutated,
                "I_segment_bounds": seg_bad,
            },
        )
        self._tick += 1
        if seg_bad:
            raise MemoryError("Relocated data segment exceeds available conventional RAM top")

        return LoadedKernelState(
            boot_source="ROM_XIP" if use_rom else "DISK_RAM",
            code_segment=code_seg,
            code_immutable=use_rom,
            data_segment=data_seg,
            vector_slot_seg=data_seg,
            code_sha384=code_sha_after,
            data_bytes=unpacked,
            data_sha384=hashlib.sha384(unpacked).hexdigest(),
        )
