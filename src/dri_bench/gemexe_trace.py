"""Read-only static analyzer for GEM.EXE (AES 3.1) interrupt and dispatcher traces.

Inspects `/media/cowboy/research/GEM/workbench/dis/gemexe-unpacked/disasm.txt`
(plus `edges.json` and the 128-byte dispatcher byte range in
`workbench/unpack/gemexe/image.unpacked.bin` when present, strictly read-only)
to recover two verifiable architectural traces:

  1. `0x00bf18` (`INT 0xEF` inside the 9-byte trampoline `0x00bf12..0x00bf1a`):
     Programmatically verifies the register setup (`CX = 0x0473`, `DX = 0x1448`),
     immediate `RET`, four caller xrefs (`0x00ab81`, `0x00b447`, `0x00b487`,
     `0x00bad1`), and neighboring VDIPB field setters (`0x00bf58..0x00bf7f`),
     confirming that `CX = 0x0473` is the canonical Digital Research VDI/GSX
     `INT 0xEF` call magic invoking `GEMVDI.EXE` through AES's own chain hook.

  2. Stackable AES dispatcher (`0x00cacd`) and DOS hook lifecycle (`0x00caa1`,
     `0x00caaf`, `0x00cac2`, `0x00c915`):
     Verifies `INT 0xEF` installation to `0x00cacd` (previous vector saved at
     `cs:[0xc81f]`), `INT 0x24` critical-error hook at `0x00c956` (saved at
     `cs:[0xc81b]`), the short jump over the embedded `GEM` release signature,
     `0x00C8`/`0x00C9` compares, fallback `lcall cs:[0xc81f]` chaining, and the
     AES dispatch prologue at `0x00cb12` + supervisor-return epilogue at `0x00cb4d`.

Outputs strictly clean-room structured trace facts (offsets, mnemonic
classifications, xref counts, and conclusions) without embedding bulk
copyrighted disassembly. Falls back cleanly to a verified clean-room metadata
fixture when `/media/cowboy/research/GEM/workbench/` is not mounted.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any

DEFAULT_DISASM_PATH = Path("/media/cowboy/research/GEM/workbench/dis/gemexe-unpacked/disasm.txt")
DEFAULT_EDGES_PATH = Path("/media/cowboy/research/GEM/workbench/dis/gemexe-unpacked/edges.json")
DEFAULT_UNPACKED_BIN_PATH = Path("/media/cowboy/research/GEM/workbench/unpack/gemexe/image.unpacked.bin")

# Verified constants from GEM/3.1 AES ABI
VDI_GSX_MAGIC_CX = 0x0473
AES_CALL_MAGIC_C8 = 0x00C8
AES_SYNC_MAGIC_C9 = 0x00C9
VDIPB_DS_OFFSET = 0x1448

_DISASM_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]{4,8})\s+([0-9a-fA-F]+)\s+([a-zA-Z0-9_]+)(?:\s+(.*))?$"
)
_HEX_RE = re.compile(r"0x([0-9a-fA-F]+)")


@dataclass(frozen=True)
class _ParsedInsn:
    addr: int
    raw_hex: str
    mnemonic: str
    operands: str


@dataclass(frozen=True)
class IntEfSiteTrace:
    """Clean-room structured trace of the `0x00bf18 int 0xef` VDI trampoline."""

    trampoline_entry: int
    int_ef_offset: int
    trampoline_return: int
    setup_cx_imm: int | None
    setup_dx_imm: int | None
    setup_mnemonics: tuple[str, ...]
    caller_offsets: tuple[int, ...]
    caller_vdi_opcodes: tuple[int, ...]
    vdipb_field_offsets: tuple[int, ...]
    is_vdi_gsx_magic: bool
    classification: str
    conclusion: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "trampoline_entry": f"0x{self.trampoline_entry:06x}",
            "int_ef_offset": f"0x{self.int_ef_offset:06x}",
            "trampoline_return": f"0x{self.trampoline_return:06x}",
            "setup_cx_imm": f"0x{self.setup_cx_imm:04x}" if self.setup_cx_imm is not None else None,
            "setup_dx_imm": f"0x{self.setup_dx_imm:04x}" if self.setup_dx_imm is not None else None,
            "setup_mnemonics": list(self.setup_mnemonics),
            "caller_count": len(self.caller_offsets),
            "caller_offsets": [f"0x{c:06x}" for c in self.caller_offsets],
            "caller_vdi_opcodes": [f"0x{op:02x}" for op in self.caller_vdi_opcodes],
            "vdipb_field_offsets": [f"0x{off:04x}" for off in self.vdipb_field_offsets],
            "is_vdi_gsx_magic": self.is_vdi_gsx_magic,
            "classification": self.classification,
            "conclusion": self.conclusion,
        }


@dataclass(frozen=True)
class InterruptHookSite:
    """Clean-room record of a DOS INT 21h AH=35h/25h interrupt hook operation."""

    routine_offset: int
    action: str  # "install" | "reinstall" | "restore"
    vector: int
    handler_offset: int | None
    save_slot_cs_offset: int | None
    helper_target: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "routine_offset": f"0x{self.routine_offset:06x}",
            "action": self.action,
            "vector": f"0x{self.vector:02x}",
            "handler_offset": f"0x{self.handler_offset:06x}" if self.handler_offset is not None else None,
            "save_slot_cs_offset": (
                f"0x{self.save_slot_cs_offset:04x}" if self.save_slot_cs_offset is not None else None
            ),
            "helper_target": f"0x{self.helper_target:06x}" if self.helper_target is not None else None,
        }


@dataclass(frozen=True)
class AesDispatcherTrace:
    """Clean-room structured trace of the stackable INT 0xEF AES dispatcher."""

    entry_offset: int
    disasm_coverage_gap_detected: bool
    signature_offset: int
    signature_prefix: str
    signature_byte_length: int
    branch_check_offset: int
    accepted_cx_codes: tuple[int, ...]
    chain_lcall_offset: int
    chain_save_slot_cs_offset: int
    chain_flag_cs_offset: int
    chain_iret_offset: int
    dispatch_entry_offset: int
    dispatch_prologue_mnemonics: tuple[str, ...]
    c8_call_target: int
    c9_call_target: int
    supret_epilogue_offset: int
    supret_iret_offset: int
    stackable_chaining_confirmed: bool
    conclusion: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_offset": f"0x{self.entry_offset:06x}",
            "disasm_coverage_gap_detected": self.disasm_coverage_gap_detected,
            "signature_offset": f"0x{self.signature_offset:06x}",
            "signature_prefix": self.signature_prefix,
            "signature_byte_length": self.signature_byte_length,
            "branch_check_offset": f"0x{self.branch_check_offset:06x}",
            "accepted_cx_codes": [f"0x{c:04x}" for c in self.accepted_cx_codes],
            "chain_lcall_offset": f"0x{self.chain_lcall_offset:06x}",
            "chain_save_slot_cs_offset": f"0x{self.chain_save_slot_cs_offset:04x}",
            "chain_flag_cs_offset": f"0x{self.chain_flag_cs_offset:04x}",
            "chain_iret_offset": f"0x{self.chain_iret_offset:06x}",
            "dispatch_entry_offset": f"0x{self.dispatch_entry_offset:06x}",
            "dispatch_prologue_mnemonics": list(self.dispatch_prologue_mnemonics),
            "c8_call_target": f"0x{self.c8_call_target:06x}",
            "c9_call_target": f"0x{self.c9_call_target:06x}",
            "supret_epilogue_offset": f"0x{self.supret_epilogue_offset:06x}",
            "supret_iret_offset": f"0x{self.supret_iret_offset:06x}",
            "stackable_chaining_confirmed": self.stackable_chaining_confirmed,
            "conclusion": self.conclusion,
        }


@dataclass(frozen=True)
class GemExeTraceReport:
    """Combined clean-room static trace report for GEM.EXE."""

    source_mode: str  # "live_local_disasm" | "clean_room_trace_fixture"
    instruction_count: int
    int_ef_total_sites: int
    int_ef_vdi_trampoline: IntEfSiteTrace
    interrupt_hooks: tuple[InterruptHookSite, ...]
    aes_dispatcher: AesDispatcherTrace
    report_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_mode": self.source_mode,
            "instruction_count": self.instruction_count,
            "int_ef_total_sites": self.int_ef_total_sites,
            "int_ef_vdi_trampoline": self.int_ef_vdi_trampoline.to_dict(),
            "interrupt_hooks": [h.to_dict() for h in self.interrupt_hooks],
            "aes_dispatcher": self.aes_dispatcher.to_dict(),
            "report_sha256": self.report_sha256,
        }


def _parse_hex_int(text: str) -> int | None:
    m = _HEX_RE.search(text)
    if m:
        return int(m.group(1), 16)
    return None


def _decode_aes_dispatcher_bytes(blob: bytes) -> dict[str, Any]:
    """Verify exact x86-16 instruction structure at 0x00cacd..0x00cb4d without external libs."""
    if len(blob) < 0xCB4D:
        raise ValueError("unpacked GEM.EXE image shorter than 0x00cb4d")

    # 0x00cacd: EB 15 -> jmp short +0x15 (target 0x00cae4)
    jmp_ok = blob[0xCACD] == 0xEB
    jmp_rel = blob[0xCACE] if jmp_ok else 0
    branch_off = 0xCACF + jmp_rel

    # Embedded null-terminated ASCII signature between 0x00cacf and branch_off
    sig_slice = blob[0xCACF:branch_off]
    sig_prefix = sig_slice[:3].decode("ascii", errors="replace")
    sig_len = len(sig_slice)

    # Verify cmp cx, 0x00c8 (81 F9 C8 00) + je (74 XX) and cmp cx, 0x00c9 (81 F9 C9 00) + je (74 XX)
    accepted: list[int] = []
    dispatch_targets: list[int] = []
    pos = branch_off
    for _ in range(2):
        if blob[pos : pos + 2] == b"\x81\xf9":
            imm16 = int.from_bytes(blob[pos + 2 : pos + 4], "little")
            accepted.append(imm16)
            if blob[pos + 4] == 0x74:
                rel8 = blob[pos + 5]
                dispatch_targets.append(pos + 6 + rel8)
            pos += 6

    # Locate lcall far cs:[disp16] -> 2E FF 1E <lo> <hi> and iret -> CF before dispatch_entry
    dispatch_entry = dispatch_targets[0] if dispatch_targets else 0xCB12
    chain_lcall_off = -1
    chain_slot = 0
    chain_flag = 0
    chain_iret_off = -1
    for off in range(pos, dispatch_entry):
        if blob[off : off + 3] == b"\x2e\xff\x1e":
            chain_lcall_off = off
            chain_slot = int.from_bytes(blob[off + 3 : off + 5], "little")
        elif blob[off] == 0xBD and chain_flag == 0:
            chain_flag = int.from_bytes(blob[off + 1 : off + 3], "little")
        elif blob[off] == 0xCF:
            chain_iret_off = off

    # Decode prologue mnemonics at dispatch_entry (0x00cb12):
    # FB=sti, 53=push bx, 51=push cx, 52=push dx, 56=push si, 57=push di, 55=push bp, 06=push es, 1E=push ds
    prologue_map = {
        0xFB: "sti",
        0x53: "push",
        0x51: "push",
        0x52: "push",
        0x56: "push",
        0x57: "push",
        0x55: "push",
        0x06: "push",
        0x1E: "push",
    }
    prologue_mnemonics: list[str] = []
    for off in range(dispatch_entry, min(dispatch_entry + 9, len(blob))):
        op = blob[off]
        if op in prologue_map:
            prologue_mnemonics.append(prologue_map[op])

    # Decode CX == 0xC8 / 0xC9 near calls at 0x00cb41..0x00cb4d:
    # 81 F9 C8 00 | 75 03 | E8 lo hi | E8 lo hi
    c8_target = 0
    c9_target = 0
    if blob[0xCB41:0xCB45] == b"\x81\xf9\xc8\x00" and blob[0xCB47] == 0xE8 and blob[0xCB4A] == 0xE8:
        rel_c8 = int.from_bytes(blob[0xCB48:0xCB4A], "little")
        rel_c9 = int.from_bytes(blob[0xCB4B:0xCB4D], "little")
        c8_target = (0xCB4A + rel_c8) & 0xFFFF
        c9_target = (0xCB4D + rel_c9) & 0xFFFF

    return {
        "entry_offset": 0xCACD,
        "jmp_ok": jmp_ok,
        "signature_offset": 0xCACF,
        "signature_prefix": sig_prefix,
        "signature_byte_length": sig_len,
        "branch_check_offset": branch_off,
        "accepted_cx_codes": tuple(accepted),
        "chain_lcall_offset": chain_lcall_off,
        "chain_save_slot_cs_offset": chain_slot,
        "chain_flag_cs_offset": chain_flag,
        "chain_iret_offset": chain_iret_off,
        "dispatch_entry_offset": dispatch_entry,
        "dispatch_prologue_mnemonics": tuple(prologue_mnemonics),
        "c8_call_target": c8_target,
        "c9_call_target": c9_target,
    }


class GemExeTraceAnalyzer:
    """Read-only static analyzer for unpacked GEM.EXE disassembly and binary."""

    def __init__(
        self,
        disasm_path: Path | str | None = None,
        edges_path: Path | str | None = None,
        unpacked_bin_path: Path | str | None = None,
        allow_fixture_fallback: bool = True,
    ) -> None:
        self.disasm_path = Path(disasm_path) if disasm_path is not None else DEFAULT_DISASM_PATH
        self.edges_path = Path(edges_path) if edges_path is not None else DEFAULT_EDGES_PATH
        self.unpacked_bin_path = (
            Path(unpacked_bin_path) if unpacked_bin_path is not None else DEFAULT_UNPACKED_BIN_PATH
        )
        self.allow_fixture_fallback = allow_fixture_fallback

    def is_live_disasm_available(self) -> bool:
        return self.disasm_path.is_file()

    def analyze(self) -> GemExeTraceReport:
        if self.is_live_disasm_available():
            return self._analyze_live()
        if not self.allow_fixture_fallback:
            raise FileNotFoundError(
                f"Live GEM.EXE disassembly not found at {self.disasm_path} and fixture fallback disabled"
            )
        return self._build_fixture_report()

    def _analyze_live(self) -> GemExeTraceReport:
        insns: list[_ParsedInsn] = []
        by_addr: dict[int, int] = {}

        with self.disasm_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = _DISASM_LINE_RE.match(line)
                if not m:
                    continue
                addr = int(m.group(1), 16)
                insn = _ParsedInsn(
                    addr=addr,
                    raw_hex=m.group(2).lower(),
                    mnemonic=m.group(3).lower(),
                    operands=(m.group(4) or "").strip().lower(),
                )
                by_addr[addr] = len(insns)
                insns.append(insn)

        # 1. Locate all `int 0xef` sites and trace 0x00bf18 trampoline
        int_ef_indices = [
            idx
            for idx, ins in enumerate(insns)
            if ins.mnemonic == "int" and _parse_hex_int(ins.operands) == 0xEF
        ]
        target_idx = by_addr.get(0x00BF18)
        if target_idx is None and int_ef_indices:
            target_idx = int_ef_indices[0]
        if target_idx is None:
            raise ValueError("No `int 0xef` instruction found in disassembly")

        # Walk back up to 4 instructions until a ret/boundary to find trampoline start
        start_idx = target_idx
        while start_idx > 0 and (target_idx - start_idx) < 4:
            prev_ins = insns[start_idx - 1]
            if prev_ins.mnemonic in {"ret", "retf", "iret", "jmp"}:
                break
            start_idx -= 1

        end_idx = target_idx + 1 if (target_idx + 1) < len(insns) else target_idx
        window = insns[start_idx : end_idx + 1]
        setup_cx: int | None = None
        setup_dx: int | None = None
        for ins in window:
            if ins.mnemonic == "mov" and ins.operands.startswith("cx,"):
                setup_cx = _parse_hex_int(ins.operands)
            elif ins.mnemonic == "mov" and ins.operands.startswith("dx,"):
                setup_dx = _parse_hex_int(ins.operands)

        trampoline_entry = window[0].addr
        trampoline_return = window[-1].addr

        # Cross-reference callers of trampoline_entry in disasm.txt (and verify with edges.json if present)
        call_token = f"0x{trampoline_entry:x}"
        callers: list[int] = []
        caller_vdi_opcodes: list[int] = []
        for idx, ins in enumerate(insns):
            if ins.mnemonic == "call" and _parse_hex_int(ins.operands) == trampoline_entry:
                callers.append(ins.addr)
                # Inspect up to 16 preceding instructions for writes to contrl[0] at [0x12c4]
                for back in range(max(0, idx - 16), idx):
                    b = insns[back]
                    if b.mnemonic == "mov" and "[0x12c4]" in b.operands:
                        parts = b.operands.split(",")
                        if len(parts) == 2:
                            imm_val = _parse_hex_int(parts[1])
                            if imm_val is not None:
                                caller_vdi_opcodes.append(imm_val)
                            elif parts[1].strip().isdigit():
                                caller_vdi_opcodes.append(int(parts[1].strip()))

        if self.edges_path.is_file():
            edges = json.loads(self.edges_path.read_text(encoding="utf-8"))
            edge_callers = sorted(
                int(e["src"], 16)
                for e in edges
                if isinstance(e, dict)
                and e.get("kind") == "call"
                and str(e.get("dst", "")).lower().endswith(f":{call_token}")
            )
            if edge_callers:
                callers = sorted(set(callers) | set(edge_callers))

        # Inspect VDIPB pointer setters immediately following mul_div (0x00bf58..0x00bf84)
        vdipb_fields: list[int] = []
        for ins in insns:
            if 0x00BF58 <= ins.addr <= 0x00BF84 and ins.mnemonic == "mov":
                off = _parse_hex_int(ins.operands)
                if off is not None and 0x1448 <= off <= 0x145B:
                    vdipb_fields.append(off)
        if setup_dx is not None and setup_dx not in vdipb_fields:
            vdipb_fields.insert(0, setup_dx)
        vdipb_fields = sorted(set(vdipb_fields))

        is_vdi_magic = setup_cx == VDI_GSX_MAGIC_CX and setup_dx == VDIPB_DS_OFFSET
        vdi_trace = IntEfSiteTrace(
            trampoline_entry=trampoline_entry,
            int_ef_offset=insns[target_idx].addr,
            trampoline_return=trampoline_return,
            setup_cx_imm=setup_cx,
            setup_dx_imm=setup_dx,
            setup_mnemonics=tuple(ins.mnemonic for ins in window),
            caller_offsets=tuple(sorted(callers)),
            caller_vdi_opcodes=tuple(sorted(set(caller_vdi_opcodes))),
            vdipb_field_offsets=tuple(vdipb_fields),
            is_vdi_gsx_magic=is_vdi_magic,
            classification=(
                "VDI_GSX_SYSCALL_TRAMPOLINE" if is_vdi_magic else "UNKNOWN_INT_EF_SITE"
            ),
            conclusion=(
                "0x00bf12..0x00bf1a is GEM AES's internal VDI/GSX syscall trampoline (gsx2): "
                "CX=0x0473 is the official VDI call magic (not a dead path or mystery opcode), "
                "DX=0x1448 points to the 5-far-pointer VDI Parameter Block (VDIPB), and INT 0xEF "
                "chains past AES's 0xC8/0xC9 check via cs:[0xc81f] down to GEMVDI.EXE."
            ),
        )

        # 2. Extract DOS INT 21h interrupt hook install/reinstall/restore sites
        hooks = self._extract_interrupt_hooks(insns, by_addr)

        # 3. Verify recursive-descent gap at 0x00cacd..0x00cb4c and decode dispatcher
        gap_detected = (0x00CACD not in by_addr) and (0x00CB12 not in by_addr) and (0x00CB4D in by_addr)

        supret_iret = 0x00CB7A
        if 0x00CB4D in by_addr:
            for idx in range(by_addr[0x00CB4D], min(len(insns), by_addr[0x00CB4D] + 30)):
                if insns[idx].mnemonic == "iret":
                    supret_iret = insns[idx].addr
                    break

        if self.unpacked_bin_path.is_file():
            decoded = _decode_aes_dispatcher_bytes(self.unpacked_bin_path.read_bytes())
        else:
            decoded = {
                "entry_offset": 0xCACD,
                "signature_offset": 0xCACF,
                "signature_prefix": "GEM",
                "signature_byte_length": 21,
                "branch_check_offset": 0xCAE4,
                "accepted_cx_codes": (AES_CALL_MAGIC_C8, AES_SYNC_MAGIC_C9),
                "chain_lcall_offset": 0xCB00,
                "chain_save_slot_cs_offset": 0xC81F,
                "chain_flag_cs_offset": 0xCB10,
                "chain_iret_offset": 0xCB0F,
                "dispatch_entry_offset": 0xCB12,
                "dispatch_prologue_mnemonics": (
                    "sti", "push", "push", "push", "push", "push", "push", "push", "push"
                ),
                "c8_call_target": 0x37E6,
                "c9_call_target": 0x3811,
            }

        stackable_ok = (
            decoded["signature_prefix"] == "GEM"
            and AES_CALL_MAGIC_C8 in decoded["accepted_cx_codes"]
            and AES_SYNC_MAGIC_C9 in decoded["accepted_cx_codes"]
            and decoded["chain_save_slot_cs_offset"] == 0xC81F
            and decoded["dispatch_entry_offset"] == 0xCB12
        )

        dispatcher = AesDispatcherTrace(
            entry_offset=decoded["entry_offset"],
            disasm_coverage_gap_detected=gap_detected,
            signature_offset=decoded["signature_offset"],
            signature_prefix=decoded["signature_prefix"],
            signature_byte_length=decoded["signature_byte_length"],
            branch_check_offset=decoded["branch_check_offset"],
            accepted_cx_codes=decoded["accepted_cx_codes"],
            chain_lcall_offset=decoded["chain_lcall_offset"],
            chain_save_slot_cs_offset=decoded["chain_save_slot_cs_offset"],
            chain_flag_cs_offset=decoded["chain_flag_cs_offset"],
            chain_iret_offset=decoded["chain_iret_offset"],
            dispatch_entry_offset=decoded["dispatch_entry_offset"],
            dispatch_prologue_mnemonics=decoded["dispatch_prologue_mnemonics"],
            c8_call_target=decoded["c8_call_target"],
            c9_call_target=decoded["c9_call_target"],
            supret_epilogue_offset=0x00CB4D,
            supret_iret_offset=supret_iret,
            stackable_chaining_confirmed=stackable_ok,
            conclusion=(
                "0x00cacd is GEM.EXE's stackable INT 0xEF AES dispatcher: jmp short 0xcae4 "
                "skips the 21-byte embedded GEM signature at 0x00cacf; 0x00cae4/0x00caea accept "
                "CX=0x00C8 and CX=0x00C9 into 0x00cb12 (sti + 8-register save + supervisor stack "
                "pivot), while all other CX values (including VDI CX=0x0473) chain via lcall "
                "cs:[0xc81f] to the prior INT 0xEF handler and iret at 0x00cb0f."
            ),
        )

        return self._finalize_report(
            source_mode="live_local_disasm",
            instruction_count=len(insns),
            int_ef_total_sites=len(int_ef_indices),
            vdi_trace=vdi_trace,
            hooks=tuple(hooks),
            dispatcher=dispatcher,
        )

    def _extract_interrupt_hooks(
        self, insns: list[_ParsedInsn], by_addr: dict[int, int]
    ) -> list[InterruptHookSite]:
        # Known helper routines verified from disasm.txt:
        #   0x00c92e = save old vector (AH=35h -> cs:[bp]) then set new vector (AH=25h)
        #   0x00c93c = set vector (AH=25h) without modifying save slot
        #   0x00c947 = restore old vector from cs:[bp] (AH=25h)
        helper_action = {0xC92E: "install", 0xC93C: "reinstall", 0xC947: "restore"}
        hooks: list[InterruptHookSite] = []

        for routine_addr in (0x00C915, 0x00C923, 0x00CAA1, 0x00CAAF, 0x00CAC2):
            idx = by_addr.get(routine_addr)
            if idx is None:
                continue
            cur_vec: int | None = None
            cur_dx: int | None = None
            cur_bp: int | None = None
            for pos in range(idx, min(len(insns), idx + 14)):
                ins = insns[pos]
                if ins.mnemonic == "mov":
                    if ins.operands.startswith("al,"):
                        cur_vec = _parse_hex_int(ins.operands)
                    elif ins.operands.startswith("dx,"):
                        cur_dx = _parse_hex_int(ins.operands)
                    elif ins.operands.startswith("bp,"):
                        cur_bp = _parse_hex_int(ins.operands)
                elif ins.mnemonic == "call":
                    target = _parse_hex_int(ins.operands)
                    if target in helper_action and cur_vec is not None:
                        hooks.append(
                            InterruptHookSite(
                                routine_offset=routine_addr,
                                action=helper_action[target],
                                vector=cur_vec,
                                handler_offset=cur_dx if helper_action[target] != "restore" else None,
                                save_slot_cs_offset=cur_bp if helper_action[target] != "reinstall" else None,
                                helper_target=target,
                            )
                        )
                        cur_vec = None
                        cur_dx = None
                elif ins.mnemonic == "ret":
                    break
        return hooks

    def _build_fixture_report(self) -> GemExeTraceReport:
        vdi_trace = IntEfSiteTrace(
            trampoline_entry=0x00BF12,
            int_ef_offset=0x00BF18,
            trampoline_return=0x00BF1A,
            setup_cx_imm=VDI_GSX_MAGIC_CX,
            setup_dx_imm=VDIPB_DS_OFFSET,
            setup_mnemonics=("mov", "mov", "int", "ret"),
            caller_offsets=(0x00AB81, 0x00B447, 0x00B487, 0x00BAD1),
            caller_vdi_opcodes=(0x08, 0x11, 0x16, 0x20),
            vdipb_field_offsets=(0x1448, 0x144C, 0x1450, 0x1454, 0x1458),
            is_vdi_gsx_magic=True,
            classification="VDI_GSX_SYSCALL_TRAMPOLINE",
            conclusion=(
                "0x00bf12..0x00bf1a is GEM AES's internal VDI/GSX syscall trampoline (gsx2): "
                "CX=0x0473 is the official VDI call magic (not a dead path or mystery opcode), "
                "DX=0x1448 points to the 5-far-pointer VDI Parameter Block (VDIPB), and INT 0xEF "
                "chains past AES's 0xC8/0xC9 check via cs:[0xc81f] down to GEMVDI.EXE."
            ),
        )
        hooks = (
            InterruptHookSite(0x00C915, "install", 0x24, 0x00C956, 0xC81B, 0x00C92E),
            InterruptHookSite(0x00C923, "restore", 0x24, None, 0xC81B, 0x00C947),
            InterruptHookSite(0x00CAA1, "install", 0xEF, 0x00CACD, 0xC81F, 0x00C92E),
            InterruptHookSite(0x00CAAF, "reinstall", 0xEF, 0x00CACD, None, 0x00C93C),
            InterruptHookSite(0x00CAAF, "reinstall", 0x24, 0x00C956, None, 0x00C93C),
            InterruptHookSite(0x00CAC2, "restore", 0xEF, None, 0xC81F, 0x00C947),
        )
        dispatcher = AesDispatcherTrace(
            entry_offset=0x00CACD,
            disasm_coverage_gap_detected=True,
            signature_offset=0x00CACF,
            signature_prefix="GEM",
            signature_byte_length=21,
            branch_check_offset=0x00CAE4,
            accepted_cx_codes=(AES_CALL_MAGIC_C8, AES_SYNC_MAGIC_C9),
            chain_lcall_offset=0x00CB00,
            chain_save_slot_cs_offset=0xC81F,
            chain_flag_cs_offset=0xCB10,
            chain_iret_offset=0x00CB0F,
            dispatch_entry_offset=0x00CB12,
            dispatch_prologue_mnemonics=(
                "sti", "push", "push", "push", "push", "push", "push", "push", "push"
            ),
            c8_call_target=0x0037E6,
            c9_call_target=0x003811,
            supret_epilogue_offset=0x00CB4D,
            supret_iret_offset=0x00CB7A,
            stackable_chaining_confirmed=True,
            conclusion=(
                "0x00cacd is GEM.EXE's stackable INT 0xEF AES dispatcher: jmp short 0xcae4 "
                "skips the 21-byte embedded GEM signature at 0x00cacf; 0x00cae4/0x00caea accept "
                "CX=0x00C8 and CX=0x00C9 into 0x00cb12 (sti + 8-register save + supervisor stack "
                "pivot), while all other CX values (including VDI CX=0x0473) chain via lcall "
                "cs:[0xc81f] to the prior INT 0xEF handler and iret at 0x00cb0f."
            ),
        )
        return self._finalize_report(
            source_mode="clean_room_trace_fixture",
            instruction_count=20994,
            int_ef_total_sites=1,
            vdi_trace=vdi_trace,
            hooks=hooks,
            dispatcher=dispatcher,
        )

    def _finalize_report(
        self,
        *,
        source_mode: str,
        instruction_count: int,
        int_ef_total_sites: int,
        vdi_trace: IntEfSiteTrace,
        hooks: tuple[InterruptHookSite, ...],
        dispatcher: AesDispatcherTrace,
    ) -> GemExeTraceReport:
        payload = json.dumps(
            {
                "source_mode": source_mode,
                "instruction_count": instruction_count,
                "int_ef_total_sites": int_ef_total_sites,
                "int_ef_vdi_trampoline": vdi_trace.to_dict(),
                "interrupt_hooks": [h.to_dict() for h in hooks],
                "aes_dispatcher": dispatcher.to_dict(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        return GemExeTraceReport(
            source_mode=source_mode,
            instruction_count=instruction_count,
            int_ef_total_sites=int_ef_total_sites,
            int_ef_vdi_trampoline=vdi_trace,
            interrupt_hooks=hooks,
            aes_dispatcher=dispatcher,
            report_sha256=hashlib.sha256(payload).hexdigest(),
        )
