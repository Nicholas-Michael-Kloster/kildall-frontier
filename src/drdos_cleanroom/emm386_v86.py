"""Clean-room 386 V86 dynamic mode monitor & LIM EMS 4.0 paging model.

Captures the verified architectural properties of dynamic real/V86 expanded memory
managers:
  - Dynamic mode switching: runs in Real Mode (CR0.PE=0, VM=0) when all 4 EMS
    page-frame slots are unmapped; transitions to V86 paging (CR0.PE=1, PG=1,
    EFLAGS.VM=1) upon first active mapping and returns to Real Mode (reset_real)
    when all windows are unmapped or a warm reboot trap fires.
  - 4-slot 64 KB EMS page frame (default 0xD0000..0xDFFFF) mapping 16 KB logical
    pages onto N physical 16 KB frames with verified slot-frame injectivity.
  - Sensitive V86 instruction interception (CLI/STI/PUSHF/POPF/INT/IRET), A20 gate
    control, and hardware debug-register (DR0 = 0xFFFF0) preemption on jmpf FFFF:0.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from kildall_core.fdr_btree import Sha384FlightDataRecorder
from kildall_core.halbwachs import VerificationWrapper, WatchingGuard

PAGE_SIZE_BYTES = 16384  # 16 KB LIM EMS page
FRAME_SLOTS = 4          # 4 x 16 KB = 64 KB EMS window
RESET_VECTOR_LINEAR = 0xFFFF0  # FFFF:0000 warm reboot linear address


class CpuExecMode(str, Enum):
    REAL_MODE = "REAL_MODE"
    V86_PAGED = "V86_PAGED"
    RING0_MONITOR = "RING0_MONITOR"
    SAFE_HALT = "SAFE_HALT"


@dataclass
class EmsHandle:
    handle_id: int
    physical_frames: list[int]


class Emm386V86Monitor:
    """Clean-room discrete model of dynamic V86 paging and LIM EMS 4.0 translation."""

    def __init__(
        self,
        total_ems_pages: int = 64,
        page_frame_seg: int = 0xD000,
        dynamic_mode_switch: bool = True,
    ) -> None:
        if total_ems_pages < FRAME_SLOTS:
            raise ValueError("total_ems_pages must be >= 4")
        if page_frame_seg < 0xA000 or page_frame_seg > 0xE000 or (page_frame_seg & 0x03FF) != 0:
            raise ValueError("page_frame_seg must be 16 KB aligned in UMA [0xA000..0xE000]")

        self.total_ems_pages = total_ems_pages
        self.page_frame_seg = page_frame_seg
        self.page_frame_base = page_frame_seg * 16
        self.dynamic_mode_switch = dynamic_mode_switch

        self._free_frames: list[int] = list(range(total_ems_pages - 1, -1, -1))
        self._handles: dict[int, EmsHandle] = {}
        self._next_handle = 1
        # 4 physical window slots -> (handle_id, logical_page, physical_frame) | None
        self._window: list[tuple[int, int, int] | None] = [None] * FRAME_SLOTS
        self._frame_storage: dict[int, bytearray] = {f: bytearray(PAGE_SIZE_BYTES) for f in range(total_ems_pages)}

        self.mode: CpuExecMode = CpuExecMode.REAL_MODE if dynamic_mode_switch else CpuExecMode.V86_PAGED
        self.cr0_pe: bool = self.mode == CpuExecMode.V86_PAGED
        self.cr0_pg: bool = self.mode == CpuExecMode.V86_PAGED
        self.eflags_vm: bool = self.mode == CpuExecMode.V86_PAGED
        self.v86_vif: bool = True
        self.a20_enabled: bool = self.cr0_pe
        self.dr0_watch_addr: int | None = RESET_VECTOR_LINEAR if self.cr0_pe else None

        self._tick = 0
        self.traps_handled: list[str] = []
        self.guard = WatchingGuard("v86_fault_guard", "NOMINAL", "RING0_SAFE_HALT")
        self.wrapper = VerificationWrapper(
            ("I_frame_conservation", "I_window_injective", "I_mode_register_consistent"),
            guard=self.guard,
        )
        self.fdr = Sha384FlightDataRecorder("fdr::emm386:")

    @property
    def active_mapped_slots(self) -> int:
        return sum(1 for s in self._window if s is not None)

    @property
    def allocated_pages(self) -> int:
        return sum(len(h.physical_frames) for h in self._handles.values())

    def _sync_mode_state(self) -> None:
        if self.guard.preempted:
            self.mode = CpuExecMode.SAFE_HALT
            self.cr0_pe = True
            self.eflags_vm = False
            return
        if self.dynamic_mode_switch and self.active_mapped_slots == 0:
            self.mode = CpuExecMode.REAL_MODE
            self.cr0_pe = False
            self.cr0_pg = False
            self.eflags_vm = False
            self.dr0_watch_addr = None
        else:
            self.mode = CpuExecMode.V86_PAGED
            self.cr0_pe = True
            self.cr0_pg = True
            self.eflags_vm = True
            self.a20_enabled = True
            self.dr0_watch_addr = RESET_VECTOR_LINEAR

    def _verify(self, event: str, payload: dict[str, object], abort_cond: bool = False, abort_reason: str = "") -> None:
        allocated = [f for h in self._handles.values() for f in h.physical_frames]
        cons_bad = (len(allocated) + len(self._free_frames) != self.total_ems_pages) or (
            len(set(allocated)) != len(allocated)
        )
        mapped_frames = [slot[2] for slot in self._window if slot is not None]
        inj_bad = len(set(mapped_frames)) != len(mapped_frames)
        reg_bad = (self.mode == CpuExecMode.V86_PAGED and not (self.cr0_pe and self.cr0_pg and self.eflags_vm)) or (
            self.mode == CpuExecMode.REAL_MODE and (self.cr0_pe or self.cr0_pg or self.eflags_vm)
        )
        self.wrapper.check(
            self._tick,
            {
                "I_frame_conservation": cons_bad,
                "I_window_injective": inj_bad,
                "I_mode_register_consistent": reg_bad,
            },
            abort_cond=abort_cond,
            abort_reason=abort_reason,
        )
        self.fdr.record(event, {"tick": self._tick, "mode": self.mode.value, **payload})
        self._tick += 1

    def allocate_handle(self, num_pages: int) -> int:
        if num_pages < 1:
            raise ValueError("num_pages must be >= 1")
        if num_pages > len(self._free_frames):
            raise MemoryError(f"Insufficient EMS frames: requested {num_pages}, free {len(self._free_frames)}")
        hid = self._next_handle
        self._next_handle += 1
        frames = [self._free_frames.pop() for _ in range(num_pages)]
        self._handles[hid] = EmsHandle(handle_id=hid, physical_frames=frames)
        self._verify("EMS_ALLOC", {"handle": hid, "pages": num_pages})
        return hid

    def map_page(self, handle_id: int, logical_page: int, physical_slot: int) -> int:
        """INT 67h AH=44h: map (handle_id, logical_page) into EMS window slot 0..3."""
        if not (0 <= physical_slot < FRAME_SLOTS):
            raise ValueError("physical_slot must be in 0..3")
        h = self._handles.get(handle_id)
        if h is None:
            raise KeyError(f"Unknown EMS handle: {handle_id}")
        if not (0 <= logical_page < len(h.physical_frames)):
            raise IndexError(f"Logical page {logical_page} out of range for handle {handle_id}")
        phys_frame = h.physical_frames[logical_page]
        # Enforce strict window injectivity: reject aliasing the same physical frame into two slots
        for idx, existing in enumerate(self._window):
            if idx != physical_slot and existing is not None and existing[2] == phys_frame:
                raise ValueError(f"Physical frame {phys_frame} already mapped in slot {idx} (aliasing denied)")
        self._window[physical_slot] = (handle_id, logical_page, phys_frame)
        self._sync_mode_state()
        self._verify("EMS_MAP", {"handle": handle_id, "logical_page": logical_page, "slot": physical_slot, "frame": phys_frame})
        return phys_frame

    def unmap_slot(self, physical_slot: int) -> None:
        if not (0 <= physical_slot < FRAME_SLOTS):
            raise ValueError("physical_slot must be in 0..3")
        self._window[physical_slot] = None
        self._sync_mode_state()
        self._verify("EMS_UNMAP", {"slot": physical_slot})

    def free_handle(self, handle_id: int) -> None:
        h = self._handles.pop(handle_id, None)
        if h is None:
            raise KeyError(f"Unknown EMS handle: {handle_id}")
        for idx, slot in enumerate(self._window):
            if slot is not None and slot[0] == handle_id:
                self._window[idx] = None
        self._free_frames.extend(h.physical_frames)
        self._sync_mode_state()
        self._verify("EMS_FREE", {"handle": handle_id, "reclaimed_pages": len(h.physical_frames)})

    def translate_linear(self, linear_addr: int) -> tuple[int, int]:
        """Translate a guest linear address inside the 64 KB page frame into (physical_frame, page_offset)."""
        if not (self.page_frame_base <= linear_addr < self.page_frame_base + FRAME_SLOTS * PAGE_SIZE_BYTES):
            raise ValueError(f"Address 0x{linear_addr:05x} outside EMS page frame")
        rel = linear_addr - self.page_frame_base
        slot_idx = rel // PAGE_SIZE_BYTES
        offset = rel % PAGE_SIZE_BYTES
        mapping = self._window[slot_idx]
        if mapping is None:
            raise LookupError(f"EMS window slot {slot_idx} is unmapped")
        return mapping[2], offset

    def write_window_bytes(self, linear_addr: int, data: bytes) -> None:
        frame, off = self.translate_linear(linear_addr)
        if off + len(data) > PAGE_SIZE_BYTES:
            raise ValueError("Write crosses 16 KB EMS page boundary")
        self._frame_storage[frame][off : off + len(data)] = data

    def read_window_bytes(self, linear_addr: int, length: int) -> bytes:
        frame, off = self.translate_linear(linear_addr)
        if off + length > PAGE_SIZE_BYTES:
            raise ValueError("Read crosses 16 KB EMS page boundary")
        return bytes(self._frame_storage[frame][off : off + length])

    def handle_v86_trap(self, opcode: str, target_linear: int | None = None) -> str:
        """Emulate sensitive V86 instructions and DR0 warm-reboot preemption."""
        op = opcode.upper()
        self.traps_handled.append(op)
        if op == "CLI":
            self.v86_vif = False
            self._verify("V86_TRAP", {"opcode": op, "vif": False})
            return "EMULATED_VIF_CLEAR"
        if op == "STI":
            self.v86_vif = True
            self._verify("V86_TRAP", {"opcode": op, "vif": True})
            return "EMULATED_VIF_SET"
        if op == "JMPF" and target_linear == RESET_VECTOR_LINEAR:
            # DR0 hardware debug trap: cleanly unmap windows and drop back to real mode before reboot
            self._window = [None] * FRAME_SLOTS
            self.dynamic_mode_switch = True
            self._sync_mode_state()
            self._verify("DR0_REBOOT_TRAP", {"target": f"0x{RESET_VECTOR_LINEAR:05x}", "returned_real_mode": True})
            return "RESET_REAL_BEFORE_REBOOT"
        if op in {"LGDT", "LIDT", "MOV_CR0", "HLT_RING0"}:
            # Unauthorized privilege escalation attempt -> Halbwachs WatchingGuard preemption
            self._verify("PRIV_VIOLATION", {"opcode": op}, abort_cond=True, abort_reason=f"illegal_v86_priv_{op.lower()}")
            self._sync_mode_state()
            return "PREEMPTED_RING0_SAFE_HALT"
        self._verify("V86_TRAP", {"opcode": op})
        return "EMULATED_OK"
