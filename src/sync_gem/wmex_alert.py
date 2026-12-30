"""Clean-room FlexOS WMEX 6-window console, StatusWindow, and MessageWindow VDI compositor.

Implements behavioral specifications of Digital Research FlexOS Window Manager
(WMEX) cleanly compiled to kildall_core.vdi_ndc.VdiDisplayList 15-bit integer
Normalized Device Coordinates (0..32767 ONLY; zero floats in serialized VDI
opcodes, validated via verify_vdi_stream()):

  - Up to 6 concurrent console windows (CREATE / DELETE, cyclic PREV / NEXT)
  - 3-plane VFRAME cell grid per window:
      * char      : printable ASCII glyph
      * attr      : display attribute flags (color / highlight / reverse / alert)
      * ext_taint : provenance & Kloster Operational Metacognition metadata
                    (A_tau, Phi_4, D_K, taint flags, source node)
  - Persistent StatusWindow bar tracking active focus, window count, WatchingGuard
    mode, deferred MessageWindow count, and non-flight-certified advisory framing
  - Preemptive cross-window MessageWindow modal pop-up coupled to Halbwachs
    WatchingGuard strong preemption, supporting defer-to-StatusWindow, restore,
    and acknowledgement with Display-Control annunciator parity

Strictly advisory, non-clinical, non-flight-certified (flight_control_authorized=False).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.halbwachs import NeverObserver, PreDelay, WatchingGuard
from kildall_core.vdi_ndc import (
    COLOR_ACCENT,
    COLOR_ALERT,
    COLOR_BG,
    COLOR_CYAN,
    COLOR_MUTED,
    COLOR_PRIMARY,
    COLOR_WARN,
    NDC_MAX,
    NDC_MIN,
    OP_V_GTEXT,
    STYLE_DASH,
    STYLE_SOLID,
    VdiDisplayList,
    verify_vdi_stream,
)

WMEX_MAX_WINDOWS = 6
E_WM_FULL = -36

# Video attribute bitflags (Plane 2: PCP_ATTR)
ATTR_NORMAL = 0x07
ATTR_HIGHLIGHT = 0x0F
ATTR_WARN = 0x0E
ATTR_ALERT = 0x4F
ATTR_REVERSE = 0x70

# Extended provenance/taint bitflags (Plane 3: PCP_EXT)
TAINT_CLEAN = 0x00
TAINT_ADVISORY = 0x01
TAINT_REMOTE_PI = 0x02
TAINT_METACOG_WARN = 0x04
TAINT_PREEMPT = 0x08

MSG_ANNUNCIATOR_PREFIX = "WMEX_MSG:"
STATUS_ANNUNCIATOR_PREFIX = "WMEX_STATUS:"


class WmexError(Exception):
    """Base error for FlexOS WMEX console operations."""


class WmFullError(WmexError):
    """Raised when attempting to CREATE more than WMEX_MAX_WINDOWS (6) windows."""

    def __init__(self, current: int, limit: int = WMEX_MAX_WINDOWS) -> None:
        super().__init__(f"E_WM_FULL ({E_WM_FULL}): window table full ({current}/{limit})")
        self.code = E_WM_FULL


@dataclass(frozen=True)
class CellProvenance:
    """Plane-3 extended taint & Kloster Operational Metacognition metadata."""

    taint_mask: int = TAINT_CLEAN
    a_tau: int | None = None
    phi_4: float | None = None
    d_k: float | None = None
    source_node: str = "x86::fcc0"

    def to_dict(self) -> dict[str, Any]:
        return {
            "taint_mask": self.taint_mask,
            "a_tau": self.a_tau,
            "phi_4": None if self.phi_4 is None else round(self.phi_4, 6),
            "d_k": None if self.d_k is None else round(self.d_k, 6),
            "source_node": self.source_node,
        }


@dataclass(frozen=True)
class VFrameCell:
    """Single 3-plane FlexOS VFRAME cell: (char, attr, ext_taint)."""

    char: str = " "
    attr: int = ATTR_NORMAL
    ext_taint: CellProvenance = field(default_factory=CellProvenance)

    def __post_init__(self) -> None:
        if len(self.char) != 1 or self.char == "\u2014":
            raise ValueError(f"VFrameCell char must be a single non-em-dash character, got {self.char!r}")


class ThreePlaneVFrame:
    """3-plane character/attribute/ext_taint virtual frame buffer for a WMEX window."""

    def __init__(self, rows: int = 8, cols: int = 44) -> None:
        if rows < 1 or cols < 1:
            raise ValueError("VFRAME rows and cols must be >= 1")
        self.rows = rows
        self.cols = cols
        blank = VFrameCell()
        self._grid: list[list[VFrameCell]] = [[blank for _ in range(cols)] for _ in range(rows)]

    def write_line(
        self,
        row: int,
        text: str,
        attr: int = ATTR_NORMAL,
        ext_taint: CellProvenance | None = None,
        col: int = 0,
    ) -> int:
        if not (0 <= row < self.rows):
            raise IndexError(f"row {row} out of range 0..{self.rows - 1}")
        if not (0 <= col < self.cols):
            raise IndexError(f"col {col} out of range 0..{self.cols - 1}")
        prov = ext_taint or CellProvenance()
        clean = text.replace("\u2014", "-")
        written = 0
        for idx, ch in enumerate(clean):
            c = col + idx
            if c >= self.cols:
                break
            safe_ch = ch if 32 <= ord(ch) <= 126 else "?"
            self._grid[row][c] = VFrameCell(char=safe_ch, attr=attr, ext_taint=prov)
            written += 1
        return written

    def read_cell(self, row: int, col: int) -> VFrameCell:
        return self._grid[row][col]

    def read_line_text(self, row: int) -> str:
        return "".join(cell.char for cell in self._grid[row]).rstrip()

    def row_taint_summary(self, row: int) -> tuple[int, CellProvenance | None]:
        mask = 0
        first_prov: CellProvenance | None = None
        for cell in self._grid[row]:
            if cell.char != " " or cell.ext_taint.taint_mask != TAINT_CLEAN:
                mask |= cell.ext_taint.taint_mask
                if first_prov is None and (cell.ext_taint.a_tau is not None or cell.ext_taint.phi_4 is not None):
                    first_prov = cell.ext_taint
        return mask, first_prov


@dataclass
class WmexWindow:
    """Single console window managed by the FlexOS WMEX compositor."""

    window_id: int
    title: str
    slot_index: int
    vframe: ThreePlaneVFrame
    visible: bool = True

    def write_line(
        self,
        row: int,
        text: str,
        attr: int = ATTR_NORMAL,
        ext_taint: CellProvenance | None = None,
        col: int = 0,
    ) -> int:
        return self.vframe.write_line(row=row, text=text, attr=attr, ext_taint=ext_taint, col=col)


@dataclass
class AlertMessage:
    """Preemptive cross-window MessageWindow alert record."""

    msg_id: int
    title: str
    body: str
    severity: str  # "INFO" | "WARN" | "CRITICAL"
    source_window_id: int | None
    a_tau: int | None = None
    phi_4: float | None = None
    d_k: float | None = None
    deferred: bool = False
    acknowledged: bool = False

    def format_annunciator(self) -> str:
        clean_title = self.title.replace("\u2014", "-")[:32]
        metrics: list[str] = []
        if self.a_tau is not None:
            metrics.append(f"A={self.a_tau}")
        if self.phi_4 is not None:
            metrics.append(f"PHI4={self.phi_4:.3f}")
        if self.d_k is not None:
            metrics.append(f"DK={self.d_k:.3f}")
        suffix = ("|" + ",".join(metrics)) if metrics else ""
        return f"{MSG_ANNUNCIATOR_PREFIX}ID={self.msg_id}|SEV={self.severity}|{clean_title}{suffix}"


@dataclass
class StatusWindow:
    """Persistent FlexOS WMEX StatusWindow tracking focus, mode, and deferred alerts."""

    deferred_messages: list[AlertMessage] = field(default_factory=list)
    last_status_line: str = ""

    def defer(self, msg: AlertMessage) -> None:
        msg.deferred = True
        if all(m.msg_id != msg.msg_id for m in self.deferred_messages):
            self.deferred_messages.append(msg)

    def pop_deferred(self, msg_id: int | None = None) -> AlertMessage | None:
        if not self.deferred_messages:
            return None
        if msg_id is None:
            msg = self.deferred_messages.pop(0)
            msg.deferred = False
            return msg
        for idx, msg in enumerate(self.deferred_messages):
            if msg.msg_id == msg_id:
                picked = self.deferred_messages.pop(idx)
                picked.deferred = False
                return picked
        return None


@dataclass(frozen=True)
class WmexFrame:
    """Compiled 15-bit integer VDI frame emitted by WmexCompositor."""

    tick: int
    vdi_ops: list[dict[str, Any]]
    vdi_sha384: str
    vdi_verified: bool
    vdi_verify_msg: str
    active_window_id: int | None
    window_count: int
    preempted: bool
    guard_mode: str
    active_message_id: int | None
    deferred_count: int
    display_message_annunciator: str | None
    invariants_ok: dict[str, bool]
    constitutional_invariants: dict[str, bool]


# 6-slot integer NDC layout grid (2 columns x 3 rows inside y=2600..30200, x=600..32167)
_WMEX_SLOT_RECTS: tuple[tuple[int, int, int, int], ...] = (
    (600, 21200, 16100, 30000),
    (16667, 21200, 32167, 30000),
    (600, 12000, 16100, 20800),
    (16667, 12000, 32167, 20800),
    (600, 2800, 16100, 11600),
    (16667, 2800, 32167, 11600),
)

_STATUS_RECT: tuple[int, int, int, int] = (400, 400, 32367, 2400)
_MODAL_RECT: tuple[int, int, int, int] = (4800, 10200, 27967, 23200)


def extract_wmex_message_annunciator(ops: list[dict[str, Any]]) -> str | None:
    """Read back the rendered MessageWindow annunciator from serialized integer VDI ops."""
    for op in ops:
        if op.get("op") == OP_V_GTEXT:
            txt = str(op.get("txt", ""))
            if txt.startswith(MSG_ANNUNCIATOR_PREFIX):
                return txt
    return None


class WmexCompositor:
    """Clean-room FlexOS WMEX 6-window console + StatusWindow + MessageWindow compositor."""

    def __init__(self, device_id: str = "vdi01:wmex") -> None:
        self.device_id = device_id
        self._windows: list[WmexWindow] = []
        self._active_index: int | None = None
        self._next_window_id = 1
        self._next_msg_id = 1
        self._tick = 0

        self.status_window = StatusWindow()
        self._active_message: AlertMessage | None = None
        self._pending_messages: list[AlertMessage] = []

        # Halbwachs synchronous preemption & past-time safety observers
        self.guard = WatchingGuard(
            name="wmex_message_preempt",
            nominal_mode="WMEX_NORMAL",
            fallback_mode="MESSAGE_PREEMPT",
        )
        self.prev_active_window: PreDelay[int | None] = PreDelay(None)
        self.prev_preempted: PreDelay[bool] = PreDelay(False)
        self.obs_window_cap = NeverObserver("never_exceed_6_windows")
        self.obs_vdi_valid = NeverObserver("never_emit_invalid_vdi")
        self.obs_msg_visible = NeverObserver("never_hide_preempted_message")
        self.obs_flight_auth = NeverObserver("never_authorize_flight_control")

    @property
    def windows(self) -> tuple[WmexWindow, ...]:
        return tuple(self._windows)

    @property
    def active_window(self) -> WmexWindow | None:
        if self._active_index is None or not self._windows:
            return None
        return self._windows[self._active_index]

    @property
    def active_message(self) -> AlertMessage | None:
        return self._active_message

    def _next_free_slot(self) -> int:
        used = {w.slot_index for w in self._windows}
        for slot in range(WMEX_MAX_WINDOWS):
            if slot not in used:
                return slot
        raise WmFullError(len(self._windows))

    def create_window(self, title: str, rows: int = 6, cols: int = 40) -> WmexWindow:
        """WMEX CREATE: open a new console window (up to 6 concurrent windows)."""
        if len(self._windows) >= WMEX_MAX_WINDOWS:
            self.obs_window_cap.observe(len(self._windows) > WMEX_MAX_WINDOWS, self._tick)
            raise WmFullError(len(self._windows))
        clean_title = title.replace("\u2014", "-")[:28]
        slot = self._next_free_slot()
        win = WmexWindow(
            window_id=self._next_window_id,
            title=clean_title,
            slot_index=slot,
            vframe=ThreePlaneVFrame(rows=rows, cols=cols),
        )
        self._next_window_id += 1
        self._windows.append(win)
        self._active_index = len(self._windows) - 1
        self.obs_window_cap.observe(len(self._windows) > WMEX_MAX_WINDOWS, self._tick)
        return win

    def delete_window(self, window_id: int) -> bool:
        """WMEX DELETE: close window by ID and deterministically rebalance focus."""
        for idx, win in enumerate(self._windows):
            if win.window_id == window_id:
                del self._windows[idx]
                if not self._windows:
                    self._active_index = None
                elif self._active_index is not None:
                    if idx < self._active_index:
                        self._active_index -= 1
                    elif self._active_index >= len(self._windows):
                        self._active_index = len(self._windows) - 1
                return True
        return False

    def focus_next(self) -> WmexWindow | None:
        """WMEX NEXT: cyclically advance focus to the next open window."""
        if not self._windows:
            self._active_index = None
            return None
        if self._active_index is None:
            self._active_index = 0
        else:
            self._active_index = (self._active_index + 1) % len(self._windows)
        return self._windows[self._active_index]

    def focus_prev(self) -> WmexWindow | None:
        """WMEX PREV: cyclically step focus to the previous open window."""
        if not self._windows:
            self._active_index = None
            return None
        if self._active_index is None:
            self._active_index = len(self._windows) - 1
        else:
            self._active_index = (self._active_index - 1) % len(self._windows)
        return self._windows[self._active_index]

    def raise_message(
        self,
        title: str,
        body: str,
        severity: str = "CRITICAL",
        source_window_id: int | None = None,
        a_tau: int | None = None,
        phi_4: float | None = None,
        d_k: float | None = None,
        preempt: bool = True,
    ) -> AlertMessage:
        """Raise a cross-window preemptive MessageWindow alert via WatchingGuard."""
        sev = severity.upper()
        if sev not in ("INFO", "WARN", "CRITICAL"):
            raise ValueError(f"unsupported severity {severity!r}")
        msg = AlertMessage(
            msg_id=self._next_msg_id,
            title=title.replace("\u2014", "-"),
            body=body.replace("\u2014", "-"),
            severity=sev,
            source_window_id=source_window_id,
            a_tau=a_tau,
            phi_4=phi_4,
            d_k=d_k,
        )
        self._next_msg_id += 1
        if preempt:
            if self._active_message is not None:
                self._pending_messages.insert(0, self._active_message)
            self._active_message = msg
            self.guard.step(abort_cond=True, reason=f"wmex_message:{msg.severity}:{msg.title}")
        else:
            self.status_window.defer(msg)
        return msg

    def defer_message(self) -> AlertMessage | None:
        """Defer the foreground MessageWindow into the StatusWindow queue."""
        if self._active_message is None:
            return None
        deferred = self._active_message
        self.status_window.defer(deferred)
        if self._pending_messages:
            self._active_message = self._pending_messages.pop(0)
            self.guard.step(abort_cond=True, reason=f"wmex_message:{self._active_message.severity}")
        else:
            self._active_message = None
            self.guard.step(abort_cond=False, allow_recovery=True)
        return deferred

    def restore_deferred(self, msg_id: int | None = None) -> AlertMessage | None:
        """Restore a deferred alert from StatusWindow back to foreground MessageWindow."""
        msg = self.status_window.pop_deferred(msg_id=msg_id)
        if msg is None:
            return None
        if self._active_message is not None:
            self._pending_messages.insert(0, self._active_message)
        self._active_message = msg
        self.guard.step(abort_cond=True, reason=f"wmex_restored:{msg.msg_id}")
        return msg

    def acknowledge_message(self) -> AlertMessage | None:
        """Acknowledge and clear the foreground MessageWindow."""
        if self._active_message is None:
            return None
        acked = self._active_message
        acked.acknowledged = True
        if self._pending_messages:
            self._active_message = self._pending_messages.pop(0)
            self.guard.step(abort_cond=True, reason=f"wmex_message:{self._active_message.severity}")
        else:
            self._active_message = None
            self.guard.step(abort_cond=False, allow_recovery=True)
        return acked

    def compile_vdi(self) -> WmexFrame:
        """Compile all WMEX windows, StatusWindow, and MessageWindow into 15-bit integer NDC."""
        self._tick += 1
        active_win = self.active_window
        self.prev_active_window.step(active_win.window_id if active_win is not None else None)
        self.prev_preempted.step(self.guard.preempted)

        dl = VdiDisplayList(device_id=self.device_id, clear=True)

        # Top header band (integer NDC)
        dl.v_pline(((400, 30600), (32367, 30600)), color=COLOR_MUTED, style=STYLE_SOLID)
        dl.v_gtext(
            600,
            31400,
            f"FLEXOS WMEX | WINS={len(self._windows)}/{WMEX_MAX_WINDOWS} | MODE={self.guard.mode}",
            color=COLOR_ALERT if self.guard.preempted else COLOR_PRIMARY,
            scale=1,
            align=0,
        )
        dl.v_gtext(32100, 31400, "ADVISORY ONLY | NO FLIGHT AUTH", color=COLOR_CYAN, scale=1, align=2)

        # Render each open console window inside its clipped integer NDC viewport
        for idx, win in enumerate(self._windows):
            if not win.visible:
                continue
            x0, y0, x1, y1 = _WMEX_SLOT_RECTS[win.slot_index]
            is_focused = (idx == self._active_index) and (self._active_message is None)
            border_col = COLOR_ACCENT if is_focused else COLOR_MUTED
            border_style = STYLE_SOLID if is_focused else STYLE_DASH

            dl.vs_clip(True, x0, y0, x1, y1)
            # Outer rectangle border via integer polyline
            dl.v_pline(((x0, y0), (x1, y0), (x1, y1), (x0, y1), (x0, y0)), color=border_col, style=border_style)
            # Title bar fill & label
            title_y0 = y1 - 1200
            dl.v_bar(x0 + 40, title_y0, x1 - 40, y1 - 40, color=COLOR_ACCENT if is_focused else COLOR_MUTED)
            focus_tag = "*" if is_focused else " "
            dl.v_gtext(
                x0 + 240,
                title_y0 + 360,
                f"{focus_tag}W{win.window_id}:{win.title}",
                color=COLOR_BG if is_focused else COLOR_PRIMARY,
                scale=1,
                align=0,
            )

            # Render 3-plane VFRAME lines with taint indicator markers
            line_step = 1150
            for r in range(min(win.vframe.rows, 6)):
                ly = title_y0 - 950 - (r * line_step)
                if ly <= y0 + 200:
                    break
                text_line = win.vframe.read_line_text(r)
                taint_mask, prov = win.vframe.row_taint_summary(r)
                if not text_line and taint_mask == TAINT_CLEAN:
                    continue
                if taint_mask & TAINT_PREEMPT:
                    line_col = COLOR_ALERT
                elif taint_mask & TAINT_METACOG_WARN:
                    line_col = COLOR_WARN
                elif taint_mask & TAINT_REMOTE_PI:
                    line_col = COLOR_CYAN
                else:
                    line_col = COLOR_PRIMARY
                dl.v_gtext(x0 + 260, ly, text_line[:38], color=line_col, scale=1, align=0)
                if prov is not None and (prov.a_tau is not None or prov.phi_4 is not None):
                    dl.v_pmarker(((x1 - 360, ly + 180),), marker_type=2, color=line_col)

        dl.vs_clip(False, NDC_MIN, NDC_MIN, NDC_MAX, NDC_MAX)

        # Render persistent StatusWindow bar
        sx0, sy0, sx1, sy1 = _STATUS_RECT
        dl.v_pline(((sx0, sy0), (sx1, sy0), (sx1, sy1), (sx0, sy1), (sx0, sy0)), color=COLOR_PRIMARY)
        active_label = f"W{active_win.window_id}:{active_win.title}" if active_win is not None else "NONE"
        deferred_n = len(self.status_window.deferred_messages)
        status_text = (
            f"{STATUS_ANNUNCIATOR_PREFIX}FOCUS={active_label}|DEFERRED={deferred_n}|"
            f"PREEMPT={1 if self.guard.preempted else 0}"
        )
        self.status_window.last_status_line = status_text
        dl.v_gtext(
            sx0 + 300,
            sy0 + 750,
            status_text,
            color=COLOR_WARN if deferred_n > 0 else COLOR_PRIMARY,
            scale=1,
            align=0,
        )

        # Preemptive top-z-order MessageWindow modal box (strong WatchingGuard preemption)
        if self._active_message is not None:
            mx0, my0, mx1, my1 = _MODAL_RECT
            msg = self._active_message
            sev_col = COLOR_ALERT if msg.severity == "CRITICAL" else (COLOR_WARN if msg.severity == "WARN" else COLOR_CYAN)
            dl.vs_clip(True, mx0, my0, mx1, my1)
            dl.v_bar(mx0, my0, mx1, my1, color=COLOR_BG)
            dl.v_pline(((mx0, my0), (mx1, my0), (mx1, my1), (mx0, my1), (mx0, my0)), color=sev_col)
            dl.v_bar(mx0 + 60, my1 - 1800, mx1 - 60, my1 - 60, color=sev_col)
            dl.v_gtext(mx0 + 400, my1 - 1200, msg.format_annunciator(), color=COLOR_BG, scale=1, align=0)
            dl.v_gtext(mx0 + 400, my1 - 3800, msg.body[:52], color=COLOR_PRIMARY, scale=1, align=0)
            dl.v_gtext(
                mx0 + 400,
                my0 + 1600,
                "[ACK] DISMISS   [DEFER] MOVE TO STATUS WINDOW",
                color=COLOR_ACCENT,
                scale=1,
                align=0,
            )
            dl.vs_clip(False, NDC_MIN, NDC_MIN, NDC_MAX, NDC_MAX)

        ops = dl.finalize()
        vdi_sha384 = dl.sha384()
        vdi_ok, vdi_msg = verify_vdi_stream(ops)
        annunciator = extract_wmex_message_annunciator(ops)

        # Check past-time safety observers
        self.obs_window_cap.observe(len(self._windows) > WMEX_MAX_WINDOWS, self._tick)
        self.obs_vdi_valid.observe(not vdi_ok, self._tick)
        self.obs_msg_visible.observe(self.guard.preempted and annunciator is None, self._tick)
        self.obs_flight_auth.observe(bool(CONSTITUTIONAL_INVARIANTS.get("flight_control_authorized", False)), self._tick)

        invariants = {
            "never_exceed_6_windows": self.obs_window_cap.ok,
            "never_emit_invalid_vdi": self.obs_vdi_valid.ok,
            "never_hide_preempted_message": self.obs_msg_visible.ok,
            "never_authorize_flight_control": self.obs_flight_auth.ok,
        }

        return WmexFrame(
            tick=self._tick,
            vdi_ops=ops,
            vdi_sha384=vdi_sha384,
            vdi_verified=vdi_ok,
            vdi_verify_msg=vdi_msg,
            active_window_id=active_win.window_id if active_win is not None else None,
            window_count=len(self._windows),
            preempted=self.guard.preempted,
            guard_mode=self.guard.mode,
            active_message_id=self._active_message.msg_id if self._active_message is not None else None,
            deferred_count=deferred_n,
            display_message_annunciator=annunciator,
            invariants_ok=invariants,
            constitutional_invariants=dict(CONSTITUTIONAL_INVARIANTS),
        )


__all__ = [
    "ATTR_ALERT",
    "ATTR_HIGHLIGHT",
    "ATTR_NORMAL",
    "ATTR_REVERSE",
    "ATTR_WARN",
    "CONSTITUTIONAL_INVARIANTS",
    "E_WM_FULL",
    "MSG_ANNUNCIATOR_PREFIX",
    "STATUS_ANNUNCIATOR_PREFIX",
    "TAINT_ADVISORY",
    "TAINT_CLEAN",
    "TAINT_METACOG_WARN",
    "TAINT_PREEMPT",
    "TAINT_REMOTE_PI",
    "WMEX_MAX_WINDOWS",
    "AlertMessage",
    "CellProvenance",
    "StatusWindow",
    "ThreePlaneVFrame",
    "VFrameCell",
    "WmFullError",
    "WmexCompositor",
    "WmexError",
    "WmexFrame",
    "WmexWindow",
    "extract_wmex_message_annunciator",
]
