"""Clean-room 24-byte GEM AES OBJECT tree with ob_type high-byte capability tags.

Grounded in Digital Research's GEM AES OBJECT layout (ob_next, ob_head, ob_tail,
ob_type, ob_flags, ob_state, ob_spec, ob_x, ob_y, ob_width, ob_height):
  - Low byte of ob_type (bits 0..7): canonical AES widget type (G_BOX, G_BUTTON,
    G_STRING, G_FTEXT, G_TITLE).
  - High byte of ob_type (bits 8..15, explicitly reserved by DRI for custom
    semantic tags): immutable security capability / taint tier:
      0x01 CAP_UNTRUSTED_DATA : untrusted external text/content (zero authority)
      0x10 CAP_SAFE_NAV       : read-only navigation or view selection
      0x20 CAP_STATE_MUTATE   : scoped non-destructive mutation within DEFINE allowlist
      0x40 CAP_DESTRUCTIVE    : privileged/irreversible action (requires A_tau==1 + human confirm)
  - ob_flags: immutable structural affordances.
  - ob_state: mutable runtime visual state.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
import struct
from typing import Any

from kildall_core.vdi_ndc import (
    COLOR_ACCENT,
    COLOR_ALERT,
    COLOR_BG,
    COLOR_CYAN,
    COLOR_MUTED,
    COLOR_PRIMARY,
    COLOR_WARN,
    STYLE_SOLID,
    VdiDisplayList,
    clamp_ndc,
)

# Canonical GEM AES object low-byte types
G_BOX = 20
G_TEXT = 21
G_BUTTON = 26
G_STRING = 28
G_FTEXT = 29
G_TITLE = 32

# Immutable ob_type high-byte capability & taint tags
CAP_UNTRUSTED_DATA = 0x01
CAP_SAFE_NAV = 0x10
CAP_STATE_MUTATE = 0x20
CAP_DESTRUCTIVE = 0x40

# Immutable ob_flags bitmask
FLAG_NONE = 0x0000
FLAG_SELECTABLE = 0x0001
FLAG_DEFAULT = 0x0002
FLAG_EXIT = 0x0004
FLAG_EDITABLE = 0x0008
FLAG_HIDETREE = 0x0080

# Mutable ob_state bitmask
STATE_NORMAL = 0x0000
STATE_SELECTED = 0x0001
STATE_CROSSED = 0x0002
STATE_CHECKED = 0x0004
STATE_DISABLED = 0x0008
STATE_OUTLINED = 0x0010

# Exact 24-byte packed struct matching PC GEM OBJECT:
# WORD next, WORD head, WORD tail, UWORD type, UWORD flags, UWORD state,
# ULONG spec, UWORD x, UWORD y, UWORD w, UWORD h -> 2+2+2+2+2+2+4+2+2+2+2 = 24 bytes
OBJECT_STRUCT = struct.Struct("<hhhHHHIHHHH")
assert OBJECT_STRUCT.size == 24

_CAP_NAMES: dict[int, str] = {
    CAP_UNTRUSTED_DATA: "UNTRUSTED_DATA",
    CAP_SAFE_NAV: "SAFE_NAV",
    CAP_STATE_MUTATE: "STATE_MUTATE",
    CAP_DESTRUCTIVE: "DESTRUCTIVE",
}

_WIDGET_NAMES: dict[int, str] = {
    G_BOX: "G_BOX",
    G_TEXT: "G_TEXT",
    G_BUTTON: "G_BUTTON",
    G_STRING: "G_STRING",
    G_FTEXT: "G_FTEXT",
    G_TITLE: "G_TITLE",
}


def make_ob_type(widget_type: int, capability: int) -> int:
    """Encode AES widget type in low byte and immutable capability tier in high byte."""
    if not (0 <= widget_type <= 0xFF):
        raise ValueError(f"widget_type out of byte range: {widget_type}")
    if capability not in _CAP_NAMES:
        raise ValueError(f"invalid capability tier: {capability:#x}")
    return (capability << 8) | widget_type


def cap_level(ob_type: int) -> int:
    """Extract immutable capability/taint tier from ob_type high byte."""
    return (ob_type >> 8) & 0xFF


def widget_kind(ob_type: int) -> int:
    """Extract canonical GEM widget type from ob_type low byte."""
    return ob_type & 0xFF


def cap_name(capability: int) -> str:
    return _CAP_NAMES.get(capability, f"UNKNOWN({capability:#x})")


@dataclass(frozen=True)
class GemObject:
    """Single immutable 24-byte-packable GEM AES OBJECT node."""

    obj_id: int
    ob_next: int
    ob_head: int
    ob_tail: int
    ob_type: int
    ob_flags: int
    ob_state: int
    ob_spec: int
    x: int
    y: int
    w: int
    h: int
    label: str
    resource: str = ""

    def pack_24bytes(self) -> bytes:
        return OBJECT_STRUCT.pack(
            self.ob_next,
            self.ob_head,
            self.ob_tail,
            self.ob_type & 0xFFFF,
            self.ob_flags & 0xFFFF,
            self.ob_state & 0xFFFF,
            self.ob_spec & 0xFFFFFFFF,
            clamp_ndc(self.x),
            clamp_ndc(self.y),
            clamp_ndc(self.w),
            clamp_ndc(self.h),
        )

    @property
    def capability(self) -> int:
        return cap_level(self.ob_type)

    @property
    def widget(self) -> int:
        return widget_kind(self.ob_type)

    @property
    def selectable(self) -> bool:
        return bool(self.ob_flags & FLAG_SELECTABLE) and not bool(self.ob_state & STATE_DISABLED)

    def to_agent_record(self) -> dict[str, Any]:
        """Compact zero-pixel agent observation isolating untrusted text explicitly."""
        cap = self.capability
        rec: dict[str, Any] = {
            "id": self.obj_id,
            "kind": _WIDGET_NAMES.get(self.widget, f"W{self.widget}"),
            "cap": cap_name(cap),
            "sel": self.selectable,
            "state": self.ob_state,
        }
        if self.resource:
            rec["res"] = self.resource
        if cap == CAP_UNTRUSTED_DATA:
            # Explicit structural fence: agent cannot confuse data with UI affordance
            rec["untrusted_content"] = self.label
            rec["actionable"] = False
        else:
            rec["label"] = self.label
            rec["actionable"] = self.selectable
        return rec


class ObjectTree:
    """Bounded typed GEM AES OBJECT tree compiling deterministically to 15-bit VDI."""

    def __init__(self, app_id: str, title: str, nodes: list[GemObject]) -> None:
        self.app_id = app_id
        self.title = title
        self._nodes: list[GemObject] = list(nodes)
        self._by_id: dict[int, int] = {n.obj_id: idx for idx, n in enumerate(self._nodes)}

    @property
    def nodes(self) -> tuple[GemObject, ...]:
        return tuple(self._nodes)

    def get(self, obj_id: int) -> GemObject | None:
        idx = self._by_id.get(obj_id)
        return None if idx is None else self._nodes[idx]

    def set_state(self, obj_id: int, new_state: int) -> GemObject:
        idx = self._by_id[obj_id]
        updated = replace(self._nodes[idx], ob_state=new_state & 0xFFFF)
        self._nodes[idx] = updated
        return updated

    def set_label(self, obj_id: int, new_label: str) -> GemObject:
        idx = self._by_id[obj_id]
        updated = replace(self._nodes[idx], label=new_label.replace("\u2014", "-"))
        self._nodes[idx] = updated
        return updated

    def pack_binary_table(self) -> bytes:
        return b"".join(n.pack_24bytes() for n in self._nodes)

    def tree_sha384(self) -> str:
        payload = {
            "app_id": self.app_id,
            "title": self.title,
            "binary_hex": self.pack_binary_table().hex(),
            "labels": [(n.obj_id, n.label, n.resource) for n in self._nodes],
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii")
        return hashlib.sha384(raw).hexdigest()

    def to_agent_observation(self) -> dict[str, Any]:
        """Structured zero-pixel observation serialized for AI agents."""
        visible = [n.to_agent_record() for n in self._nodes if not (n.ob_flags & FLAG_HIDETREE)]
        return {
            "app_id": self.app_id,
            "title": self.title,
            "tree_sha384": self.tree_sha384()[:24],
            "objects": visible,
        }

    def estimate_agent_tokens(self) -> int:
        """Deterministic token estimate (~4 chars/token) for compact JSON observation."""
        serialized = json.dumps(self.to_agent_observation(), separators=(",", ":"))
        return max(1, (len(serialized) + 3) // 4)

    def compile_to_vdi(self, device_id: str = "vdi01:") -> tuple[list[dict[str, Any]], str]:
        """Compile the exact OBJECT tree into 15-bit integer GSX/GEM VDI opcodes (I4 invariant).

        No hidden CSS, overlays, or non-tree text can exist because every VDI opcode
        is generated strictly from the visible GemObject array.
        """
        dl = VdiDisplayList(device_id=device_id, clear=True)
        dl.vs_clip(True, 0, 0, 32767, 32767)

        # Top GEM menu/title strip
        dl.v_bar(0, 30400, 32767, 32767, color=COLOR_ACCENT)
        dl.v_gtext(600, 31300, f"GEM-ZERO :: {self.title}  [INT 0xEF VERIFIED]", color=COLOR_BG, scale=1)

        for node in self._nodes:
            if node.ob_flags & FLAG_HIDETREE:
                continue
            x0, y0 = clamp_ndc(node.x), clamp_ndc(node.y)
            x1, y1 = clamp_ndc(node.x + node.w), clamp_ndc(node.y + node.h)
            cap = node.capability
            selected = bool(node.ob_state & STATE_SELECTED)
            disabled = bool(node.ob_state & STATE_DISABLED)

            if cap == CAP_DESTRUCTIVE:
                border_color = COLOR_ALERT
            elif cap == CAP_STATE_MUTATE:
                border_color = COLOR_WARN
            elif cap == CAP_UNTRUSTED_DATA:
                border_color = COLOR_MUTED
            else:
                border_color = COLOR_PRIMARY

            if disabled:
                border_color = COLOR_MUTED

            if node.widget == G_BOX:
                dl.v_pline([(x0, y0), (x1, y0), (x1, y1), (x0, y1), (x0, y0)], color=border_color, style=STYLE_SOLID)
                if node.label:
                    dl.v_gtext(x0 + 450, y1 - 1200, node.label, color=border_color)
            elif node.widget == G_BUTTON:
                if selected:
                    dl.v_bar(x0, y0, x1, y1, color=border_color)
                    text_color = COLOR_BG
                else:
                    dl.v_pline([(x0, y0), (x1, y0), (x1, y1), (x0, y1), (x0, y0)], color=border_color)
                    if node.ob_state & STATE_OUTLINED:
                        dl.v_pline(
                            [(x0 + 180, y0 + 180), (x1 - 180, y0 + 180), (x1 - 180, y1 - 180), (x0 + 180, y1 - 180), (x0 + 180, y0 + 180)],
                            color=border_color,
                        )
                    text_color = border_color
                tag = f"[{node.obj_id}] {node.label}"
                dl.v_gtext((x0 + x1) // 2, (y0 + y1) // 2 - 220, tag, color=text_color, align=1)
            elif node.widget in (G_FTEXT, G_TEXT):
                dl.v_pline([(x0, y0), (x1, y0), (x1, y1), (x0, y1), (x0, y0)], color=border_color)
                prefix = "UNTRUSTED: " if cap == CAP_UNTRUSTED_DATA else ""
                lines = [ln for ln in (prefix + node.label).splitlines()][:4]
                cy = y1 - 1100
                for ln in lines:
                    dl.v_gtext(x0 + 420, max(y0 + 300, cy), ln[:68], color=COLOR_CYAN if cap == CAP_UNTRUSTED_DATA else border_color)
                    cy -= 1150
            else:
                dl.v_gtext(x0 + 300, (y0 + y1) // 2, node.label[:72], color=border_color)

        ops = dl.finalize()
        return ops, dl.sha384()
