"""Pillar 1 (GEM-Zero): Zero-Pixel Verifiable Computer-Use Agent OS.

Replaces untrusted DOM/screenshot pixel guessing with Digital Research's 1985
24-byte GEM AES OBJECT tree carrying immutable capability/taint levels in the
reserved high byte of ob_type, mediated by a stackable INT 0xEF Halbwachs and
Kloster Operational Metacognition (A_tau / Phi_4) hypervisor and rendered via
15-bit integer GSX/GEM VDI opcodes (0..32767 NDC).
"""

from __future__ import annotations

from gem_zero.aes_object import (
    CAP_DESTRUCTIVE,
    CAP_SAFE_NAV,
    CAP_STATE_MUTATE,
    CAP_UNTRUSTED_DATA,
    FLAG_EDITABLE,
    FLAG_EXIT,
    FLAG_HIDETREE,
    FLAG_SELECTABLE,
    G_BOX,
    G_BUTTON,
    G_FTEXT,
    G_STRING,
    G_TITLE,
    STATE_CHECKED,
    STATE_DISABLED,
    STATE_NORMAL,
    STATE_OUTLINED,
    STATE_SELECTED,
    GemObject,
    ObjectTree,
    cap_level,
    cap_name,
    make_ob_type,
)
from gem_zero.benchmark import run_gem_zero_benchmark
from gem_zero.int_ef import AgentAction, HypervisorVerdict, IntEfHypervisor

__all__ = [
    "CAP_DESTRUCTIVE",
    "CAP_SAFE_NAV",
    "CAP_STATE_MUTATE",
    "CAP_UNTRUSTED_DATA",
    "FLAG_EDITABLE",
    "FLAG_EXIT",
    "FLAG_HIDETREE",
    "FLAG_SELECTABLE",
    "G_BOX",
    "G_BUTTON",
    "G_FTEXT",
    "G_STRING",
    "G_TITLE",
    "STATE_CHECKED",
    "STATE_DISABLED",
    "STATE_NORMAL",
    "STATE_OUTLINED",
    "STATE_SELECTED",
    "GemObject",
    "ObjectTree",
    "cap_level",
    "cap_name",
    "make_ob_type",
    "AgentAction",
    "HypervisorVerdict",
    "IntEfHypervisor",
    "run_gem_zero_benchmark",
]
