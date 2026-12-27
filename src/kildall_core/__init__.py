"""Layer 0 shared clean-room core for the five-pillar kildall-frontier suite.

Implements verified architectural primitives derived from Digital Research and GEM
specifications (1976-1991) paired with Halbwachs synchronous reactive observers
and Kloster Operational Metacognition equations. Zero proprietary DRI source code
or binaries are contained in this package.
"""

from __future__ import annotations

CONSTITUTIONAL_INVARIANTS: dict[str, bool] = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
    "flight_control_authorized": False,
}

__all__ = ["CONSTITUTIONAL_INVARIANTS"]
