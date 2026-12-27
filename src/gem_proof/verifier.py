"""Independent .vdi-proof verifier and 1-NDC-unit tamper demonstration.

Verification protocol (`verify_vdi_proof`):
  1. Validate every stored VDI opcode uses integer 15-bit NDC coordinates [0, 32767].
  2. Independently reconstruct the AccessManagerBTree data index from sealed records
     and verify B-tree metadata + SHA-384 data_hash.
  3. Recompute SHA-384 recipe_hash from the deterministic PlotRecipe.
  4. Independently re-execute `compile_plot_vdi` from the sealed B-tree data and
     recipe to regenerate the exact integer VDI opcode stream.
  5. Verify bit-for-bit equality between stored and regenerated VDI opcodes,
     stored vdi_hash, regenerated vdi_hash, and composite SHA-384 bundle_hash.

Even a 1-NDC-unit vertex tamper (1 / 32767 of axis span) or a single-digit data
edit is caught deterministically, even if an adversary attempts to re-hash
vdi_hash and bundle_hash without modifying the sealed B-tree records.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.vdi_ndc import NDC_MAX, OP_V_PLINE, verify_vdi_stream

from .format import (
    FORMAT_VERSION,
    VdiProofBundle,
    canonical_json_bytes,
    compute_bundle_hash,
    hash_btree_data,
    sha384_hex,
)
from .plotter import (
    build_sample_bar_proof,
    build_sample_line_proof,
    compile_plot_vdi,
    render_vdi_to_svg,
)


@dataclass(frozen=True)
class ProofVerificationResult:
    """Structured result emitted by `verify_vdi_proof`."""

    valid: bool
    checks: dict[str, bool]
    errors: tuple[str, ...]
    first_diff: dict[str, Any] | None
    recomputed_receipts: dict[str, str]
    claimed_receipts: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checks": dict(self.checks),
            "errors": list(self.errors),
            "first_diff": copy.deepcopy(self.first_diff),
            "recomputed_receipts": dict(self.recomputed_receipts),
            "claimed_receipts": dict(self.claimed_receipts),
        }


def _find_first_vdi_diff(
    expected_ops: list[dict[str, Any]],
    actual_ops: list[dict[str, Any]],
) -> dict[str, Any] | None:
    n = min(len(expected_ops), len(actual_ops))
    for idx in range(n):
        exp = expected_ops[idx]
        act = actual_ops[idx]
        if exp == act:
            continue
        if exp.get("op") != act.get("op"):
            return {
                "op_index": idx,
                "field": "op",
                "expected": exp.get("op"),
                "actual": act.get("op"),
            }
        exp_pts = exp.get("pts", [])
        act_pts = act.get("pts", [])
        if exp_pts != act_pts:
            m = min(len(exp_pts), len(act_pts))
            for c_idx in range(m):
                if exp_pts[c_idx] != act_pts[c_idx]:
                    delta = (
                        act_pts[c_idx] - exp_pts[c_idx]
                        if isinstance(act_pts[c_idx], int) and isinstance(exp_pts[c_idx], int)
                        else None
                    )
                    return {
                        "op_index": idx,
                        "op": exp.get("op"),
                        "field": "pts",
                        "coord_index": c_idx,
                        "expected": exp_pts[c_idx],
                        "actual": act_pts[c_idx],
                        "delta_ndc": delta,
                    }
            return {
                "op_index": idx,
                "op": exp.get("op"),
                "field": "pts_len",
                "expected": len(exp_pts),
                "actual": len(act_pts),
            }
        return {
            "op_index": idx,
            "op": exp.get("op"),
            "field": "record",
            "expected": exp,
            "actual": act,
        }
    if len(expected_ops) != len(actual_ops):
        return {
            "op_index": n,
            "field": "op_count",
            "expected": len(expected_ops),
            "actual": len(actual_ops),
        }
    return None


def verify_vdi_proof(bundle_or_dict: VdiProofBundle | dict[str, Any]) -> ProofVerificationResult:
    """Independently verify a .vdi-proof container via B-tree rebuild and VDI recomputation."""
    bundle = (
        bundle_or_dict
        if isinstance(bundle_or_dict, VdiProofBundle)
        else VdiProofBundle.from_dict(bundle_or_dict)
    )
    errors: list[str] = []
    claimed = bundle.receipts.to_dict()

    # 1. Validate stored VDI opcode stream is strictly integer 15-bit NDC
    stored_ops = list(bundle.vdi_ops)
    stream_ok, stream_msg = verify_vdi_stream(stored_ops)
    if not stream_ok:
        errors.append(f"invalid VDI stream: {stream_msg}")

    # 2. Rebuild AccessManagerBTree independently and verify data_hash
    try:
        btree = bundle.build_btree()
        recomputed_data_hash = hash_btree_data(btree)
        btree_meta_ok = (
            btree.nokeys() == int(bundle.btree_meta.get("nokeys", -1))
            and (btree.frskey()[0] if btree.frskey() is not None else None)
            == bundle.btree_meta.get("first_key")
            and (btree.laskey()[0] if btree.laskey() is not None else None)
            == bundle.btree_meta.get("last_key")
        )
        if not btree_meta_ok:
            errors.append("AccessManagerBTree metadata mismatch")
    except Exception as exc:
        btree = None
        recomputed_data_hash = ""
        btree_meta_ok = False
        errors.append(f"AccessManagerBTree rebuild failed: {exc}")

    data_hash_ok = bool(recomputed_data_hash) and (recomputed_data_hash == bundle.receipts.data_hash)
    if not data_hash_ok:
        errors.append("SHA-384 data_hash mismatch")

    # 3. Recompute recipe_hash
    recomputed_recipe_hash = bundle.recipe.sha384()
    recipe_hash_ok = recomputed_recipe_hash == bundle.receipts.recipe_hash
    if not recipe_hash_ok:
        errors.append("SHA-384 recipe_hash mismatch")

    # 4. Re-execute deterministic plot recipe from sealed B-tree data
    stored_vdi_hash = sha384_hex(canonical_json_bytes(stored_ops))
    first_diff: dict[str, Any] | None = None
    if btree is not None:
        try:
            ordered_items = btree.items()
            rebuilt_dl, _ = compile_plot_vdi(ordered_items, bundle.recipe)
            expected_ops = rebuilt_dl.finalize()
            recomputed_vdi_hash = sha384_hex(canonical_json_bytes(expected_ops))
            bit_exact = expected_ops == stored_ops
            if not bit_exact:
                first_diff = _find_first_vdi_diff(expected_ops, stored_ops)
                errors.append(f"regenerated VDI opcodes differ from stored stream: {first_diff}")
        except Exception as exc:
            expected_ops = []
            recomputed_vdi_hash = ""
            bit_exact = False
            errors.append(f"plot recipe recomputation failed: {exc}")
    else:
        expected_ops = []
        recomputed_vdi_hash = ""
        bit_exact = False

    vdi_hash_ok = (
        stored_vdi_hash == bundle.receipts.vdi_hash
        and recomputed_vdi_hash == bundle.receipts.vdi_hash
    )
    if not vdi_hash_ok:
        errors.append("SHA-384 vdi_hash mismatch")

    # 5. Recompute composite bundle_hash
    recomputed_bundle_hash = compute_bundle_hash(
        format_version=bundle.format_version,
        data_hash=recomputed_data_hash,
        recipe_hash=recomputed_recipe_hash,
        vdi_hash=recomputed_vdi_hash,
        record_count=len(bundle.records),
        op_count=len(expected_ops) if expected_ops else len(stored_ops),
    )
    bundle_hash_ok = (
        bundle.format_version == FORMAT_VERSION
        and recomputed_bundle_hash == bundle.receipts.bundle_hash
    )
    if not bundle_hash_ok:
        errors.append("SHA-384 bundle_hash mismatch")

    checks = {
        "stream_valid": stream_ok,
        "btree_meta_match": btree_meta_ok,
        "data_hash_match": data_hash_ok,
        "recipe_hash_match": recipe_hash_ok,
        "vdi_hash_match": vdi_hash_ok,
        "vdi_recompute_bit_exact": bit_exact,
        "bundle_hash_match": bundle_hash_ok,
    }
    valid = all(checks.values()) and len(errors) == 0

    return ProofVerificationResult(
        valid=valid,
        checks=checks,
        errors=tuple(errors),
        first_diff=first_diff,
        recomputed_receipts={
            "data_hash": recomputed_data_hash,
            "recipe_hash": recomputed_recipe_hash,
            "vdi_hash": recomputed_vdi_hash,
            "bundle_hash": recomputed_bundle_hash,
        },
        claimed_receipts=claimed,
    )


def tamper_demo(
    bundle_or_dict: VdiProofBundle | dict[str, Any],
    delta_ndc: int = 1,
) -> dict[str, Any]:
    """Clone a valid .vdi-proof bundle, shift 1 VDI polyline coordinate by +1 NDC,
    and verify `verify_vdi_proof` rejects both the naive edit and a re-sealed forgery.
    """
    if delta_ndc == 0:
        raise ValueError("delta_ndc must be non-zero")
    bundle = (
        bundle_or_dict
        if isinstance(bundle_or_dict, VdiProofBundle)
        else VdiProofBundle.from_dict(bundle_or_dict)
    )
    orig_result = verify_vdi_proof(bundle)
    if not orig_result.valid:
        raise ValueError(f"tamper_demo requires a valid input bundle: {orig_result.errors}")

    cloned = bundle.to_dict()
    vdi_ops = cloned["vdi_ops"]

    # Prefer a multi-vertex data polyline (len(pts) > 4, e.g. line curve or bar outline)
    # scanning from the end so the +1 NDC shift hits a plotted vertex rather than the outer frame.
    target_op_idx: int | None = None
    for idx in range(len(vdi_ops) - 1, -1, -1):
        op = vdi_ops[idx]
        if op.get("op") == OP_V_PLINE and len(op.get("pts", [])) > 4:
            target_op_idx = idx
            break
    if target_op_idx is None:
        for idx in range(len(vdi_ops) - 1, -1, -1):
            op = vdi_ops[idx]
            if op.get("op") == OP_V_PLINE and len(op.get("pts", [])) >= 4:
                target_op_idx = idx
                break
    if target_op_idx is None:
        raise ValueError("bundle contains no V_PLINE opcode to tamper")

    pts = vdi_ops[target_op_idx]["pts"]
    # Shift the Y coordinate of vertex 1 (index 3) by +delta_ndc (fallback -delta_ndc if at ceiling)
    coord_idx = 3 if len(pts) >= 4 else 1
    orig_coord = int(pts[coord_idx])
    applied_delta = delta_ndc if (0 <= orig_coord + delta_ndc <= NDC_MAX) else -delta_ndc
    tampered_coord = orig_coord + applied_delta
    pts[coord_idx] = tampered_coord

    tampered_bundle = VdiProofBundle.from_dict(cloned)
    tampered_result = verify_vdi_proof(tampered_bundle)

    # Also test a stronger forgery where an attacker updates vdi_hash and bundle_hash
    # without touching the sealed B-tree data: recomputation MUST still reject it!
    forged_dict = copy.deepcopy(cloned)
    forged_vdi_hash = sha384_hex(canonical_json_bytes(forged_dict["vdi_ops"]))
    forged_dict["receipts"]["vdi_hash"] = forged_vdi_hash
    forged_dict["receipts"]["bundle_hash"] = compute_bundle_hash(
        format_version=forged_dict["format_version"],
        data_hash=forged_dict["receipts"]["data_hash"],
        recipe_hash=forged_dict["receipts"]["recipe_hash"],
        vdi_hash=forged_vdi_hash,
        record_count=len(forged_dict["records"]),
        op_count=len(forged_dict["vdi_ops"]),
    )
    forged_result = verify_vdi_proof(forged_dict)

    return {
        "original_valid": orig_result.valid,
        "tampered_valid": tampered_result.valid,
        "tamper_detected": not tampered_result.valid,
        "resealed_forgery_rejected": not forged_result.valid,
        "tampered_op_index": target_op_idx,
        "coord_index": coord_idx,
        "original_coord": orig_coord,
        "tampered_coord": tampered_coord,
        "delta_ndc": applied_delta,
        "verification": tampered_result.to_dict(),
        "forged_verification": forged_result.to_dict(),
        "tampered_bundle": tampered_bundle.to_dict(),
    }


def run_gem_proof_benchmark() -> dict[str, Any]:
    """Run deterministic end-to-end verification and tamper benchmarks on bar & line figures."""
    bar_bundle = build_sample_bar_proof()
    line_bundle = build_sample_line_proof()

    bar_ver = verify_vdi_proof(bar_bundle)
    line_ver = verify_vdi_proof(line_bundle)
    bar_tamper = tamper_demo(bar_bundle, delta_ndc=1)
    line_tamper = tamper_demo(line_bundle, delta_ndc=1)

    bar_svg = render_vdi_to_svg(bar_bundle)
    line_svg = render_vdi_to_svg(line_bundle)

    # Test single-cell data tamper detection
    data_tampered = bar_bundle.to_dict()
    data_tampered["records"][0]["row"]["score"] = 99.9
    data_ver = verify_vdi_proof(data_tampered)

    return {
        "format_version": FORMAT_VERSION,
        "bar_valid": bar_ver.valid,
        "bar_op_count": len(bar_bundle.vdi_ops),
        "bar_bundle_hash": bar_bundle.receipts.bundle_hash,
        "line_valid": line_ver.valid,
        "line_op_count": len(line_bundle.vdi_ops),
        "line_bundle_hash": line_bundle.receipts.bundle_hash,
        "bar_1ndc_tamper_rejected": bar_tamper["tamper_detected"],
        "bar_resealed_forgery_rejected": bar_tamper["resealed_forgery_rejected"],
        "line_1ndc_tamper_rejected": line_tamper["tamper_detected"],
        "line_resealed_forgery_rejected": line_tamper["resealed_forgery_rejected"],
        "data_edit_rejected": not data_ver.valid,
        "svg_zero_ellipse": (
            "<ellipse" not in bar_svg.lower() and "<ellipse" not in line_svg.lower()
        ),
        "svg_zero_em_dash": ("\u2014" not in bar_svg and "\u2014" not in line_svg),
        "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
    }
