"""Pillar 5 (GEM-Proof): Self-verifying .vdi-proof scientific figure containers.

Combines:
  - AccessManagerBTree deterministic tabular data index (kildall_core.fdr_btree)
  - Deterministic monochrome Halbwachs-style 15-bit integer VDI plot compiler
    for bar and line scientific plots (kildall_core.vdi_ndc)
  - Clean-room monochrome SVG exporter (zero <ellipse> tags, #111111 on #FFFFFF)
  - Four-receipt SHA-384 proof container (data_hash, recipe_hash, vdi_hash,
    bundle_hash) with full independent recomputation verification and 1-NDC-unit
    tamper demonstration
"""

from __future__ import annotations

from .format import (
    FORMAT_VERSION,
    SUPPORTED_PLOT_TYPES,
    PlotRecipe,
    ProofReceipts,
    VdiProofBundle,
    build_data_btree,
    canonical_json_bytes,
    compute_bundle_hash,
    hash_btree_data,
    sha384_hex,
)
from .plotter import (
    PLOT_X0,
    PLOT_X1,
    PLOT_Y0,
    PLOT_Y1,
    build_sample_bar_proof,
    build_sample_line_proof,
    build_vdi_proof,
    compile_plot_vdi,
    render_vdi_to_svg,
)
from .verifier import (
    ProofVerificationResult,
    run_gem_proof_benchmark,
    tamper_demo,
    verify_vdi_proof,
)

__all__ = [
    "FORMAT_VERSION",
    "PLOT_X0",
    "PLOT_X1",
    "PLOT_Y0",
    "PLOT_Y1",
    "SUPPORTED_PLOT_TYPES",
    "PlotRecipe",
    "ProofReceipts",
    "ProofVerificationResult",
    "VdiProofBundle",
    "build_data_btree",
    "build_sample_bar_proof",
    "build_sample_line_proof",
    "build_vdi_proof",
    "canonical_json_bytes",
    "compile_plot_vdi",
    "compute_bundle_hash",
    "hash_btree_data",
    "render_vdi_to_svg",
    "run_gem_proof_benchmark",
    "sha384_hex",
    "tamper_demo",
    "verify_vdi_proof",
]
