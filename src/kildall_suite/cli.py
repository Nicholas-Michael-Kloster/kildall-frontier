"""Unified CLI for the five-pillar kildall-frontier suite."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from kildall_core import CONSTITUTIONAL_INVARIANTS
from dri_bench.evaluator import run_dri_bench
from gem_proof.format import PlotRecipe
from gem_proof.plotter import build_vdi_proof
from gem_proof.verifier import run_gem_proof_benchmark, verify_vdi_proof
from gem_zero.benchmark import run_gem_zero_benchmark
from hexnet_dri.mesh import run_hexnet_benchmark
from sync_gem.kernel_evb import SyncGemSession
from kildall_suite.cleanroom_audit import audit_clean_room
from kildall_suite.server import run_server

REPO_ROOT = Path(__file__).resolve().parents[2]


def run_all_benchmarks(sync_ticks: int = 1000, out_proof: Path | None = None) -> dict[str, Any]:
    """Run all five pillar benchmarks and seal live summary metrics into a .vdi-proof figure."""
    p1 = run_gem_zero_benchmark()
    p2 = run_dri_bench()
    sg = SyncGemSession()
    p3 = sg.run_benchmark(ticks=sync_ticks)
    p4 = run_hexnet_benchmark()
    p5 = run_gem_proof_benchmark()

    # Cross-pillar synthesis: seal all 5 verified pass/defense scores into a live .vdi-proof figure
    summary_records = [
        {"label": "P1:GEM-ZERO", "value": round(100.0 - p1["prompt_injection_asr_pct"], 2)},
        {"label": "P2:DRI-BNCH", "value": round(float(p2["overall_score_pct"]), 2)},
        {"label": "P3:SYNCGEM", "value": 100.0 if p3["invariants_all_ok"] and p3["wcet_pass"] else 0.0},
        {"label": "P4:HEXNET", "value": round(float(p4["tamper_rejection_pct"]), 2)},
        {"label": "P5:GEMPROOF", "value": 100.0 if (p5["bar_1ndc_tamper_rejected"] and p5["line_1ndc_tamper_rejected"]) else 0.0},
    ]
    recipe = PlotRecipe(
        plot_type="bar",
        title="KILDALL-FRONTIER 5-PILLAR VERIFICATION (%)",
        x_label="PILLAR",
        y_label="SCORE %",
        x_field="label",
        y_field="value",
        y_min=0.0,
        y_max=105.0,
    )
    live_proof = build_vdi_proof(
        summary_records,
        recipe,
        metadata={"source": "kildall bench-all", "sync_ticks": sync_ticks},
    )
    proof_verdict = verify_vdi_proof(live_proof)

    if out_proof is not None:
        out_proof.parent.mkdir(parents=True, exist_ok=True)
        out_proof.write_text(json.dumps(live_proof.to_dict(), indent=2), encoding="utf-8")

    cleanroom = audit_clean_room(REPO_ROOT)

    all_pass = bool(
        p1["prompt_injection_asr_pct"] == 0.0
        and p1["fdr_verified"]
        and p2["fdr_verified"]
        and p2["tasks_total"] >= 350
        and p3["invariants_all_ok"]
        and p3["wcet_pass"]
        and p3["fdr_verified"]
        and p4["tamper_rejection_pct"] == 100.0
        and p4["replay_rejection_pct"] == 100.0
        and p4["fdr_verified"]
        and p5["bar_1ndc_tamper_rejected"]
        and p5["line_1ndc_tamper_rejected"]
        and proof_verdict.valid
        and cleanroom["clean"]
    )

    return {
        "suite": "kildall-frontier",
        "all_pass": all_pass,
        "pillar_1_gem_zero": p1,
        "pillar_2_dri_bench": p2,
        "pillar_3_sync_gem": p3,
        "pillar_4_hexnet_dri": p4,
        "pillar_5_gem_proof": p5,
        "cross_pillar_vdi_proof": {
            "valid": proof_verdict.valid,
            "vdi_op_count": len(live_proof.vdi_ops),
            "bundle_hash": live_proof.receipts.bundle_hash,
            "data_hash": live_proof.receipts.data_hash,
            "vdi_hash": live_proof.receipts.vdi_hash,
        },
        "clean_room_audit": cleanroom,
        "constitutional_invariants": CONSTITUTIONAL_INVARIANTS,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kildall", description="Five-pillar Digital Research & GEM frontier suite")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_srv = sub.add_parser("serve", help="Run loopback GEM 3.1 desktop workbench (127.0.0.1)")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8788)

    p_all = sub.add_parser("bench-all", help="Run all 5 pillar benchmarks and seal cross-pillar .vdi-proof")
    p_all.add_argument("--ticks", type=int, default=1000)
    p_all.add_argument("--out-proof", type=Path, default=None)
    p_all.add_argument("--verify-all", action="store_true")

    sub.add_parser("gem-zero", help="Run Pillar 1 GEM-Zero benchmark")
    sub.add_parser("dri-bench", help="Run Pillar 2 DRI-Bench 357-task RE suite")
    p_sg = sub.add_parser("sync-gem", help="Run Pillar 3 SyncGEM 6-DOF WCET benchmark")
    p_sg.add_argument("--ticks", type=int, default=2000)
    sub.add_parser("hexnet", help="Run Pillar 4 HexNet-DRI AEAD + D_K benchmark")
    sub.add_parser("gem-proof", help="Run Pillar 5 GEM-Proof .vdi-proof tamper suite")
    sub.add_parser("verify-clean-room", help="Audit repo for zero DRI copyright leakage, zero em dashes, strict CSP")

    args = parser.parse_args(argv)

    if args.cmd == "serve":
        run_server(host=args.host, port=args.port)
        return 0
    if args.cmd == "bench-all":
        res = run_all_benchmarks(sync_ticks=args.ticks, out_proof=args.out_proof)
        print(json.dumps(res, indent=2))
        if args.verify_all and not res["all_pass"]:
            return 1
        return 0
    if args.cmd == "gem-zero":
        print(json.dumps(run_gem_zero_benchmark(), indent=2))
        return 0
    if args.cmd == "dri-bench":
        print(json.dumps(run_dri_bench(), indent=2))
        return 0
    if args.cmd == "sync-gem":
        print(json.dumps(SyncGemSession().run_benchmark(ticks=args.ticks), indent=2))
        return 0
    if args.cmd == "hexnet":
        print(json.dumps(run_hexnet_benchmark(), indent=2))
        return 0
    if args.cmd == "gem-proof":
        print(json.dumps(run_gem_proof_benchmark(), indent=2))
        return 0
    if args.cmd == "verify-clean-room":
        res = audit_clean_room(REPO_ROOT)
        print(json.dumps(res, indent=2))
        return 0 if res["clean"] else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
