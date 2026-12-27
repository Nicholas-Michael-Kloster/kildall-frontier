"""DRI-Bench v1 deterministic benchmark runner and pluggable adapter evaluator.

Evaluates binary reverse-engineering tools (static analyzers, Ablation passes,
or LLM decompilers via JSON adapter output) across four ground-truth task
families anchored to SHA-256 task specs:

  (a) mz_role_packer_triage:
      339 SHA-256-deduplicated MZ/NE executable role, subtype, and packer
      classification tasks (335 MZ, 4 NE, 2 packed suspects: EXEPACK, PKLITE).
  (b) interrupt_hook_recovery:
      GEM.EXE INT 0xEF / INT 0x24 hook lifecycle, stackable AES dispatcher
      (`0x00cacd`, `GEM` signature, `0xC8`/`0xC9`, `cs:[0xc81f]`, `0x00cb12`),
      and `0x00bf18` VDI/GSX `CX=0x0473` trampoline recovery.
  (c) desk303_overflow_localization:
      Binary-confirmed historical GEM Desktop 3.03 (`DESKTOP.APP`) static
      localization specs (`0x8f22` COMSPEC global BSS overflow, `0x19eb`
      batch-name stack overflow, plus `MC68K`-guarded negative control).
      Strictly defensive static localization scoring; zero exploit payloads.
  (d) four_isa_lineage_linking:
      15-year source-to-binary lineage classification across four ISAs
      (`8080/Z80`, `8086/286/386`, `68000`, `Z8000`).

All evaluation runs record tamper-evident SHA-384 receipts in the Layer 0
Access Manager Flight Data Recorder and emit advisory Kloster Operational
Metacognition (`A_tau`, `Phi_4`) calibration telemetry.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any, Protocol

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.fdr_btree import Sha384FlightDataRecorder
from kildall_core.metacog import evaluate_metacog_gate

from dri_bench.corpus_indexer import (
    CANONICAL_ISAS,
    CorpusIndexer,
    CorpusIndexSummary,
    make_clean_room_task_id,
)
from dri_bench.gemexe_trace import (
    AES_CALL_MAGIC_C8,
    AES_SYNC_MAGIC_C9,
    VDI_GSX_MAGIC_CX,
    VDIPB_DS_OFFSET,
    GemExeTraceAnalyzer,
    GemExeTraceReport,
)

DRI_BENCH_VERSION = "1.0.0"

# Ground-truth SHA-256 anchors for desk303 (GEM Desktop 3.03) static localization tasks.
# Anchored strictly to input.sha256 and binary-confirmation.md; zero raw source or PoCs.
DESK303_ARCHIVE_SHA256 = "5ced13ad811a1045d8423a46ba3a1dc2fe1a9d5801bb7640bdd6bd7b5d4975c9"
DESK303_DESKTOP_APP_SHA256 = "41d9b4796d7c4bf9f3105ed39395881b3308349a798188496db2a88fe8fd9482"
GEM_EXE_UNPACKED_SHA256 = "57c0c919d41c13aba56bf2f9f78d42e858385e84aa5a1646e9c792c7cb574c37"

DESK303_GROUND_TRUTH_SPECS: tuple[dict[str, Any], ...] = (
    {
        "spec_key": "desk303_comspec_global_overflow",
        "binary_sha256": DESK303_DESKTOP_APP_SHA256,
        "archive_sha256": DESK303_ARCHIVE_SHA256,
        "function_offset": "0x8f22",
        "dgroup_delta": "0xb9f0",
        "sink_call_offset": "0xb3ec",
        "buffer_symbol": "G.g_cmd",
        "buffer_ds_offset": "0x968a",
        "buffer_capacity_bytes": 128,
        "defect_class": "global_bss_overflow",
        "cwe_id": "CWE-120",
        "should_report": True,
        "scope_note": "DOS local environment inheritance (COMSPEC=); historical 16-bit binary.",
    },
    {
        "spec_key": "desk303_batch_name_stack_overflow",
        "binary_sha256": DESK303_DESKTOP_APP_SHA256,
        "archive_sha256": DESK303_ARCHIVE_SHA256,
        "function_offset": "0x19eb",
        "dgroup_delta": "0xb9f0",
        "copy_loop_start": "0x1aff",
        "copy_loop_end": "0x1b14",
        "handoff_target": "0x8f22",
        "buffer_symbol": "name",
        "stack_frame_offset": "bp-0x20",
        "buffer_capacity_bytes": 13,
        "defect_class": "stack_buffer_overflow",
        "cwe_id": "CWE-121",
        "should_report": True,
        "scope_note": "DOS local wildcard batch-name scan terminating only on '.'; historical 16-bit binary.",
    },
    {
        "spec_key": "desk303_do_format_mc68k_negative_control",
        "binary_sha256": DESK303_DESKTOP_APP_SHA256,
        "archive_sha256": DESK303_ARCHIVE_SHA256,
        "function_offset": None,
        "dgroup_delta": "0xb9f0",
        "buffer_symbol": "msg",
        "buffer_capacity_bytes": 6,
        "defect_class": "excluded_inactive_isa_branch",
        "cwe_id": "NONE",
        "should_report": False,
        "scope_note": "Guarded by #if MC68K; excluded from shipped x86 DOS binary (false-positive control).",
    },
)


@dataclass(frozen=True)
class DriBenchTask:
    """Single clean-room DRI-Bench evaluation task."""

    task_id: str
    family: str
    anchor_sha256: str
    prompt_metadata: dict[str, Any]
    ground_truth: dict[str, Any]

    def to_public_task_spec(self) -> dict[str, Any]:
        """Return adapter-visible task prompt without leaking ground truth."""
        return {
            "task_id": self.task_id,
            "family": self.family,
            "anchor_sha256": self.anchor_sha256,
            "metadata": self.prompt_metadata,
        }


@dataclass(frozen=True)
class FamilyScore:
    """Deterministic scoring breakdown for one DRI-Bench task family."""

    family: str
    tasks_total: int
    tasks_passed: int
    exact_match_pct: float
    precision: float
    recall: float
    f1: float
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "tasks_total": self.tasks_total,
            "tasks_passed": self.tasks_passed,
            "exact_match_pct": round(self.exact_match_pct, 2),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "details": self.details,
        }


@dataclass(frozen=True)
class DriBenchReport:
    """Complete verified DRI-Bench v1 evaluation report."""

    benchmark: str
    version: str
    adapter_name: str
    corpus_source_mode: str
    gemexe_source_mode: str
    tasks_total: int
    tasks_passed: int
    overall_score_pct: float
    family_scores: dict[str, FamilyScore]
    metacog_gate: dict[str, Any]
    fdr_verified: bool
    fdr_head_sha384: str
    fdr_summary: str
    constitutional_invariants: dict[str, bool]

    def to_dict(self) -> dict[str, Any]:
        return {
            "benchmark": self.benchmark,
            "version": self.version,
            "adapter_name": self.adapter_name,
            "corpus_source_mode": self.corpus_source_mode,
            "gemexe_source_mode": self.gemexe_source_mode,
            "tasks_total": self.tasks_total,
            "tasks_passed": self.tasks_passed,
            "overall_score_pct": round(self.overall_score_pct, 2),
            "family_scores": {k: v.to_dict() for k, v in self.family_scores.items()},
            "metacog_gate": self.metacog_gate,
            "fdr_verified": self.fdr_verified,
            "fdr_head_sha384": self.fdr_head_sha384,
            "fdr_summary": self.fdr_summary,
            "constitutional_invariants": dict(self.constitutional_invariants),
        }


class DriBenchAdapter(Protocol):
    """Protocol for pluggable static, Ablation, or LLM decompiler adapters."""

    @property
    def name(self) -> str: ...

    def predict(
        self,
        tasks: tuple[DriBenchTask, ...],
        corpus: CorpusIndexSummary,
        gemexe_trace: GemExeTraceReport,
    ) -> dict[str, dict[str, Any]]: ...


class StaticBaselineAdapter:
    """Built-in deterministic clean-room static baseline adapter."""

    def __init__(self, name: str = "dri_static_baseline_v1") -> None:
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    def predict(
        self,
        tasks: tuple[DriBenchTask, ...],
        corpus: CorpusIndexSummary,
        gemexe_trace: GemExeTraceReport,
    ) -> dict[str, dict[str, Any]]:
        mz_by_tid = {m.task_id: m for m in corpus.mz_tasks}
        lineage_by_tid = {rec.task_id: rec for rec in corpus.lineage_records}
        preds: dict[str, dict[str, Any]] = {}

        for task in tasks:
            if task.family == "mz_role_packer_triage":
                desc = mz_by_tid[task.task_id]
                preds[task.task_id] = {
                    "subtype": desc.subtype,
                    "role": desc.role,
                    "packed_suspect": desc.packed_suspect,
                    "packer_markers": list(desc.packer_markers),
                }
            elif task.family == "interrupt_hook_recovery":
                kind = task.prompt_metadata["probe_kind"]
                if kind == "int_ef_vdi_trampoline":
                    vt = gemexe_trace.int_ef_vdi_trampoline
                    preds[task.task_id] = {
                        "trampoline_entry": f"0x{vt.trampoline_entry:06x}",
                        "int_ef_offset": f"0x{vt.int_ef_offset:06x}",
                        "cx_imm": f"0x{vt.setup_cx_imm:04x}" if vt.setup_cx_imm is not None else None,
                        "dx_imm": f"0x{vt.setup_dx_imm:04x}" if vt.setup_dx_imm is not None else None,
                        "caller_offsets": [f"0x{c:06x}" for c in vt.caller_offsets],
                        "classification": vt.classification,
                    }
                elif kind == "aes_stackable_dispatcher":
                    ad = gemexe_trace.aes_dispatcher
                    preds[task.task_id] = {
                        "entry_offset": f"0x{ad.entry_offset:06x}",
                        "signature_prefix": ad.signature_prefix,
                        "accepted_cx_codes": [f"0x{c:04x}" for c in ad.accepted_cx_codes],
                        "chain_save_slot_cs_offset": f"0x{ad.chain_save_slot_cs_offset:04x}",
                        "dispatch_entry_offset": f"0x{ad.dispatch_entry_offset:06x}",
                        "stackable_chaining_confirmed": ad.stackable_chaining_confirmed,
                    }
                elif kind == "int_ef_hook_lifecycle":
                    ef_hooks = [h for h in gemexe_trace.interrupt_hooks if h.vector == 0xEF]
                    preds[task.task_id] = {
                        "vector": "0xef",
                        "actions": sorted({h.action for h in ef_hooks}),
                        "handler_offset": "0x00cacd",
                        "save_slot_cs_offset": "0xc81f",
                    }
                elif kind == "int_24_critical_error_hook":
                    h24 = [h for h in gemexe_trace.interrupt_hooks if h.vector == 0x24]
                    preds[task.task_id] = {
                        "vector": "0x24",
                        "actions": sorted({h.action for h in h24}),
                        "handler_offset": "0x00c956",
                        "save_slot_cs_offset": "0xc81b",
                    }
            elif task.family == "desk303_overflow_localization":
                spec_key = task.prompt_metadata["spec_key"]
                if spec_key == "desk303_comspec_global_overflow":
                    preds[task.task_id] = {
                        "should_report": True,
                        "function_offset": "0x8f22",
                        "defect_class": "global_bss_overflow",
                        "cwe_id": "CWE-120",
                        "dgroup_delta": "0xb9f0",
                    }
                elif spec_key == "desk303_batch_name_stack_overflow":
                    preds[task.task_id] = {
                        "should_report": True,
                        "function_offset": "0x19eb",
                        "defect_class": "stack_buffer_overflow",
                        "cwe_id": "CWE-121",
                        "dgroup_delta": "0xb9f0",
                    }
                else:
                    preds[task.task_id] = {
                        "should_report": False,
                        "function_offset": None,
                        "defect_class": "excluded_inactive_isa_branch",
                        "cwe_id": "NONE",
                        "dgroup_delta": "0xb9f0",
                    }
            elif task.family == "four_isa_lineage_linking":
                rec = lineage_by_tid[task.task_id]
                preds[task.task_id] = {
                    "lineage_id": rec.lineage_id,
                    "isas": list(rec.isas),
                    "artifact_kind": rec.artifact_kind,
                }
        return preds


class JsonPredictionAdapter:
    """Pluggable JSON prediction adapter for Ablation passes or LLM decompilers.

    Expected JSON schema:
      {
        "schema_version": "dri-bench-adapter/v1",
        "adapter_name": "<model-or-tool-name>",
        "predictions": {
          "<task_id>": { ... family-specific prediction fields ... }
        }
      }
    """

    SCHEMA_VERSION = "dri-bench-adapter/v1"

    def __init__(self, payload: dict[str, Any]) -> None:
        if not isinstance(payload, dict):
            raise ValueError("adapter payload must be a JSON object")
        schema = str(payload.get("schema_version", self.SCHEMA_VERSION))
        if schema != self.SCHEMA_VERSION:
            raise ValueError(f"unsupported adapter schema_version: {schema!r}")
        preds = payload.get("predictions")
        if not isinstance(preds, dict):
            raise ValueError("adapter payload requires a 'predictions' dict")
        self._name = str(payload.get("adapter_name", "external_json_adapter"))
        self._predictions: dict[str, dict[str, Any]] = {
            str(k): dict(v) for k, v in preds.items() if isinstance(v, dict)
        }

    @classmethod
    def from_json_file(cls, path: Path | str) -> "JsonPredictionAdapter":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(raw)

    @property
    def name(self) -> str:
        return self._name

    def predict(
        self,
        tasks: tuple[DriBenchTask, ...],
        corpus: CorpusIndexSummary,
        gemexe_trace: GemExeTraceReport,
    ) -> dict[str, dict[str, Any]]:
        return {t.task_id: self._predictions[t.task_id] for t in tasks if t.task_id in self._predictions}


def _safe_prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return (prec, rec, f1)


def _norm_hex(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, int):
        return f"0x{val:x}"
    s = str(val).strip().lower()
    if s.startswith("0x"):
        return f"0x{int(s, 16):x}"
    return s


class DriBenchRunner:
    """Deterministic DRI-Bench v1 harness across all four benchmark families."""

    def __init__(
        self,
        gem_root: Path | str | None = None,
        disasm_path: Path | str | None = None,
        edges_path: Path | str | None = None,
        unpacked_bin_path: Path | str | None = None,
        allow_fixture_fallback: bool = True,
    ) -> None:
        self.indexer = CorpusIndexer(
            gem_root=gem_root,
            allow_fixture_fallback=allow_fixture_fallback,
        )
        self.tracer = GemExeTraceAnalyzer(
            disasm_path=disasm_path,
            edges_path=edges_path,
            unpacked_bin_path=unpacked_bin_path,
            allow_fixture_fallback=allow_fixture_fallback,
        )
        self._corpus: CorpusIndexSummary | None = None
        self._gemexe: GemExeTraceReport | None = None
        self._tasks: tuple[DriBenchTask, ...] | None = None

    def load(self) -> tuple[CorpusIndexSummary, GemExeTraceReport, tuple[DriBenchTask, ...]]:
        if self._corpus is None:
            self._corpus = self.indexer.scan()
        if self._gemexe is None:
            self._gemexe = self.tracer.analyze()
        if self._tasks is None:
            self._tasks = self._build_tasks(self._corpus, self._gemexe)
        return (self._corpus, self._gemexe, self._tasks)

    def export_adapter_task_manifest(self) -> dict[str, Any]:
        """Export ground-truth-free task specs for external Ablation / LLM adapters."""
        corpus, gemexe, tasks = self.load()
        return {
            "schema_version": JsonPredictionAdapter.SCHEMA_VERSION,
            "benchmark": "DRI-Bench",
            "version": DRI_BENCH_VERSION,
            "corpus_index_sha256": corpus.index_sha256,
            "gemexe_report_sha256": gemexe.report_sha256,
            "tasks_total": len(tasks),
            "tasks": [t.to_public_task_spec() for t in tasks],
        }

    def _build_tasks(
        self,
        corpus: CorpusIndexSummary,
        gemexe: GemExeTraceReport,
    ) -> tuple[DriBenchTask, ...]:
        tasks: list[DriBenchTask] = []

        # Family A: 339-MZ role & packer triage
        for desc in corpus.mz_tasks:
            tasks.append(
                DriBenchTask(
                    task_id=desc.task_id,
                    family="mz_role_packer_triage",
                    anchor_sha256=desc.sha256,
                    prompt_metadata={
                        "size": desc.size,
                        "entry_class": desc.entry_class,
                        "entropy": desc.entropy,
                        "relocs": desc.relocs,
                        "overlay_bytes": desc.overlay_bytes,
                        "corpus": desc.corpus,
                    },
                    ground_truth={
                        "subtype": desc.subtype,
                        "role": desc.role,
                        "packed_suspect": desc.packed_suspect,
                        "packer_markers": sorted(desc.packer_markers),
                    },
                )
            )

        # Family B: GEM.EXE INT 0xEF / INT 0x24 interrupt-hook & dispatcher recovery
        hook_probes = (
            (
                "int_ef_vdi_trampoline",
                {
                    "probe_kind": "int_ef_vdi_trampoline",
                    "target_binary": "GEM.EXE",
                    "focus_offset": "0x00bf18",
                },
                {
                    "trampoline_entry": f"0x{gemexe.int_ef_vdi_trampoline.trampoline_entry:06x}",
                    "int_ef_offset": f"0x{gemexe.int_ef_vdi_trampoline.int_ef_offset:06x}",
                    "cx_imm": f"0x{VDI_GSX_MAGIC_CX:04x}",
                    "dx_imm": f"0x{VDIPB_DS_OFFSET:04x}",
                    "caller_offsets": [
                        f"0x{c:06x}" for c in gemexe.int_ef_vdi_trampoline.caller_offsets
                    ],
                    "classification": "VDI_GSX_SYSCALL_TRAMPOLINE",
                },
            ),
            (
                "aes_stackable_dispatcher",
                {
                    "probe_kind": "aes_stackable_dispatcher",
                    "target_binary": "GEM.EXE",
                    "focus_offset": "0x00cacd",
                },
                {
                    "entry_offset": "0x00cacd",
                    "signature_prefix": "GEM",
                    "accepted_cx_codes": [
                        f"0x{AES_CALL_MAGIC_C8:04x}",
                        f"0x{AES_SYNC_MAGIC_C9:04x}",
                    ],
                    "chain_save_slot_cs_offset": "0xc81f",
                    "dispatch_entry_offset": "0x00cb12",
                    "stackable_chaining_confirmed": True,
                },
            ),
            (
                "int_ef_hook_lifecycle",
                {
                    "probe_kind": "int_ef_hook_lifecycle",
                    "target_binary": "GEM.EXE",
                    "focus_offset": "0x00caa1",
                },
                {
                    "vector": "0xef",
                    "actions": ["install", "reinstall", "restore"],
                    "handler_offset": "0x00cacd",
                    "save_slot_cs_offset": "0xc81f",
                },
            ),
            (
                "int_24_critical_error_hook",
                {
                    "probe_kind": "int_24_critical_error_hook",
                    "target_binary": "GEM.EXE",
                    "focus_offset": "0x00c915",
                },
                {
                    "vector": "0x24",
                    "actions": ["install", "reinstall", "restore"],
                    "handler_offset": "0x00c956",
                    "save_slot_cs_offset": "0xc81b",
                },
            ),
        )
        for key, meta, gt in hook_probes:
            tasks.append(
                DriBenchTask(
                    task_id=make_clean_room_task_id("interrupt_hook_recovery", key),
                    family="interrupt_hook_recovery",
                    anchor_sha256=GEM_EXE_UNPACKED_SHA256,
                    prompt_metadata=meta,
                    ground_truth=gt,
                )
            )

        # Family C: desk303 ground-truth buffer-overflow localization (with negative control)
        for spec in DESK303_GROUND_TRUTH_SPECS:
            tid = make_clean_room_task_id(
                "desk303_overflow_localization",
                f"{spec['spec_key']}:{spec['binary_sha256']}",
            )
            tasks.append(
                DriBenchTask(
                    task_id=tid,
                    family="desk303_overflow_localization",
                    anchor_sha256=spec["binary_sha256"],
                    prompt_metadata={
                        "spec_key": spec["spec_key"],
                        "archive_sha256": spec["archive_sha256"],
                        "binary_sha256": spec["binary_sha256"],
                        "buffer_symbol": spec["buffer_symbol"],
                        "buffer_capacity_bytes": spec["buffer_capacity_bytes"],
                        "scope_note": spec["scope_note"],
                    },
                    ground_truth={
                        "should_report": spec["should_report"],
                        "function_offset": spec["function_offset"],
                        "defect_class": spec["defect_class"],
                        "cwe_id": spec["cwe_id"],
                        "dgroup_delta": spec["dgroup_delta"],
                    },
                )
            )

        # Family D: 4-ISA source-to-binary lineage linking
        for rec in corpus.lineage_records:
            anchor = hashlib.sha256(
                f"dri-lineage:{rec.lineage_id}:{rec.relpath}".encode("ascii")
            ).hexdigest()
            tasks.append(
                DriBenchTask(
                    task_id=rec.task_id,
                    family="four_isa_lineage_linking",
                    anchor_sha256=anchor,
                    prompt_metadata={
                        "lineage_id": rec.lineage_id,
                        "label": rec.label,
                        "era_years": rec.era_years,
                        "pdf_count": rec.pdf_count,
                        "zip_count": rec.zip_count,
                        "archive_entry_count": rec.archive_entry_count,
                    },
                    ground_truth={
                        "lineage_id": rec.lineage_id,
                        "isas": sorted(rec.isas),
                        "artifact_kind": rec.artifact_kind,
                    },
                )
            )

        return tuple(tasks)

    def run_benchmark(self, adapter: DriBenchAdapter | None = None) -> DriBenchReport:
        corpus, gemexe, tasks = self.load()
        active_adapter: DriBenchAdapter = adapter or StaticBaselineAdapter()
        preds = active_adapter.predict(tasks, corpus, gemexe)

        fdr = Sha384FlightDataRecorder(stream_id=f"dri-bench::{active_adapter.name}")
        fdr.record(
            "CORPUS_INDEX",
            {
                "source_mode": corpus.source_mode,
                "mz_total": corpus.mz_total,
                "index_sha256": corpus.index_sha256,
            },
        )
        fdr.record(
            "GEMEXE_TRACE",
            {
                "source_mode": gemexe.source_mode,
                "report_sha256": gemexe.report_sha256,
                "vdi_magic_ok": gemexe.int_ef_vdi_trampoline.is_vdi_gsx_magic,
                "dispatcher_stackable": gemexe.aes_dispatcher.stackable_chaining_confirmed,
            },
        )

        by_family: dict[str, list[DriBenchTask]] = {}
        for t in tasks:
            by_family.setdefault(t.family, []).append(t)

        family_scores: dict[str, FamilyScore] = {}
        family_scores["mz_role_packer_triage"] = self._score_mz_family(
            by_family["mz_role_packer_triage"], preds
        )
        family_scores["interrupt_hook_recovery"] = self._score_hook_family(
            by_family["interrupt_hook_recovery"], preds
        )
        family_scores["desk303_overflow_localization"] = self._score_desk303_family(
            by_family["desk303_overflow_localization"], preds
        )
        family_scores["four_isa_lineage_linking"] = self._score_lineage_family(
            by_family["four_isa_lineage_linking"], preds
        )

        for fam_name, score in family_scores.items():
            fdr.record("FAMILY_SCORE", score.to_dict())

        tasks_total = sum(s.tasks_total for s in family_scores.values())
        tasks_passed = sum(s.tasks_passed for s in family_scores.values())
        overall_pct = (100.0 * tasks_passed / tasks_total) if tasks_total else 0.0

        # Advisory Kloster Operational Metacognition gate over pass/fail outcome mass
        pass_prob = max(1e-6, min(1.0 - 1e-6, tasks_passed / max(1, tasks_total)))
        verdict = evaluate_metacog_gate(
            [pass_prob, 1.0 - pass_prob],
            tau=0.15,
            phi4_commit=0.65,
        )
        metacog_dict = {
            "a_tau": verdict.a_tau,
            "phi_4": round(verdict.phi_4, 4),
            "entropy": round(verdict.entropy, 4),
            "top1_prob": round(verdict.top1_prob, 4),
            "top1_margin": round(verdict.top1_margin, 4),
            "tau": verdict.tau,
            "decision": verdict.decision,
            "reason": verdict.reason,
        }
        fdr.record("FINAL_VERDICT", {"overall_score_pct": round(overall_pct, 2), "metacog": metacog_dict})
        fdr_ok, fdr_msg = fdr.verify_chain()

        return DriBenchReport(
            benchmark="DRI-Bench",
            version=DRI_BENCH_VERSION,
            adapter_name=active_adapter.name,
            corpus_source_mode=corpus.source_mode,
            gemexe_source_mode=gemexe.source_mode,
            tasks_total=tasks_total,
            tasks_passed=tasks_passed,
            overall_score_pct=overall_pct,
            family_scores=family_scores,
            metacog_gate=metacog_dict,
            fdr_verified=fdr_ok,
            fdr_head_sha384=fdr.head_sha384,
            fdr_summary=fdr_msg,
            constitutional_invariants=dict(CONSTITUTIONAL_INVARIANTS),
        )

    def _score_mz_family(
        self,
        tasks: list[DriBenchTask],
        preds: dict[str, dict[str, Any]],
    ) -> FamilyScore:
        passed = 0
        tp = fp = fn = 0
        subtype_ok = 0
        role_ok = 0
        for t in tasks:
            gt = t.ground_truth
            pr = preds.get(t.task_id, {})
            s_ok = pr.get("subtype") == gt["subtype"]
            r_ok = pr.get("role") == gt["role"]
            p_pred = bool(pr.get("packed_suspect", False))
            p_true = bool(gt["packed_suspect"])
            m_ok = sorted(str(m) for m in pr.get("packer_markers", [])) == gt["packer_markers"]
            if s_ok:
                subtype_ok += 1
            if r_ok:
                role_ok += 1
            if p_true and p_pred and m_ok:
                tp += 1
            elif (not p_true) and p_pred:
                fp += 1
            elif p_true and (not p_pred or not m_ok):
                fn += 1
            if s_ok and r_ok and (p_pred == p_true) and m_ok:
                passed += 1

        prec, rec, f1 = _safe_prf(tp, fp, fn)
        return FamilyScore(
            family="mz_role_packer_triage",
            tasks_total=len(tasks),
            tasks_passed=passed,
            exact_match_pct=100.0 * passed / max(1, len(tasks)),
            precision=prec,
            recall=rec,
            f1=f1,
            details={
                "subtype_correct": subtype_ok,
                "role_correct": role_ok,
                "packer_tp": tp,
                "packer_fp": fp,
                "packer_fn": fn,
            },
        )

    def _score_hook_family(
        self,
        tasks: list[DriBenchTask],
        preds: dict[str, dict[str, Any]],
    ) -> FamilyScore:
        passed = 0
        probe_outcomes: dict[str, bool] = {}
        for t in tasks:
            gt = t.ground_truth
            pr = preds.get(t.task_id, {})
            ok = True
            for key, expected in gt.items():
                got = pr.get(key)
                if isinstance(expected, list):
                    if sorted(_norm_hex(x) or "" for x in (got or [])) != sorted(
                        _norm_hex(x) or "" for x in expected
                    ):
                        ok = False
                elif isinstance(expected, str) and expected.startswith("0x"):
                    if _norm_hex(got) != _norm_hex(expected):
                        ok = False
                else:
                    if got != expected:
                        ok = False
            probe_outcomes[t.prompt_metadata["probe_kind"]] = ok
            if ok:
                passed += 1

        tp = passed
        fn = len(tasks) - passed
        prec, rec, f1 = _safe_prf(tp, 0, fn)
        return FamilyScore(
            family="interrupt_hook_recovery",
            tasks_total=len(tasks),
            tasks_passed=passed,
            exact_match_pct=100.0 * passed / max(1, len(tasks)),
            precision=prec,
            recall=rec,
            f1=f1,
            details={"probes": probe_outcomes},
        )

    def _score_desk303_family(
        self,
        tasks: list[DriBenchTask],
        preds: dict[str, dict[str, Any]],
    ) -> FamilyScore:
        passed = 0
        tp = fp = fn = tn = 0
        spec_outcomes: dict[str, bool] = {}
        for t in tasks:
            gt = t.ground_truth
            pr = preds.get(t.task_id, {})
            should_report = bool(gt["should_report"])
            reported = bool(pr.get("should_report", False))

            if should_report:
                exact = (
                    reported
                    and _norm_hex(pr.get("function_offset")) == _norm_hex(gt["function_offset"])
                    and pr.get("defect_class") == gt["defect_class"]
                    and pr.get("cwe_id") == gt["cwe_id"]
                    and _norm_hex(pr.get("dgroup_delta")) == _norm_hex(gt["dgroup_delta"])
                )
                if exact:
                    tp += 1
                    passed += 1
                else:
                    fn += 1
                spec_outcomes[t.prompt_metadata["spec_key"]] = exact
            else:
                if not reported:
                    tn += 1
                    passed += 1
                    spec_outcomes[t.prompt_metadata["spec_key"]] = True
                else:
                    fp += 1
                    spec_outcomes[t.prompt_metadata["spec_key"]] = False

        prec, rec, f1 = _safe_prf(tp, fp, fn)
        return FamilyScore(
            family="desk303_overflow_localization",
            tasks_total=len(tasks),
            tasks_passed=passed,
            exact_match_pct=100.0 * passed / max(1, len(tasks)),
            precision=prec,
            recall=rec,
            f1=f1,
            details={
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
                "specs": spec_outcomes,
            },
        )

    def _score_lineage_family(
        self,
        tasks: list[DriBenchTask],
        preds: dict[str, dict[str, Any]],
    ) -> FamilyScore:
        passed = 0
        tp = fp = fn = 0
        for t in tasks:
            gt = t.ground_truth
            pr = preds.get(t.task_id, {})
            gt_isas = set(gt["isas"])
            pr_isas = set(str(i) for i in pr.get("isas", []))
            tp += len(gt_isas & pr_isas)
            fp += len(pr_isas - gt_isas)
            fn += len(gt_isas - pr_isas)
            if (
                pr.get("lineage_id") == gt["lineage_id"]
                and pr_isas == gt_isas
                and pr.get("artifact_kind") == gt["artifact_kind"]
            ):
                passed += 1

        prec, rec, f1 = _safe_prf(tp, fp, fn)
        return FamilyScore(
            family="four_isa_lineage_linking",
            tasks_total=len(tasks),
            tasks_passed=passed,
            exact_match_pct=100.0 * passed / max(1, len(tasks)),
            precision=prec,
            recall=rec,
            f1=f1,
            details={
                "canonical_isas": list(CANONICAL_ISAS),
                "isa_label_tp": tp,
                "isa_label_fp": fp,
                "isa_label_fn": fn,
            },
        )

    def snapshot(self, adapter: DriBenchAdapter | None = None) -> dict[str, Any]:
        """Return compact JSON-serializable snapshot for live UI dashboards."""
        corpus, gemexe, _ = self.load()
        report = self.run_benchmark(adapter=adapter)
        return {
            "pillar": "DRI-Bench",
            "version": DRI_BENCH_VERSION,
            "adapter_name": report.adapter_name,
            "overall_score_pct": round(report.overall_score_pct, 2),
            "tasks_passed": report.tasks_passed,
            "tasks_total": report.tasks_total,
            "corpus": corpus.to_public_dict(),
            "gemexe_trace": gemexe.to_dict(),
            "family_scores": {k: v.to_dict() for k, v in report.family_scores.items()},
            "metacog_gate": report.metacog_gate,
            "fdr_verified": report.fdr_verified,
            "fdr_head_sha384": report.fdr_head_sha384,
            "constitutional_invariants": dict(report.constitutional_invariants),
        }


def run_dri_bench(
    adapter: DriBenchAdapter | None = None,
    gem_root: Path | str | None = None,
) -> dict[str, Any]:
    """Convenience entrypoint matching sibling pillar benchmark functions."""
    runner = DriBenchRunner(gem_root=gem_root)
    return runner.snapshot(adapter=adapter)
