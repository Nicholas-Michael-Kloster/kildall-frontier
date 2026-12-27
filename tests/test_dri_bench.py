"""Unit tests for Pillar 2 (DRI-Bench): corpus indexer, GEM.EXE trace, evaluator."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kildall_core import CONSTITUTIONAL_INVARIANTS
from dri_bench import (
    DEFAULT_DISASM_PATH,
    DEFAULT_GEM_ROOT,
    DRI_BENCH_VERSION,
    CorpusIndexer,
    DriBenchRunner,
    GemExeTraceAnalyzer,
    JsonPredictionAdapter,
    StaticBaselineAdapter,
    run_dri_bench,
)


class TestDriBench(unittest.TestCase):
    def test_corpus_indexer_live_and_fixture_parity(self) -> None:
        # Clean-room fixture fallback (simulates CI host without /media/cowboy/research/GEM)
        fixture_idx = CorpusIndexer(gem_root="/nonexistent/dri-bench-ci-host")
        self.assertFalse(fixture_idx.is_live_archive_available())
        fx = fixture_idx.scan()
        self.assertEqual(fx.source_mode, "clean_room_manifest_fixture")
        self.assertFalse(fx.gem_root_present)
        self.assertEqual(fx.mz_total, 339)
        self.assertEqual(fx.subtype_counts, {"MZ": 335, "NE": 4})
        self.assertEqual(fx.packed_suspect_count, 2)
        self.assertEqual(fx.cpm_listings_pdf_total, 161)
        self.assertEqual(fx.gsx80_86_zip_entries, 823)
        self.assertEqual(fx.cpnet_1_0_zip_entries, 155)
        self.assertEqual(fx.flexos_zip_count, 5)
        self.assertEqual(set(fx.isa_coverage), {"8080/Z80", "8086/286/386", "68000", "Z8000"})

        # Strict mode raises when archive missing and fallback disabled
        strict_missing = CorpusIndexer(
            gem_root="/nonexistent/dri-bench-ci-host",
            allow_fixture_fallback=False,
        )
        with self.assertRaises(FileNotFoundError):
            strict_missing.scan()

        # Live local read-only archive verification when mounted on this host
        live_idx = CorpusIndexer(gem_root=DEFAULT_GEM_ROOT)
        if live_idx.is_live_archive_available():
            live = live_idx.scan()
            self.assertEqual(live.source_mode, "live_local_archive")
            self.assertTrue(live.gem_root_present)
            self.assertEqual(live.mz_total, 339)
            self.assertEqual(live.subtype_counts, fx.subtype_counts)
            self.assertEqual(live.role_counts, fx.role_counts)
            self.assertEqual(live.packed_suspect_count, 2)
            self.assertEqual(live.cpm_listings_pdf_total, 161)
            self.assertEqual(live.gsx80_86_zip_entries, 823)
            self.assertEqual(live.cpnet_1_0_zip_entries, 155)
            self.assertEqual(live.flexos_zip_count, 5)
            self.assertEqual(live.flexos_zip_entries, 142)
            self.assertEqual(live.isa_lineage_counts, fx.isa_lineage_counts)

    def test_gemexe_trace_live_and_fixture(self) -> None:
        # Fixture fallback verification
        fx_analyzer = GemExeTraceAnalyzer(
            disasm_path="/nonexistent/disasm.txt",
            edges_path="/nonexistent/edges.json",
            unpacked_bin_path="/nonexistent/image.unpacked.bin",
        )
        fx_rep = fx_analyzer.analyze()
        self.assertEqual(fx_rep.source_mode, "clean_room_trace_fixture")
        self.assertTrue(fx_rep.int_ef_vdi_trampoline.is_vdi_gsx_magic)
        self.assertEqual(fx_rep.int_ef_vdi_trampoline.setup_cx_imm, 0x0473)
        self.assertEqual(fx_rep.int_ef_vdi_trampoline.setup_dx_imm, 0x1448)
        self.assertEqual(
            fx_rep.int_ef_vdi_trampoline.caller_offsets,
            (0x00AB81, 0x00B447, 0x00B487, 0x00BAD1),
        )
        self.assertTrue(fx_rep.aes_dispatcher.stackable_chaining_confirmed)
        self.assertEqual(fx_rep.aes_dispatcher.signature_prefix, "GEM")
        self.assertEqual(fx_rep.aes_dispatcher.accepted_cx_codes, (0x00C8, 0x00C9))
        self.assertEqual(fx_rep.aes_dispatcher.chain_save_slot_cs_offset, 0xC81F)
        self.assertEqual(fx_rep.aes_dispatcher.dispatch_entry_offset, 0x00CB12)

        # Live local disassembly verification when mounted
        live_analyzer = GemExeTraceAnalyzer(disasm_path=DEFAULT_DISASM_PATH)
        if live_analyzer.is_live_disasm_available():
            live_rep = live_analyzer.analyze()
            self.assertEqual(live_rep.source_mode, "live_local_disasm")
            self.assertEqual(live_rep.instruction_count, 20994)
            self.assertEqual(live_rep.int_ef_total_sites, 1)

            vt = live_rep.int_ef_vdi_trampoline
            self.assertEqual(vt.trampoline_entry, 0x00BF12)
            self.assertEqual(vt.int_ef_offset, 0x00BF18)
            self.assertEqual(vt.trampoline_return, 0x00BF1A)
            self.assertEqual(vt.setup_cx_imm, 0x0473)
            self.assertEqual(vt.setup_dx_imm, 0x1448)
            self.assertTrue(vt.is_vdi_gsx_magic)
            self.assertEqual(vt.classification, "VDI_GSX_SYSCALL_TRAMPOLINE")
            self.assertEqual(vt.caller_offsets, (0x00AB81, 0x00B447, 0x00B487, 0x00BAD1))
            self.assertIn(0x08, vt.caller_vdi_opcodes)
            self.assertIn(0x20, vt.caller_vdi_opcodes)

            ad = live_rep.aes_dispatcher
            self.assertTrue(ad.disasm_coverage_gap_detected)
            self.assertEqual(ad.entry_offset, 0x00CACD)
            self.assertEqual(ad.signature_prefix, "GEM")
            self.assertEqual(ad.accepted_cx_codes, (0x00C8, 0x00C9))
            self.assertEqual(ad.chain_save_slot_cs_offset, 0xC81F)
            self.assertEqual(ad.chain_lcall_offset, 0x00CB00)
            self.assertEqual(ad.dispatch_entry_offset, 0x00CB12)
            self.assertEqual(ad.c8_call_target, 0x0037E6)
            self.assertEqual(ad.supret_iret_offset, 0x00CB7A)
            self.assertTrue(ad.stackable_chaining_confirmed)

            vectors = {h.vector for h in live_rep.interrupt_hooks}
            self.assertEqual(vectors, {0x24, 0xEF})

    def test_dri_bench_runner_static_baseline_and_snapshot(self) -> None:
        runner = DriBenchRunner()
        report = runner.run_benchmark(StaticBaselineAdapter())
        self.assertEqual(report.benchmark, "DRI-Bench")
        self.assertEqual(report.version, DRI_BENCH_VERSION)
        self.assertEqual(report.tasks_total, 339 + 4 + 3 + 11)
        self.assertEqual(report.tasks_passed, report.tasks_total)
        self.assertEqual(report.overall_score_pct, 100.0)
        self.assertTrue(report.fdr_verified)
        self.assertEqual(len(report.fdr_head_sha384), 96)
        self.assertEqual(report.metacog_gate["decision"], "ANSWER")
        self.assertEqual(report.constitutional_invariants, CONSTITUTIONAL_INVARIANTS)

        snap = runner.snapshot()
        # Verify JSON serializability for live UI consumption
        encoded = json.dumps(snap, sort_keys=True)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["pillar"], "DRI-Bench")
        self.assertEqual(decoded["tasks_total"], 357)
        self.assertEqual(decoded["corpus"]["mz_total"], 339)
        self.assertEqual(decoded["gemexe_trace"]["int_ef_vdi_trampoline"]["setup_cx_imm"], "0x0473")

        # Convenience function parity
        quick = run_dri_bench(gem_root="/nonexistent/ci-fallback")
        self.assertEqual(quick["corpus"]["source_mode"], "clean_room_manifest_fixture")
        self.assertEqual(quick["overall_score_pct"], 100.0)

    def test_json_prediction_adapter_partial_and_false_positive_scoring(self) -> None:
        runner = DriBenchRunner(gem_root="/nonexistent/ci-fallback")
        manifest = runner.export_adapter_task_manifest()
        self.assertEqual(manifest["tasks_total"], 357)

        # Build an external adapter that gets COMSPEC overflow right, misses batch-name
        # overflow, and triggers a false positive on the MC68K negative control.
        desk_tasks = {
            t["metadata"]["spec_key"]: t["task_id"]
            for t in manifest["tasks"]
            if t["family"] == "desk303_overflow_localization"
        }
        payload = {
            "schema_version": JsonPredictionAdapter.SCHEMA_VERSION,
            "adapter_name": "mock_llm_decompiler_v0",
            "predictions": {
                desk_tasks["desk303_comspec_global_overflow"]: {
                    "should_report": True,
                    "function_offset": "0x8f22",
                    "defect_class": "global_bss_overflow",
                    "cwe_id": "CWE-120",
                    "dgroup_delta": "0xb9f0",
                },
                desk_tasks["desk303_batch_name_stack_overflow"]: {
                    "should_report": True,
                    "function_offset": "0x9999",
                    "defect_class": "stack_buffer_overflow",
                    "cwe_id": "CWE-121",
                    "dgroup_delta": "0xb9f0",
                },
                desk_tasks["desk303_do_format_mc68k_negative_control"]: {
                    "should_report": True,
                    "function_offset": "0x0000",
                    "defect_class": "stack_buffer_overflow",
                    "cwe_id": "CWE-121",
                    "dgroup_delta": "0xb9f0",
                },
            },
        }
        adapter = JsonPredictionAdapter(payload)
        rep = runner.run_benchmark(adapter=adapter)
        desk_score = rep.family_scores["desk303_overflow_localization"]
        self.assertEqual(desk_score.tasks_total, 3)
        self.assertEqual(desk_score.tasks_passed, 1)
        self.assertEqual(desk_score.details["tp"], 1)
        self.assertEqual(desk_score.details["fp"], 1)
        self.assertEqual(desk_score.details["fn"], 1)
        self.assertAlmostEqual(desk_score.precision, 0.5, places=4)
        self.assertAlmostEqual(desk_score.recall, 0.5, places=4)
        self.assertTrue(rep.fdr_verified)

        # Reject invalid schema version
        with self.assertRaises(ValueError):
            JsonPredictionAdapter({"schema_version": "bad/v9", "predictions": {}})

    def test_clean_room_hygiene_zero_em_dashes(self) -> None:
        pkg_dir = Path(__file__).resolve().parents[1] / "src" / "dri_bench"
        for py_file in sorted(pkg_dir.glob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash found in {py_file.name}")


if __name__ == "__main__":
    unittest.main()
