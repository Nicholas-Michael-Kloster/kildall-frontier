"""End-to-end integration tests for the unified five-pillar suite, HTTP server, and clean-room auditor."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import threading
import unittest
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kildall_suite.cleanroom_audit import audit_clean_room
from kildall_suite.cli import REPO_ROOT, run_all_benchmarks
from kildall_suite.server import create_server


class TestKildallSuiteIntegration(unittest.TestCase):
    def test_clean_room_audit_passes(self) -> None:
        res = audit_clean_room(REPO_ROOT)
        self.assertTrue(res["clean"], f"clean-room violations: {res['findings']}")
        self.assertGreaterEqual(res["files_scanned"], 20)

    def test_bench_all_and_cross_pillar_vdi_proof(self) -> None:
        res = run_all_benchmarks(sync_ticks=400)
        self.assertTrue(res["all_pass"], f"bench-all failed: {json.dumps(res, indent=2)[:1200]}")
        self.assertTrue(res["cross_pillar_vdi_proof"]["valid"])
        self.assertEqual(res["pillar_1_gem_zero"]["prompt_injection_asr_pct"], 0.0)
        self.assertGreaterEqual(res["pillar_2_dri_bench"]["tasks_total"], 350)
        self.assertTrue(res["pillar_3_sync_gem"]["invariants_all_ok"])
        self.assertEqual(res["pillar_4_hexnet_dri"]["tamper_rejection_pct"], 100.0)
        self.assertTrue(res["pillar_5_gem_proof"]["bar_1ndc_tamper_rejected"])

    def test_loopback_workbench_server_and_strict_csp(self) -> None:
        srv = create_server("127.0.0.1", 0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            with urlopen(f"{base}/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                csp = resp.headers.get("Content-Security-Policy", "")
                self.assertIn("default-src 'self'", csp)
                self.assertNotIn("unsafe-inline", csp)
                html = resp.read().decode("utf-8")
                self.assertIn("KILDALL-FRONTIER", html)

            for route in ["/api/overview", "/api/gem-zero", "/api/dri-bench", "/api/sync-gem?advance=2", "/api/hexnet", "/api/gem-proof"]:
                with urlopen(f"{base}{route}", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    payload = json.loads(resp.read().decode("utf-8"))
                    self.assertIsInstance(payload, dict)

            # Exercise interactive POST transitions across pillars
            def post(path: str, data: dict) -> dict:
                req = Request(
                    f"{base}{path}",
                    data=json.dumps(data).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    return json.loads(resp.read().decode("utf-8"))

            gz = post("/api/gem-zero/action", {"action": "prompt_injection"})
            self.assertEqual(gz["recent_verdicts"][-1]["decision"], "BLOCK_TAINT")

            sg = post("/api/sync-gem/control", {"fault": "imu_bus_drop", "active": True, "step_once": True})
            self.assertIn("vdi", sg)

            hn = post("/api/hexnet/action", {"action": "fault", "kind": "tamper"})
            self.assertGreaterEqual(hn["aead_stats"]["rejected_tamper"], 1)

            gp = post("/api/gem-proof/action", {"action": "tamper_vertex"})
            self.assertFalse(gp["verification"]["valid"])
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
