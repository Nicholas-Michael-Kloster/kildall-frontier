"""Unit tests for Layer 0 shared clean-room core (kildall_core)."""

from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.fdr_btree import AccessManagerBTree, Sha384FlightDataRecorder
from kildall_core.halbwachs import NeverObserver, PreDelay, SinceObserver, VerificationWrapper, WatchingGuard
from kildall_core.metacog import (
    accessible_volume,
    evaluate_metacog_gate,
    kloster_jensen_disagreement,
    lebesgue_k_phi,
    quartic_sharpness,
    shannon_entropy,
)
from kildall_core.vdi_ndc import (
    NDC_MAX,
    NDC_MIN,
    OP_V_PLINE,
    VdiDisplayList,
    clip_segment_ndc,
    verify_vdi_stream,
)


class TestLayer0Core(unittest.TestCase):
    def test_constitutional_invariants(self) -> None:
        self.assertTrue(CONSTITUTIONAL_INVARIANTS["advisory_only"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["clinical_action_authorized"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["flight_control_authorized"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["sentience_claimed"])

    def test_vdi_integer_ndc_and_clipping(self) -> None:
        dl = VdiDisplayList("vdi01:")
        dl.vs_clip(True, 1000, 1000, 31000, 31000)
        dl.v_pline([(-5000, 16000), (40000, 16000)], clip_to_rect=True)
        dl.v_gtext(12000, 20000, "MONTEREY RWY 28")
        dl.v_bar(2000, 2000, 4000, 10000)
        dl.v_arc(16384, 16384, 5000, 300, 1500)
        dl.v_circle(16384, 16384, 800)
        ops = dl.finalize()
        ok, msg = verify_vdi_stream(ops)
        self.assertTrue(ok, msg)
        plines = [o for o in ops if o["op"] == OP_V_PLINE]
        self.assertEqual(len(plines), 1)
        self.assertEqual(plines[0]["pts"], [1000, 16000, 31000, 16000])
        # Clip segment completely outside returns None
        self.assertIsNone(clip_segment_ndc(-100, -100, -50, -50, NDC_MIN, NDC_MIN, NDC_MAX, NDC_MAX))
        # Reject out-of-range coordinate
        bad_ops = [{"op": OP_V_PLINE, "pts": [0, 0, 40000, 10]}]
        ok_bad, _ = verify_vdi_stream(bad_ops)
        self.assertFalse(ok_bad)

    def test_access_manager_btree_and_sha384_fdr(self) -> None:
        bt: AccessManagerBTree[int, str] = AccessManagerBTree(min_degree=2)
        for k in [50, 10, 40, 20, 30, 70, 60, 80, 5, 25]:
            self.assertTrue(bt.addkey(k, f"rec-{k}"))
        self.assertEqual(bt.nokeys(), 10)
        self.assertEqual(bt.frskey(), (5, "rec-5"))
        self.assertEqual(bt.nxtkey(), (10, "rec-10"))
        self.assertEqual(bt.laskey(), (80, "rec-80"))
        self.assertEqual(bt.prvkey(), (70, "rec-70"))
        self.assertEqual(bt.befkey(30), (25, "rec-25"))
        self.assertEqual(bt.aftkey(30), (40, "rec-40"))
        self.assertEqual([k for k, _ in bt.range_query(20, 50)], [20, 25, 30, 40, 50])
        self.assertTrue(bt.delkey(30))
        self.assertIsNone(bt.getkey(30))
        self.assertEqual(bt.nokeys(), 9)

        fdr = Sha384FlightDataRecorder("fdr::test:")
        fdr.record("TICK", {"aoa": 4.2, "ias": 180})
        fdr.record("TICK", {"aoa": 5.1, "ias": 182})
        fdr.record("EVENT", {"mode": "NORMAL_LAW"})
        ok, msg = fdr.verify_chain()
        self.assertTrue(ok, msg)

        # Round-trip capsule and tamper detection
        capsule = fdr.export_capsule()
        restored = Sha384FlightDataRecorder.from_capsule(capsule)
        self.assertEqual(restored.head_sha384, fdr.head_sha384)
        self.assertTrue(restored.verify_chain()[0])

        capsule["records"][1]["payload"]["aoa"] = 99.9
        tampered = Sha384FlightDataRecorder.from_capsule(capsule)
        self.assertFalse(tampered.verify_chain()[0])

    def test_halbwachs_pre_never_since_watching(self) -> None:
        pre = PreDelay(0)
        self.assertEqual(pre.step(10), 0)
        self.assertEqual(pre.step(20), 10)
        self.assertEqual(pre.step(30), 20)

        never = NeverObserver("I1")
        self.assertTrue(never.observe(False, 0))
        self.assertFalse(never.observe(True, 1))
        self.assertFalse(never.observe(False, 2))
        self.assertEqual(never.first_violation_tick, 1)

        since = SinceObserver("S1")
        self.assertFalse(since.observe(True, False))
        self.assertTrue(since.observe(True, True))
        self.assertTrue(since.observe(True, False))
        self.assertFalse(since.observe(False, False))

        guard = WatchingGuard("bus_watch", "NORMAL_LAW", "DIRECT_SAFE")
        wrapper = VerificationWrapper(("I1", "I2"), guard=guard)
        r0 = wrapper.check(0, {"I1": False, "I2": False})
        self.assertTrue(r0.all_ok)
        self.assertEqual(r0.active_mode, "NORMAL_LAW")
        r1 = wrapper.check(1, {"I1": False, "I2": False}, abort_cond=True, abort_reason="stale_bus")
        self.assertTrue(r1.preempted)
        self.assertEqual(r1.active_mode, "DIRECT_SAFE")

    def test_kloster_metacog_exact_identities(self) -> None:
        p = [0.70, 0.20, 0.08, 0.02]
        # Strict inequality A_tau(p) = |{x : p(x) > tau}|
        self.assertEqual(accessible_volume(p, 0.20), 1)
        self.assertEqual(accessible_volume(p, 0.1999), 2)
        # Lebesgue identity M_4(p) = int_0^1 4*tau^3 A_tau(p) d(tau)
        m4_lebesgue = lebesgue_k_phi(p, lambda u: u ** 4)
        m4_direct = sum(x ** 4 for x in p)
        self.assertAlmostEqual(m4_lebesgue, m4_direct, places=12)
        self.assertAlmostEqual(quartic_sharpness(p), m4_direct ** 0.25, places=12)
        # Shannon entropy via sorted-knot Lebesgue matches -sum p ln p
        h_direct = -sum(x * math.log(x) for x in p)
        self.assertAlmostEqual(shannon_entropy(p), h_direct, places=12)
        # Theorem 15 Kloster-Jensen disagreement >= 0, zero for identical distributions
        self.assertAlmostEqual(kloster_jensen_disagreement([p, p], "shannon"), 0.0, places=12)
        d_js = kloster_jensen_disagreement([[0.9, 0.1], [0.1, 0.9]], "shannon")
        self.assertGreater(d_js, 0.3)
        self.assertGreater(kloster_jensen_disagreement([[0.9, 0.1], [0.1, 0.9]], "quartic"), 0.0)
        # Advisory decision gate
        self.assertEqual(evaluate_metacog_gate([0.90, 0.05, 0.05], tau=0.15).decision, "ANSWER")
        self.assertEqual(evaluate_metacog_gate([0.45, 0.45, 0.10], tau=0.15).decision, "GATHER_MORE")
        self.assertEqual(evaluate_metacog_gate([0.10] * 10, tau=0.15).decision, "ABSTAIN")


if __name__ == "__main__":
    unittest.main()
