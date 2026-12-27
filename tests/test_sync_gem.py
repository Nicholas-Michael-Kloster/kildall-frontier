"""Unit and verification tests for Pillar 3 (SyncGEM): 6-DOF plant, Halbwachs I1..I5, VDI HUD, FDR, WCET."""

from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kildall_core.fdr_btree import Sha384FlightDataRecorder
from kildall_core.vdi_ndc import (
    GDP_ARC,
    GDP_BAR,
    GDP_CIRCLE,
    OP_V_GDP,
    OP_V_GTEXT,
    OP_V_PLINE,
    OP_V_PMARKER,
    OP_VS_CLIP,
    verify_vdi_stream,
)
from sync_gem.airframes import AIRFRAMES, get_airframe, list_airframes
from sync_gem.kernel_evb import SyncGemSession
from sync_gem.plant_6dof import (
    SCENARIO_IDS,
    ControlInputs,
    Plant6DOF,
    grade_touchdown_fpm,
    isa_atmosphere,
)
from sync_gem.world_monterey import ILS_HOOPS, PAPI_POSITIONS, RIDGE_PEAKS, VOR_BEACONS, world_summary


class TestSyncGem(unittest.TestCase):
    def test_airframes_and_world_metadata_non_weaponized(self) -> None:
        frames = list_airframes()
        self.assertEqual(len(frames), 3)
        self.assertEqual(set(AIRFRAMES.keys()), {"DRI-X1", "DRI-G2", "DRI-S3"})
        for spec in AIRFRAMES.values():
            self.assertFalse(spec.weaponized)
            self.assertFalse(spec.flight_control_authorized)
            self.assertGreater(spec.v_ne_kt, spec.v_cruise_kt)
            self.assertGreater(spec.alpha_max_deg, 10.0)
            self.assertGreater(spec.g_pos_max, 3.0)
            self.assertLess(spec.g_neg_max, -1.0)

        rho_sl, a_sl, t_sl = isa_atmosphere(0.0)
        self.assertAlmostEqual(rho_sl, 1.225, places=3)
        self.assertAlmostEqual(a_sl, 340.294, places=1)
        self.assertAlmostEqual(t_sl, 288.15, places=2)
        rho_hi, a_hi, _ = isa_atmosphere(11000.0)
        self.assertLess(rho_hi, 0.4)
        self.assertLess(a_hi, 300.0)

        self.assertEqual(grade_touchdown_fpm(-85.0), "BUTTER")
        self.assertEqual(grade_touchdown_fpm(-190.0), "FIRM")
        self.assertEqual(grade_touchdown_fpm(-360.0), "HARD")
        self.assertEqual(grade_touchdown_fpm(-620.0), "STRUCTURAL_EXCEEDANCE")

        ws = world_summary()
        self.assertEqual(ws["ils_hoops"], 6)
        self.assertEqual(len(ILS_HOOPS), 6)
        self.assertEqual(len(PAPI_POSITIONS), 4)
        self.assertEqual({v.ident for v in VOR_BEACONS}, {"MRY", "PGR", "BIG"})
        self.assertGreaterEqual(len(RIDGE_PEAKS), 4)

    def test_quaternion_stability_through_vertical_pitch_zero_gimbal_lock(self) -> None:
        plant = Plant6DOF(airframe="DRI-X1", scenario="RIDGE_NAV")
        plant._state[2] = -2500.0
        plant._state[3] = 185.0
        ctrl = ControlInputs(elev=0.36, ail=0.0, rud=0.0, throttle=1.0)
        max_pitch_seen = 0.0
        inverted_seen = False
        max_norm_err = 0.0
        for _ in range(600):
            tel = plant.step(ctrl)
            qw, qx, qy, qz = tel["quaternion"]
            norm = math.sqrt(qw * qw + qx * qx + qy * qy + qz * qz)
            self.assertAlmostEqual(norm, 1.0, places=6)
            self.assertTrue(all(math.isfinite(x) for x in (tel["north_m"], tel["east_m"], tel["alt_m"], tel["aoa_deg"], tel["g_load"])))
            max_pitch_seen = max(max_pitch_seen, abs(tel["pitch_deg"]))
            if abs(tel["roll_deg"]) > 150.0:
                inverted_seen = True
            max_norm_err = max(max_norm_err, tel["quat_norm_err"])
        self.assertGreater(max_pitch_seen, 85.0)
        self.assertTrue(inverted_seen, "Expected aircraft to cross vertical pitch into inverted flight smoothly")
        self.assertLess(max_norm_err, 1e-4)

    def test_all_five_scenarios_and_vdi_integrity(self) -> None:
        session = SyncGemSession()
        for sc in SCENARIO_IDS:
            snap = session.reset(scenario=sc, airframe="DRI-X1", law_mode="NORMAL_LAW")
            self.assertEqual(snap["scenario"], sc)
            self.assertFalse(snap["constitutional_invariants"]["flight_control_authorized"])
            for _ in range(25):
                snap = session.step_tick(include_vdi=True)
            ops = snap["vdi"]["ops"]
            ok, msg = verify_vdi_stream(ops)
            self.assertTrue(ok, f"{sc}: {msg}")
            self.assertTrue(snap["invariants"]["all_ok"], f"{sc} invariants failed: {snap['invariants']}")
            self.assertTrue(snap["invariants"]["mode_equivalence_ok"])

            # Verify HUD uses integer VDI primitives including v_arc, v_circle, v_bar, v_pline, v_gtext
            op_codes = {o["op"] for o in ops}
            gdp_subs = {o["sub"] for o in ops if o["op"] == OP_V_GDP}
            self.assertTrue({OP_VS_CLIP, OP_V_PLINE, OP_V_GTEXT, OP_V_PMARKER, OP_V_GDP}.issubset(op_codes))
            self.assertTrue({GDP_BAR, GDP_ARC, GDP_CIRCLE}.issubset(gdp_subs))

    def test_rwy28_takeoff_and_ils_touchdown_grading(self) -> None:
        # Takeoff roll on RWY 28 should accelerate (~9-10 s to rotation speed) and lift off cleanly
        sess = SyncGemSession(scenario="RWY28_TO", airframe="DRI-X1", law_mode="NORMAL_LAW")
        self.assertTrue(sess.plant.on_ground)
        sess.set_controls(throttle=1.0, elev=0.0, flaps=0.25, gear_down=True)
        for _ in range(950):
            sess.step_tick(include_vdi=False)
        self.assertGreater(sess.plant.ias_kt, 118.0)
        sess.set_controls(elev=0.45)
        for _ in range(280):
            sess.step_tick(include_vdi=False)
        self.assertFalse(sess.plant.on_ground)
        self.assertGreater(sess.plant.telemetry()["alt_m"], 10.0)
        self.assertTrue(sess.snapshot(include_vdi=False)["invariants"]["all_ok"])

        # Landing touchdown test on RWY 28 -> verify touchdown_fpm & grade recorded
        plant = Plant6DOF(airframe="DRI-G2", scenario="ILS_FINAL")
        # Place aircraft 6 m above RWY 28 descending to touchdown
        plant._state[0], plant._state[1] = 30.0, -170.0
        plant._state[2] = -6.0
        plant.on_ground = False
        plant._was_airborne = True
        ctrl = ControlInputs(elev=0.0, throttle=0.0, flaps=0.25, gear_down=True)
        for _ in range(400):
            plant.step(ctrl)
            if plant.last_touchdown_fpm is not None:
                break
        self.assertIsNotNone(plant.last_touchdown_fpm)
        self.assertIn(plant.touchdown_grade, {"BUTTER", "FIRM", "HARD", "STRUCTURAL_EXCEEDANCE"})

    def test_i1_aoa_stall_guard_normal_law_vs_v1_async_race(self) -> None:
        # Normal Law v2 holds I1..I5 100% under continuous full back-stick across all 3 airframes
        for af_id in ("DRI-X1", "DRI-G2", "DRI-S3"):
            sess_v2 = SyncGemSession(scenario="ENV_STALL", airframe=af_id, law_mode="NORMAL_LAW")
            sess_v2.set_controls(elev=1.0, throttle=0.45)
            guard_seen = False
            for _ in range(260):
                snap = sess_v2.step_tick(include_vdi=False)
                if "I1_AOA" in snap["controls"]["active_guards"]:
                    guard_seen = True
            final_v2 = sess_v2.snapshot(include_vdi=False)
            self.assertTrue(guard_seen, f"{af_id}: I1_AOA guard never activated during full back-stick")
            self.assertTrue(final_v2["invariants"]["I1"]["ok"], f"{af_id}: I1 violated in NORMAL_LAW")
            self.assertTrue(final_v2["invariants"]["all_ok"], f"{af_id}: invariants failed: {final_v2['invariants']}")

        # Contrast with V1_ASYNC_RACE under identical full back-stick -> catches I1 violation
        sess_v1 = SyncGemSession(scenario="ENV_STALL", airframe="DRI-X1", law_mode="V1_ASYNC_RACE")
        sess_v1.set_controls(elev=1.0, throttle=0.45)
        for _ in range(220):
            sess_v1.step_tick(include_vdi=False)
        final_v1 = sess_v1.snapshot(include_vdi=False)
        self.assertFalse(final_v1["invariants"]["I1"]["ok"], "Expected V1_ASYNC_RACE to violate I1 under full pull-up")
        self.assertGreater(final_v1["invariants"]["I1"]["violation_count"], 0)
        self.assertIsNotNone(final_v1["invariants"]["I1"]["first_violation_tick"])
        # HUD still faithfully reports V1_ASYNC_RACE -> I5 holds even when I1 fails
        self.assertTrue(final_v1["invariants"]["I5"]["ok"])

    def test_i2_structural_g_load_guard_positive_and_negative(self) -> None:
        # High-speed full back-stick positive G pull-up
        sess = SyncGemSession(scenario="RIDGE_NAV", airframe="DRI-X1", law_mode="NORMAL_LAW")
        # Accelerate to high dynamic pressure (~340 kt) before slamming full stick
        sess.set_controls(throttle=1.0, elev=0.0)
        for _ in range(200):
            sess.step_tick(include_vdi=False)
        sess.set_controls(elev=1.0, throttle=0.8)
        g_pos_guard = False
        for _ in range(180):
            snap = sess.step_tick(include_vdi=False)
            if "I2_G_POS" in snap["controls"]["active_guards"]:
                g_pos_guard = True
        fin_pos = sess.snapshot(include_vdi=False)
        self.assertTrue(g_pos_guard, "Expected I2_G_POS guard to engage during high-speed full pull-up")
        self.assertTrue(fin_pos["invariants"]["I2"]["ok"], f"I2 violated on +G pull-up: {fin_pos['invariants']}")
        self.assertTrue(fin_pos["invariants"]["all_ok"])

        # High-speed full forward-stick negative G push-over
        sess_neg = SyncGemSession(scenario="RIDGE_NAV", airframe="DRI-X1", law_mode="NORMAL_LAW")
        sess_neg.set_controls(throttle=1.0, elev=0.0)
        for _ in range(180):
            sess_neg.step_tick(include_vdi=False)
        sess_neg.set_controls(elev=-1.0, throttle=0.6)
        g_neg_guard = False
        for _ in range(140):
            snap = sess_neg.step_tick(include_vdi=False)
            if "I2_G_NEG" in snap["controls"]["active_guards"]:
                g_neg_guard = True
        fin_neg = sess_neg.snapshot(include_vdi=False)
        self.assertTrue(g_neg_guard, "Expected I2_G_NEG guard to engage during high-speed push-over")
        self.assertTrue(fin_neg["invariants"]["I2"]["ok"], f"I2 violated on -G push-over: {fin_neg['invariants']}")
        self.assertTrue(fin_neg["invariants"]["all_ok"])

    def test_i3_overspeed_vne_guard(self) -> None:
        # Contrast DIRECT_LAW (violates I3 at V_ne with full throttle) vs NORMAL_LAW (clamps throttle=0, holds I3)
        sess_direct = SyncGemSession(scenario="RIDGE_NAV", airframe="DRI-X1", law_mode="DIRECT_LAW")
        sess_direct.plant._state[2] = -2500.0
        sess_direct.plant._state[3] = 246.0  # > V_ne (420 kt IAS) at 2500 m
        sess_direct.set_controls(throttle=1.0, elev=-0.02)
        for _ in range(120):
            sess_direct.step_tick(include_vdi=False)
        self.assertFalse(sess_direct.snapshot(include_vdi=False)["invariants"]["I3"]["ok"])

        sess = SyncGemSession(scenario="RIDGE_NAV", airframe="DRI-X1", law_mode="NORMAL_LAW")
        sess.plant._state[2] = -2500.0
        sess.plant._state[3] = 246.0
        sess.set_controls(throttle=1.0, elev=-0.02)
        vne_guard_seen = False
        zero_thr_seen = False
        for _ in range(180):
            snap = sess.step_tick(include_vdi=False)
            if "I3_VNE" in snap["controls"]["active_guards"]:
                vne_guard_seen = True
                if snap["telemetry"]["ias_kt"] >= get_airframe("DRI-X1").v_ne_kt - 3.5:
                    self.assertEqual(snap["controls"]["applied"]["throttle"], 0.0)
                    zero_thr_seen = True
        fin = sess.snapshot(include_vdi=False)
        self.assertTrue(vne_guard_seen, "Expected I3_VNE throttle clamp to engage at V_ne")
        self.assertTrue(zero_thr_seen, "Expected applied throttle to clamp strictly to 0.0 at V_ne")
        self.assertTrue(fin["invariants"]["I3"]["ok"], f"I3 violated: {fin['invariants']}")
        self.assertTrue(fin["invariants"]["all_ok"])

    def test_i4_stale_imu_bus_watching_strong_preemption_and_recovery(self) -> None:
        sess = SyncGemSession(scenario="ILS_FINAL", airframe="DRI-X1", law_mode="NORMAL_LAW")
        for _ in range(5):
            sess.step_tick(include_vdi=False)
        self.assertEqual(sess.active_mode, "NORMAL_LAW")
        self.assertFalse(sess.preempted)

        # Inject stale IMU bus dropout: ticks 1, 2, 3 remain NORMAL_LAW; tick 4 (age > 3) preempts immediately
        sess.inject_fault("imu_bus_drop", active=True)
        for expected_age in (1, 2, 3):
            snap = sess.step_tick(include_vdi=False)
            self.assertEqual(snap["faults"]["bus_age_ticks"], expected_age)
            self.assertEqual(snap["active_mode"], "NORMAL_LAW")

        snap_preempt = sess.step_tick(include_vdi=False)
        self.assertEqual(snap_preempt["faults"]["bus_age_ticks"], 4)
        self.assertEqual(snap_preempt["active_mode"], "DIRECT_SAFE")
        self.assertTrue(snap_preempt["preempted"])
        self.assertTrue(snap_preempt["invariants"]["I4"]["ok"])
        self.assertTrue(snap_preempt["invariants"]["I5"]["ok"])

        # Clearing bus drop recovers cleanly to NORMAL_LAW
        sess.inject_fault("imu_bus_drop", active=False)
        snap_rec = sess.step_tick(include_vdi=False)
        self.assertEqual(snap_rec["active_mode"], "NORMAL_LAW")
        self.assertFalse(snap_rec["preempted"])
        self.assertTrue(snap_rec["invariants"]["all_ok"])

        # BUS_FAULT scenario automatically triggers preemption within first 15 ticks
        sess_auto = SyncGemSession(scenario="BUS_FAULT", airframe="DRI-X1", law_mode="NORMAL_LAW")
        for _ in range(15):
            sess_auto.step_tick(include_vdi=False)
        fin_auto = sess_auto.snapshot(include_vdi=False)
        self.assertEqual(fin_auto["active_mode"], "DIRECT_SAFE")
        self.assertTrue(fin_auto["preempted"])
        self.assertTrue(fin_auto["invariants"]["all_ok"])

    def test_i5_display_control_equivalence_catches_injected_mode_desync(self) -> None:
        sess = SyncGemSession(scenario="ILS_FINAL", airframe="DRI-X1", law_mode="NORMAL_LAW")
        snap_ok = sess.step_tick(include_vdi=True)
        self.assertTrue(snap_ok["invariants"]["I5"]["ok"])
        self.assertEqual(snap_ok["invariants"]["hud_mode_hash"], snap_ok["invariants"]["controller_mode_hash"])

        # Inject HUD display desynchronization fault -> I5 observer must catch it immediately
        sess.inject_fault("hud_mode_desync", active=True)
        snap_bad = sess.step_tick(include_vdi=True)
        self.assertFalse(snap_bad["invariants"]["I5"]["ok"])
        self.assertFalse(snap_bad["invariants"]["mode_equivalence_ok"])
        self.assertNotEqual(snap_bad["invariants"]["hud_mode_hash"], snap_bad["invariants"]["controller_mode_hash"])

    def test_sha384_deterministic_replay_and_tamper_detection(self) -> None:
        def run_scripted() -> tuple[str, dict]:
            s = SyncGemSession(scenario="ILS_FINAL", airframe="DRI-S3", law_mode="NORMAL_LAW")
            for t in range(80):
                if t == 15:
                    s.set_controls(elev=0.35, ail=-0.2, throttle=0.72)
                elif t == 35:
                    s.inject_fault("wind_gust", active=True, north_mps=5.0, east_mps=-9.0, down_mps=-2.5)
                elif t == 55:
                    s.inject_fault("imu_bus_drop", active=True)
                elif t == 65:
                    s.inject_fault("clear_all")
                s.step_tick(include_vdi=False)
            ok, msg = s.fdr.verify_chain()
            self.assertTrue(ok, msg)
            return s.fdr.head_sha384, s.fdr.export_capsule()

        h1, cap1 = run_scripted()
        h2, _cap2 = run_scripted()
        self.assertEqual(h1, h2, "Deterministic replay must produce bit-exact identical SHA-384 head")
        self.assertEqual(len(h1), 96)

        # Tampering with a recorded frame breaks SHA-384 chain verification
        cap1["records"][20]["payload"]["aoa_deg"] = 42.42
        tampered = Sha384FlightDataRecorder.from_capsule(cap1)
        self.assertFalse(tampered.verify_chain()[0])

    def test_wcet_2000_tick_benchmark(self) -> None:
        sess = SyncGemSession()
        res = sess.run_benchmark(ticks=2000, scenario="ILS_FINAL", airframe="DRI-X1", law_mode="NORMAL_LAW")
        self.assertEqual(res["ticks"], 2000)
        self.assertTrue(res["wcet_pass"], f"WCET exceeded budget: mean_tick_ms={res['mean_tick_ms']}")
        self.assertLess(res["mean_tick_ms"], 5.0)
        self.assertTrue(res["invariants_all_ok"], f"Benchmark invariants failed: {res['invariants']}")
        self.assertTrue(res["vdi_valid"], res["vdi_detail"])
        self.assertTrue(res["fdr_verified"], res["fdr_detail"])
        self.assertFalse(res["flight_control_authorized"])
        self.assertEqual(len(res["evb_tasks"]), 7)
        self.assertLess(res["max_quat_norm_err"], 1e-5)


if __name__ == "__main__":
    unittest.main()
