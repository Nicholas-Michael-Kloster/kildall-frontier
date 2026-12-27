"""Unit tests for Pillar 4 (HexNet-DRI) and Pillar 5 (GEM-Proof)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kildall_core.vdi_ndc import OP_V_PLINE, verify_vdi_stream

from hexnet_dri import (
    CPNET_HEADER_SIZE,
    CPNET_HEADER_STRUCT,
    DEFAULT_MESH_NODES,
    FMT_AEAD_DATA,
    FMT_REQUEST,
    FNC_CONSENSUS_VOTE,
    FNC_SENSOR_STATE,
    MAX_AEAD_PLAINTEXT,
    MAX_CPNET_PAYLOAD,
    MIN_CPNET_PAYLOAD,
    AuthenticationError,
    CapabilityError,
    CPNetFrame,
    FlexNetCapabilityTable,
    HexNetMesh,
    HexNetProtocolError,
    NodeIdentity,
    NodeRegistration,
    NodeRegistry,
    ReplayError,
    SecureChannel,
    parse_flexnet_uri,
    run_hexnet_benchmark,
)

from gem_proof import (
    FORMAT_VERSION,
    PlotRecipe,
    VdiProofBundle,
    build_sample_bar_proof,
    build_sample_line_proof,
    build_vdi_proof,
    render_vdi_to_svg,
    run_gem_proof_benchmark,
    tamper_demo,
    verify_vdi_proof,
)


class TestHexNetDRIProtocol(unittest.TestCase):
    def test_cpnet_5byte_header_and_payload_bounds(self) -> None:
        self.assertEqual(CPNET_HEADER_SIZE, 5)
        self.assertEqual(CPNET_HEADER_STRUCT.size, 5)

        # Minimum 1-byte payload -> SIZ = 0
        f_min = CPNetFrame(fmt=FMT_REQUEST, did=0x02, sid=0x01, fnc=FNC_SENSOR_STATE, payload=b"\x42")
        raw_min = f_min.to_bytes()
        self.assertEqual(len(raw_min), 6)
        self.assertEqual(f_min.siz, 0)
        self.assertEqual(raw_min[:5], bytes([FMT_REQUEST, 0x02, 0x01, FNC_SENSOR_STATE, 0x00]))
        self.assertEqual(CPNetFrame.from_bytes(raw_min), f_min)

        # Maximum 256-byte payload -> SIZ = 255
        payload_256 = bytes(range(256))
        f_max = CPNetFrame(fmt=FMT_REQUEST, did=0x03, sid=0x02, fnc=FNC_CONSENSUS_VOTE, payload=payload_256)
        raw_max = f_max.to_bytes()
        self.assertEqual(len(raw_max), 5 + MAX_CPNET_PAYLOAD)
        self.assertEqual(f_max.siz, 255)
        self.assertEqual(CPNetFrame.from_bytes(raw_max), f_max)

        # Reject empty (0 B) and oversized (257 B) payloads
        with self.assertRaises(ValueError):
            CPNetFrame(fmt=0, did=1, sid=2, fnc=3, payload=b"")
        with self.assertRaises(ValueError):
            CPNetFrame(fmt=0, did=1, sid=2, fnc=3, payload=b"x" * (MAX_CPNET_PAYLOAD + 1))

        # Reject truncated or SIZ-mismatched wire packets
        with self.assertRaises(HexNetProtocolError):
            CPNetFrame.from_bytes(raw_max[:-1])
        with self.assertRaises(HexNetProtocolError):
            CPNetFrame.from_bytes(b"\x00\x01\x02")

    def test_ed25519_registration_hkdf_chacha20poly1305_and_replay_guard(self) -> None:
        n1 = NodeIdentity.from_seed(0x01, "z80::sensor0", "z80", b"seed-z80")
        n2 = NodeIdentity.from_seed(0x02, "x86::fcc0", "x86", b"seed-x86")
        reg1 = n1.registration()
        reg2 = n2.registration()

        registry = NodeRegistry()
        registry.register(reg1)
        registry.register(reg2)
        self.assertEqual(len(registry.all_registrations()), 2)

        # Forged Ed25519 registration signature rejected
        bad_sig = bytes([reg1.signature[0] ^ 0xFF]) + reg1.signature[1:]
        forged_reg = NodeRegistration(
            node_id=0x09,
            name="rogue::node0",
            arch="z80",
            ed25519_pub_bytes=reg1.ed25519_pub_bytes,
            x25519_pub_bytes=reg1.x25519_pub_bytes,
            signature=bad_sig,
        )
        self.assertFalse(forged_reg.verify())
        with self.assertRaises(AuthenticationError):
            registry.register(forged_reg)

        # Arbitrary message Ed25519 signature verification
        msg = b"CPNET-CONTROL-SYNC-01"
        sig = n1.sign(msg)
        self.assertTrue(registry.verify_signature(0x01, msg, sig))
        self.assertFalse(registry.verify_signature(0x01, msg + b"!", sig))

        # Authenticated X25519 ECDH shared secret matches symmetrically
        sec_12 = n1.shared_secret_with(reg2)
        sec_21 = n2.shared_secret_with(reg1)
        self.assertEqual(sec_12, sec_21)

        # Directional HKDF-SHA256 + ChaCha20-Poly1305 channel
        tx = SecureChannel(src_id=0x01, dst_id=0x02, shared_secret=sec_12)
        rx = SecureChannel(src_id=0x01, dst_id=0x02, shared_secret=sec_21)

        frame1, seq1 = tx.seal_frame(FNC_SENSOR_STATE, b'{"pitch":1.5}', fmt=FMT_AEAD_DATA)
        self.assertEqual(seq1, 1)
        self.assertLessEqual(len(frame1.payload), MAX_CPNET_PAYLOAD)
        self.assertGreaterEqual(len(frame1.payload), MIN_CPNET_PAYLOAD)

        wire1 = frame1.to_bytes()
        pt1, opened_seq1, parsed1 = rx.open_frame(wire1)
        self.assertEqual(pt1, b'{"pitch":1.5}')
        self.assertEqual(opened_seq1, 1)
        self.assertEqual(parsed1.sid, 0x01)
        self.assertEqual(parsed1.did, 0x02)

        # Exact replay rejected strictly
        with self.assertRaises(ReplayError):
            rx.open_frame(wire1)

        # 1-bit ciphertext tamper rejected AND does not advance recv_high_water
        frame2, seq2 = tx.seal_frame(FNC_SENSOR_STATE, b'{"pitch":2.0}')
        self.assertEqual(seq2, 2)
        tampered = bytearray(frame2.to_bytes())
        tampered[-1] ^= 0x01
        with self.assertRaises(AuthenticationError):
            rx.open_frame(bytes(tampered))
        self.assertEqual(rx.recv_high_water, 1)

        # Header AAD binding: flipping FNC byte in 5-byte CP/NET header breaks AEAD
        hdr_tampered = bytearray(frame2.to_bytes())
        hdr_tampered[3] ^= 0x01
        with self.assertRaises(AuthenticationError):
            rx.open_frame(bytes(hdr_tampered))

        # Original untampered frame2 still opens cleanly because high_water stayed at 1
        pt2, opened_seq2, _ = rx.open_frame(frame2.to_bytes())
        self.assertEqual(pt2, b'{"pitch":2.0}')
        self.assertEqual(opened_seq2, 2)

        # Maximum AEAD plaintext budget (232 B -> 256 B wire payload -> SIZ = 255)
        frame_max, _ = tx.seal_frame(FNC_SENSOR_STATE, b"A" * MAX_AEAD_PLAINTEXT)
        self.assertEqual(frame_max.siz, 255)
        pt_max, _, _ = rx.open_frame(frame_max.to_bytes())
        self.assertEqual(len(pt_max), MAX_AEAD_PLAINTEXT)
        with self.assertRaises(ValueError):
            tx.seal_frame(FNC_SENSOR_STATE, b"A" * (MAX_AEAD_PLAINTEXT + 1))

    def test_flexnet_capability_namespace_allowlist(self) -> None:
        res = parse_flexnet_uri(r"z80::sensor0:\imu\pitch")
        self.assertEqual(res.node, "z80")
        self.assertEqual(res.device, "sensor0")
        self.assertEqual(res.path, r"\imu\pitch")

        # Reject path traversal and malformed URIs
        for bad in (
            r"z80::sensor0:\imu\..\secret",
            r"z80:sensor0:\imu\pitch",
            r"z80::sensor0:/imu/pitch",
            r"z80::sensor0:\imu\*",
        ):
            with self.assertRaises(CapabilityError):
                parse_flexnet_uri(bad, allow_wildcard=False)

        table = FlexNetCapabilityTable()
        table.grant("z80", r"z80::sensor0:\imu\*", {"READ", "WRITE"})
        table.grant("llm", r"z80::sensor0:\imu\*", {"READ"})

        self.assertTrue(table.authorize("z80", r"z80::sensor0:\imu\pitch", "WRITE")[0])
        self.assertTrue(table.authorize("llm", r"z80::sensor0:\imu\pitch", "READ")[0])
        # Default-deny: llm cannot write actuator or sensor
        self.assertFalse(table.authorize("llm", r"z80::sensor0:\imu\pitch", "WRITE")[0])
        self.assertFalse(table.authorize("llm", r"m68k::act0:\cmd\rudder", "WRITE")[0])

        # Revocation isolates node cleanly
        table.revoke_node("llm")
        self.assertFalse(table.authorize("llm", r"z80::sensor0:\imu\pitch", "READ")[0])
        table.restore_node("llm")
        self.assertTrue(table.authorize("llm", r"z80::sensor0:\imu\pitch", "READ")[0])


class TestHexNetMesh(unittest.TestCase):
    def test_4node_mesh_faults_dk_isolation_and_snapshot_json(self) -> None:
        mesh = HexNetMesh(dk_threshold=0.08, stale_timeout_ticks=2)
        self.assertEqual(
            [n.name for n in DEFAULT_MESH_NODES],
            ["z80::sensor0", "x86::fcc0", "m68k::act0", "llm::peer0"],
        )

        # Nominal tick
        snap1 = mesh.step()
        self.assertEqual(snap1["tick"], 1)
        self.assertEqual(snap1["isolated_nodes"], [])
        self.assertLess(snap1["dk_shannon"], 0.02)
        self.assertGreater(snap1["aead_stats"]["verified"], 0)
        # Snapshot must be 100% JSON-serializable
        encoded = json.dumps(snap1)
        self.assertNotIn("\u2014", encoded)

        # Tamper fault rejected by AEAD
        mesh.inject_fault("tamper", target_node="z80::sensor0")
        snap_tamper = mesh.step()
        self.assertEqual(snap_tamper["aead_stats"]["rejected_tamper"], 1)
        self.assertTrue(snap_tamper["invariants"]["never_accept_tampered_frame"])

        # Replay fault rejected by monotonic sequence counter
        mesh.inject_fault("clear")
        mesh.step()
        mesh.inject_fault("replay", target_node="z80::sensor0")
        snap_replay = mesh.step()
        self.assertEqual(snap_replay["aead_stats"]["rejected_replay"], 1)
        self.assertTrue(snap_replay["invariants"]["never_accept_replayed_frame"])

        # Byzantine disagreement triggers Theorem 15 D_K spike and WatchingGuard isolation
        mesh.inject_fault("clear")
        mesh.step()
        mesh.inject_fault("byzantine_disagree", target_node="llm::peer0")
        snap_byz = mesh.step()
        self.assertGreater(snap_byz["dk_shannon"], mesh.dk_threshold)
        self.assertIn("llm::peer0", snap_byz["isolated_nodes"])
        self.assertLess(snap_byz["dk_active_shannon"], 0.02)

        # Stale node triggers WatchingGuard isolation after stale_timeout_ticks
        mesh.inject_fault("clear")
        mesh.step()
        mesh.inject_fault("stale_node", target_node="z80::sensor0")
        mesh.step()
        snap_stale = mesh.step()
        self.assertIn("z80::sensor0", snap_stale["isolated_nodes"])

        # Clear recovers cleanly
        mesh.inject_fault("clear")
        snap_clear = mesh.step()
        self.assertEqual(snap_clear["isolated_nodes"], [])
        self.assertTrue(snap_clear["invariants"]["fdr_verified"])

    def test_hexnet_benchmark(self) -> None:
        res = run_hexnet_benchmark()
        self.assertEqual(res["nodes_count"], 4)
        self.assertEqual(res["cpnet_header_bytes"], 5)
        self.assertEqual(res["tamper_rejection_pct"], 100.0)
        self.assertEqual(res["replay_rejection_pct"], 100.0)
        self.assertEqual(res["capability_block_pct"], 100.0)
        self.assertTrue(res["byzantine_node_isolated"])
        self.assertGreater(res["byzantine_dk_peak"], 0.10)
        self.assertLess(res["byzantine_dk_post_isolation"], 0.02)
        self.assertTrue(res["stale_node_isolated"])
        self.assertTrue(res["recovery_clean"])
        self.assertTrue(res["invariants_all_ok"])
        self.assertTrue(res["fdr_verified"])


class TestGemProof(unittest.TestCase):
    def test_bar_and_line_vdi_proof_roundtrip_and_monochrome_svg(self) -> None:
        for bundle in (build_sample_bar_proof(), build_sample_line_proof()):
            self.assertEqual(bundle.format_version, FORMAT_VERSION)
            ok_stream, msg_stream = verify_vdi_stream(bundle.vdi_ops)
            self.assertTrue(ok_stream, msg_stream)

            # All 4 SHA-384 receipts are 96 hex characters
            for name, digest in bundle.receipts.to_dict().items():
                self.assertEqual(len(digest), 96, name)

            ver = verify_vdi_proof(bundle)
            self.assertTrue(ver.valid, ver.errors)
            self.assertTrue(all(ver.checks.values()))

            # File save/load round-trip preserves bit-exact verification
            with tempfile.TemporaryDirectory() as tmpdir:
                out_path = Path(tmpdir) / f"{bundle.recipe.figure_id}.vdi-proof"
                bundle.save(out_path)
                loaded = VdiProofBundle.load(out_path)
                self.assertEqual(loaded.receipts, bundle.receipts)
                self.assertTrue(verify_vdi_proof(loaded).valid)

            # Monochrome Halbwachs SVG checks: #111111 on #FFFFFF, zero <ellipse>, zero U+2014
            svg = render_vdi_to_svg(bundle)
            self.assertIn("<svg ", svg)
            self.assertIn("#111111", svg)
            self.assertIn("#FFFFFF", svg)
            self.assertNotIn("<ellipse", svg.lower())
            self.assertNotIn("\u2014", svg)

    def test_1ndc_tamper_demo_and_data_edit_rejection(self) -> None:
        for bundle in (build_sample_bar_proof(), build_sample_line_proof()):
            demo = tamper_demo(bundle, delta_ndc=1)
            self.assertTrue(demo["original_valid"])
            self.assertFalse(demo["tampered_valid"])
            self.assertTrue(demo["tamper_detected"])
            self.assertTrue(demo["resealed_forgery_rejected"])
            self.assertEqual(abs(demo["delta_ndc"]), 1)
            first_diff = demo["verification"]["first_diff"]
            self.assertIsNotNone(first_diff)
            self.assertEqual(first_diff["op"], OP_V_PLINE)
            self.assertEqual(abs(first_diff["delta_ndc"]), 1)
            # Original bundle must remain untouched and valid
            self.assertTrue(verify_vdi_proof(bundle).valid)

        # Single-digit data edit caught by data_hash + VDI recomputation
        custom_records = [
            {"id": 10, "step": 1, "loss": 0.84},
            {"id": 20, "step": 2, "loss": 0.52},
            {"id": 30, "step": 3, "loss": 0.31},
        ]
        recipe = PlotRecipe(
            plot_type="line",
            title="Validation Loss Trajectory",
            x_label="Epoch",
            y_label="Loss",
            x_field="step",
            y_field="loss",
            key_field="id",
        )
        proof = build_vdi_proof(custom_records, recipe)
        self.assertTrue(verify_vdi_proof(proof).valid)

        mutated = proof.to_dict()
        mutated["records"][1]["row"]["loss"] = 0.53
        ver_mut = verify_vdi_proof(mutated)
        self.assertFalse(ver_mut.valid)
        self.assertFalse(ver_mut.checks["data_hash_match"])
        self.assertFalse(ver_mut.checks["vdi_recompute_bit_exact"])
        self.assertFalse(ver_mut.checks["bundle_hash_match"])

        # Recipe edit caught cleanly
        mut_recipe = proof.to_dict()
        mut_recipe["recipe"]["title"] = "Altered Title"
        ver_rec = verify_vdi_proof(mut_recipe)
        self.assertFalse(ver_rec.valid)
        self.assertFalse(ver_rec.checks["recipe_hash_match"])
        self.assertFalse(ver_rec.checks["vdi_recompute_bit_exact"])

    def test_gem_proof_benchmark(self) -> None:
        res = run_gem_proof_benchmark()
        self.assertTrue(res["bar_valid"])
        self.assertTrue(res["line_valid"])
        self.assertTrue(res["bar_1ndc_tamper_rejected"])
        self.assertTrue(res["bar_resealed_forgery_rejected"])
        self.assertTrue(res["line_1ndc_tamper_rejected"])
        self.assertTrue(res["line_resealed_forgery_rejected"])
        self.assertTrue(res["data_edit_rejected"])
        self.assertTrue(res["svg_zero_ellipse"])
        self.assertTrue(res["svg_zero_em_dash"])


if __name__ == "__main__":
    unittest.main()
