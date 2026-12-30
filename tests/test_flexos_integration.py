"""Comprehensive clean-room FlexOS W2 integration tests for kildall-frontier.

Covers:
  1. hexnet_dri.flexnet_svc:
     - NetworkAddressBuffer (NAB), well-known sockets (DRIRQSTR, DRISRVR, DRINAMES)
     - FlexNet NET: SVCs: CONNECT (0xC1), AWAIT_CONNECT (0xC2), DG_SEND (0xC6),
       DG_RECEIVE (0x87), E_MOREDATA continuation reads, CANCEL (E_CANCELLED),
       DISCONNECT (0xC3)
     - Write-once LOCLNAME (E_LNAMESET)
     - Bounded NOIP memory pool (128 B/op, E_NO_OIP on exhaustion)
     - SharedMemoryFirewall I5 (never(sm_open_granted and mid != 0)): local mid==0
       granted on x86::fcc0 while remote llm::peer0 (mid=0x04) & peers blocked
     - Authenticated pi: remote telemetry over AEAD CPNetFrame + A_NODESCT peek
       + tamper/replay/capability rejection
  2. sync_gem.wmex_alert:
     - 6-window WMEX console (CREATE / DELETE, 7th rejected with E_WM_FULL,
       cyclic PREV / NEXT wrap-around)
     - 3-plane VFRAME cells (char, attr, ext_taint with A_tau / Phi_4 provenance)
     - Preemptive cross-window MessageWindow + WatchingGuard + defer-to-StatusWindow
       + restore + acknowledge
     - 15-bit integer NDC VDI stream verified by verify_vdi_stream() with zero floats
       and flight_control_authorized=False
  3. kildall_core.flexos_obligations:
     - FlexOSProofSuite checking all 8 Halbwachs invariants (I1..I8) positively and
       adversarially (catching every single counterexample I1..I8)
     - Authentic csid.386 COFF 0x01C0 fast-load alignment (0-byte residual)
     - Kloster A_tau / Phi_4 / Theorem 15 D_K preemption coupling
     - Sha384FlightDataRecorder bit-exact replay capsule export/import and tamper detection
     - run_flexos_obligations_bench() deterministic summary + hygiene & constitutional checks
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hexnet_dri.flexnet_svc import (
    CONSTITUTIONAL_INVARIANTS as FLEXNET_CONST,
    E_CANCELLED,
    E_CONFAIL,
    E_LNAMESET,
    E_MOREDATA,
    E_NO_OIP,
    E_OK,
    E_REQTMO,
    E_SM_REMOTE_DENIED,
    NOIP_BYTES_PER_OP,
    SHMEM_DESCRIPTOR_BYTES,
    SHMEM_DEVICE_TABLE_ID,
    SOCKET_DRINAMES,
    SOCKET_DRIRQSTR,
    SOCKET_DRISRVR,
    SVC_AWAIT_CONNECT,
    SVC_CONNECT,
    SVC_DG_RECEIVE,
    SVC_DG_SEND,
    WELL_KNOWN_SOCKETS,
    FlexNetSvcError,
    LocalNameAlreadySetError,
    NetworkAddressBuffer,
    NoipExhaustedError,
    SharedMemoryFirewall,
    SharedMemoryLocalityError,
    build_default_flexnet_fabric,
)
from hexnet_dri.protocol import AuthenticationError, CapabilityError, CPNetFrame, ReplayError
from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.flexos_obligations import (
    CSID386_COFF_REF,
    FLEXOS_INVARIANT_IDS,
    FlexOSProofSuite,
    FlexOSTickObservation,
    align_4096,
    check_coff_fastload_alignment,
    run_flexos_obligations_bench,
)
from kildall_core.vdi_ndc import NDC_MAX, NDC_MIN, verify_vdi_stream
from sync_gem.wmex_alert import (
    ATTR_ALERT,
    ATTR_HIGHLIGHT,
    E_WM_FULL,
    TAINT_ADVISORY,
    TAINT_METACOG_WARN,
    TAINT_PREEMPT,
    TAINT_REMOTE_PI,
    WMEX_MAX_WINDOWS,
    CellProvenance,
    WmFullError,
    WmexCompositor,
)


def _assert_no_floats_in_vdi_ops(tc: unittest.TestCase, ops: list[dict]) -> None:
    """Recursively verify zero float values exist anywhere in serialized VDI ops."""
    def _walk(obj: object) -> None:
        tc.assertNotIsInstance(obj, float, f"Found forbidden float in VDI stream: {obj!r}")
        if isinstance(obj, dict):
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                _walk(item)
    _walk(ops)


class TestFlexNetSvcAndLocality(unittest.TestCase):
    def test_nab_and_well_known_sockets(self) -> None:
        self.assertEqual(WELL_KNOWN_SOCKETS, frozenset({"DRIRQSTR", "DRISRVR", "DRINAMES"}))
        self.assertEqual(SVC_CONNECT, 0xC1)
        self.assertEqual(SVC_AWAIT_CONNECT, 0xC2)
        self.assertEqual(SVC_DG_SEND, 0xC6)
        self.assertEqual(SVC_DG_RECEIVE, 0x87)

        nab = NetworkAddressBuffer(node_name="x86::fcc0", mid=0, socket_name=SOCKET_DRISRVR, node_id=0x02)
        self.assertTrue(nab.is_well_known)
        self.assertEqual(NetworkAddressBuffer.from_dict(nab.to_dict()), nab)

        nab_names = NetworkAddressBuffer(node_name="x86::fcc0", mid=0, socket_name=SOCKET_DRINAMES, node_id=0x02)
        self.assertTrue(nab_names.is_well_known)

        with self.assertRaises(ValueError):
            NetworkAddressBuffer(node_name="bad\x00name", mid=0)
        with self.assertRaises(ValueError):
            NetworkAddressBuffer(node_name="bad\u2014dash", mid=0)
        with self.assertRaises(ValueError):
            NetworkAddressBuffer(node_name="x86::fcc0", mid=-1)

    def test_loclname_write_once_enforces_e_lnameset(self) -> None:
        nodes, _, _ = build_default_flexnet_fabric()
        fcc = nodes["x86::fcc0"]
        self.assertIsNone(fcc.loclname)
        self.assertFalse(fcc.since_loclname_locked.active)

        self.assertEqual(fcc.set_local_name("FCC0_LOCAL"), "FCC0_LOCAL")
        self.assertTrue(fcc.since_loclname_locked.active)
        self.assertTrue(fcc.obs_loclname_once.ok)

        # Any second write (same or different name) must fail with E_LNAMESET
        with self.assertRaises(LocalNameAlreadySetError) as ctx:
            fcc.set_local_name("FCC0_MUTATED")
        self.assertEqual(ctx.exception.code, E_LNAMESET)
        self.assertEqual(fcc.loclname, "FCC0_LOCAL")
        self.assertTrue(fcc.obs_loclname_once.ok)

    def test_connect_await_connect_dg_send_receive_moredata_cancel_disconnect(self) -> None:
        nodes, _, _ = build_default_flexnet_fabric(noip_max=8)
        fcc = nodes["x86::fcc0"]
        llm = nodes["llm::peer0"]

        # DRINAMES resolution works for well-known sockets
        resolved = llm.resolve_name("x86::fcc0", SOCKET_DRISRVR)
        self.assertEqual(resolved.mid, 0)
        self.assertEqual(resolved.socket_name, SOCKET_DRISRVR)

        # CONNECT without AWAIT_CONNECT fails cleanly with E_CONFAIL and frees client NOIP slot
        with self.assertRaises(FlexNetSvcError) as ctx_fail:
            llm.connect(fcc, socket_name=SOCKET_DRISRVR)
        self.assertEqual(ctx_fail.exception.code, E_CONFAIL)
        self.assertEqual(llm.noip.active_count, 0)

        # AWAIT_CONNECT (0xC2) + CONNECT (0xC1) over authenticated CP/NET AEAD frame
        listen_op = fcc.await_connect(SOCKET_DRISRVR)
        self.assertEqual(fcc.noip.active_count, 1)
        self.assertEqual(fcc.noip.active_bytes, NOIP_BYTES_PER_OP)

        c_conn, s_conn, verified_frame = llm.connect(fcc, socket_name=SOCKET_DRISRVR, source_socket=SOCKET_DRIRQSTR)
        self.assertEqual(verified_frame.fnc, SVC_CONNECT)
        self.assertTrue(c_conn.connected)
        self.assertTrue(s_conn.connected)
        self.assertEqual(s_conn.op_id, listen_op.op_id)
        self.assertEqual(llm.noip.active_count, 1)
        self.assertEqual(fcc.noip.active_count, 1)

        # DG_SEND (0xC6) + DG_RECEIVE (0x87) full read
        dg_frame = llm.dg_send(fcc, b"TELEMETRY-PING-01", dst_socket=SOCKET_DRISRVR)
        self.assertEqual(dg_frame.fnc, SVC_DG_SEND)
        status, payload, sender, cont_op = fcc.dg_receive(max_bytes=64)
        self.assertEqual(status, E_OK)
        self.assertEqual(payload, b"TELEMETRY-PING-01")
        self.assertIsNotNone(sender)
        assert sender is not None
        self.assertEqual(sender.mid, 0x04)
        self.assertIsNone(cont_op)

        # Empty inbox returns E_REQTMO
        status_empty, data_empty, _, _ = fcc.dg_receive()
        self.assertEqual(status_empty, E_REQTMO)
        self.assertEqual(data_empty, b"")

        # E_MOREDATA chunked continuation read
        llm.dg_send(fcc, b"0123456789ABCDEF", dst_socket=SOCKET_DRISRVR)
        st1, chunk1, _, cont_id = fcc.dg_receive(max_bytes=6)
        self.assertEqual(st1, E_MOREDATA)
        self.assertEqual(chunk1, b"012345")
        self.assertIsNotNone(cont_id)
        assert cont_id is not None
        st2, chunk2 = fcc.read_more(cont_id, max_bytes=6)
        self.assertEqual(st2, E_MOREDATA)
        self.assertEqual(chunk2, b"6789AB")
        st3, chunk3 = fcc.read_more(cont_id, max_bytes=6)
        self.assertEqual(st3, E_OK)
        self.assertEqual(chunk3, b"CDEF")

        # CANCEL releases pending AWAIT_CONNECT 128 B slot and returns E_CANCELLED
        pending_op = fcc.await_connect("AUX_SOCK")
        before_cancel = fcc.noip.active_count
        self.assertEqual(fcc.cancel(pending_op.op_id), E_CANCELLED)
        self.assertEqual(fcc.noip.active_count, before_cancel - 1)
        self.assertEqual(fcc.noip.total_cancelled, 1)

        # DISCONNECT releases both ends' NOIP slots cleanly
        llm.disconnect(c_conn.conn_id, peer=fcc, peer_conn_id=s_conn.conn_id)
        self.assertEqual(llm.noip.active_count, 0)
        self.assertEqual(fcc.noip.active_count, 0)

    def test_noip_bounded_pool_exhaustion_128b_per_op(self) -> None:
        nodes, _, _ = build_default_flexnet_fabric(noip_max=4)
        fcc = nodes["x86::fcc0"]
        self.assertEqual(fcc.noip.max_bytes, 4 * 128)

        ops = [fcc.await_connect(f"SOCK_{i}") for i in range(4)]
        self.assertEqual(fcc.noip.active_count, 4)
        self.assertEqual(fcc.noip.active_bytes, 512)
        self.assertEqual(fcc.noip.peak_bytes, 512)

        # 5th concurrent operation must fail cleanly with E_NO_OIP
        with self.assertRaises(NoipExhaustedError) as ctx:
            fcc.await_connect("SOCK_OVERFLOW")
        self.assertEqual(ctx.exception.code, E_NO_OIP)
        self.assertEqual(fcc.noip.active_count, 4)
        self.assertEqual(fcc.noip.peak_bytes, 512)
        self.assertEqual(fcc.noip.total_rejected, 1)
        self.assertTrue(fcc.noip.obs_noip_bound.ok)

        # Cancelling one frees 128 B and allows one new allocation
        fcc.cancel(ops[0].op_id)
        self.assertEqual(fcc.noip.active_bytes, 384)
        new_op = fcc.await_connect("SOCK_REUSED")
        self.assertEqual(fcc.noip.active_bytes, 512)
        for op in ops[1:] + [new_op]:
            fcc.cancel(op.op_id)
        self.assertEqual(fcc.noip.active_count, 0)

    def test_sm_locality_firewall_blocks_remote_mid_and_permits_local_mid0(self) -> None:
        nodes, _, _ = build_default_flexnet_fabric()
        fcc = nodes["x86::fcc0"]
        assert fcc.shmem is not None
        fw: SharedMemoryFirewall = fcc.shmem

        # Local x86::fcc0 process (mid == 0) creates, opens, writes, and reads sm: region
        desc = fw.create_region("sm:fcc_control_bus", size=64, caller_name="x86::fcc0", mid=0, pid=10)
        self.assertEqual(desc.table_id, SHMEM_DEVICE_TABLE_ID)
        self.assertEqual(desc.descriptor_bytes, SHMEM_DESCRIPTOR_BYTES)
        fw.open_region("sm:fcc_control_bus", caller_name="x86::fcc0", mid=0, pid=11)
        written = fw.write_region("sm:fcc_control_bus", b"LOCAL-CTRL-STATE", caller_name="x86::fcc0", mid=0)
        self.assertEqual(written, 16)
        self.assertEqual(
            fw.read_region("sm:fcc_control_bus", caller_name="x86::fcc0", mid=0, length=16),
            b"LOCAL-CTRL-STATE",
        )

        # Remote advisory node llm::peer0 (mid = 0x04 != 0) MUST NEVER open, read, write, or create sm:
        for remote_name, remote_mid in (("llm::peer0", 0x04), ("z80::sensor0", 0x01), ("m68k::act0", 0x03)):
            with self.assertRaises(SharedMemoryLocalityError) as ctx_open:
                fw.open_region("sm:fcc_control_bus", caller_name=remote_name, mid=remote_mid)
            self.assertEqual(ctx_open.exception.code, E_SM_REMOTE_DENIED)

            with self.assertRaises(SharedMemoryLocalityError):
                fw.read_region("sm:fcc_control_bus", caller_name=remote_name, mid=remote_mid, length=16)

            with self.assertRaises(SharedMemoryLocalityError):
                fw.write_region("sm:fcc_control_bus", b"POISON", caller_name=remote_name, mid=remote_mid)

            with self.assertRaises(SharedMemoryLocalityError):
                fw.create_region("sm:remote_alias", size=32, caller_name=remote_name, mid=remote_mid)

        # Local buffer remains uncorrupted and Halbwachs I5 observer stays strictly OK
        self.assertEqual(
            fw.read_region("sm:fcc_control_bus", caller_name="x86::fcc0", mid=0, length=16),
            b"LOCAL-CTRL-STATE",
        )
        self.assertTrue(fw.obs_i5_locality.ok)
        self.assertEqual(len(fw.blocked_attempts), 12)
        self.assertTrue(fw.guard.preempted)
        self.assertEqual(fw.guard.mode, "REMOTE_SM_BLOCK_ALERT")

        fw.close_region("sm:fcc_control_bus", caller_name="x86::fcc0", mid=0, pid=11)
        fw.delete_region("sm:fcc_control_bus", caller_name="x86::fcc0", mid=0)
        self.assertEqual(fw.status()["region_count"], 0)

    def test_remote_pi_telemetry_permitted_over_aead_cpnet_with_nodesct_peek(self) -> None:
        nodes, _, _ = build_default_flexnet_fabric()
        fcc = nodes["x86::fcc0"]
        llm = nodes["llm::peer0"]
        uri = r"x86::pi:\telemetry\metacog"

        # llm::peer0 (mid=0x04) CAN send authenticated pi: telemetry to x86::fcc0
        pkt = llm.send_pipe_telemetry(
            peer=fcc,
            pipe_uri=uri,
            telemetry={"a_tau": 1, "phi_4": 0.892, "d_k": 0.012, "adv": True},
        )
        self.assertTrue(pkt.aead_verified)
        self.assertEqual(pkt.sender_mid, 0x04)
        self.assertEqual(pkt.payload["a_tau"], 1)

        # Non-destructive A_NODESCT peek leaves queue intact across repeated inspections
        peek1 = fcc.peek_pipe_nodesct(uri)
        peek2 = fcc.peek_pipe_nodesct(uri)
        self.assertEqual(len(peek1), 1)
        self.assertEqual(len(peek2), 1)
        self.assertEqual(peek1[0].payload, peek2[0].payload)

        # Replaying the exact captured CPNetFrame wire packet is rejected with ReplayError
        replayed_wire = bytes.fromhex(pkt.frame_hex)
        with self.assertRaises(ReplayError):
            fcc.receive_raw_pipe_frame("llm::peer0", replayed_wire)

        # Tampering 1 bit on the wire is rejected with AuthenticationError (ChaCha20-Poly1305)
        with self.assertRaises(AuthenticationError):
            llm.send_pipe_telemetry(peer=fcc, pipe_uri=uri, telemetry={"a_tau": 2}, tamper_wire=True)

        # Unauthorized pi: path (or sm: URI via pipe call) is rejected by FlexNetCapabilityTable
        with self.assertRaises(CapabilityError):
            llm.send_pipe_telemetry(peer=fcc, pipe_uri=r"x86::pi:\kernel\override", telemetry={"x": 1})

        # Destructive read drains the verified packet cleanly
        consumed = fcc.read_pipe_telemetry(uri)
        self.assertIsNotNone(consumed)
        assert consumed is not None
        self.assertEqual(consumed.seq, pkt.seq)
        self.assertIsNone(fcc.read_pipe_telemetry(uri))

        # Constitutional invariants preserved
        self.assertTrue(FLEXNET_CONST["advisory_only"])
        self.assertFalse(FLEXNET_CONST["flight_control_authorized"])
        self.assertFalse(FLEXNET_CONST["clinical_action_authorized"])


class TestWmexAlertCompositor(unittest.TestCase):
    def test_6_window_lifecycle_cyclic_focus_and_e_wm_full(self) -> None:
        comp = WmexCompositor()
        self.assertIsNone(comp.active_window)

        wins = [comp.create_window(f"CON_{i}") for i in range(1, WMEX_MAX_WINDOWS + 1)]
        self.assertEqual(len(comp.windows), 6)
        self.assertEqual(comp.active_window.window_id, wins[-1].window_id)

        # 7th window MUST fail with E_WM_FULL (-36)
        with self.assertRaises(WmFullError) as ctx:
            comp.create_window("CON_OVERFLOW")
        self.assertEqual(ctx.exception.code, E_WM_FULL)
        self.assertEqual(len(comp.windows), 6)

        # Cyclic NEXT wraps from window 6 -> window 1 -> window 2
        nxt1 = comp.focus_next()
        self.assertIsNotNone(nxt1)
        assert nxt1 is not None
        self.assertEqual(nxt1.window_id, wins[0].window_id)
        nxt2 = comp.focus_next()
        assert nxt2 is not None
        self.assertEqual(nxt2.window_id, wins[1].window_id)

        # Cyclic PREV wraps backwards window 2 -> window 1 -> window 6
        prv1 = comp.focus_prev()
        assert prv1 is not None
        self.assertEqual(prv1.window_id, wins[0].window_id)
        prv2 = comp.focus_prev()
        assert prv2 is not None
        self.assertEqual(prv2.window_id, wins[5].window_id)

        # DELETE focused window rebalances focus cleanly and frees a slot for CREATE
        self.assertTrue(comp.delete_window(wins[5].window_id))
        self.assertEqual(len(comp.windows), 5)
        self.assertEqual(comp.active_window.window_id, wins[4].window_id)
        w7 = comp.create_window("CON_REUSED")
        self.assertEqual(len(comp.windows), 6)
        self.assertEqual(w7.slot_index, 5)

    def test_three_plane_vframe_preemptive_message_window_and_integer_ndc_vdi(self) -> None:
        comp = WmexCompositor()
        w1 = comp.create_window("FCC_KERNEL")
        w2 = comp.create_window("LLM_PI_PEEK")

        prov_local = CellProvenance(taint_mask=TAINT_ADVISORY, a_tau=1, phi_4=0.901, source_node="x86::fcc0")
        prov_remote = CellProvenance(
            taint_mask=TAINT_REMOTE_PI | TAINT_METACOG_WARN,
            a_tau=3,
            phi_4=0.512,
            d_k=0.145,
            source_node="llm::peer0",
        )
        w1.write_line(0, "SM: LOCAL MID=0 OK", attr=ATTR_HIGHLIGHT, ext_taint=prov_local)
        w2.write_line(0, "PI: DISAGREEMENT D_K=0.145", attr=ATTR_ALERT, ext_taint=prov_remote)

        cell = w2.vframe.read_cell(0, 0)
        self.assertEqual(cell.char, "P")
        self.assertEqual(cell.attr, ATTR_ALERT)
        self.assertEqual(cell.ext_taint.a_tau, 3)
        self.assertAlmostEqual(cell.ext_taint.phi_4 or 0.0, 0.512, places=6)
        self.assertEqual(cell.ext_taint.source_node, "llm::peer0")

        # Nominal compile before MessageWindow preemption
        f_nom = comp.compile_vdi()
        self.assertTrue(f_nom.vdi_verified, f_nom.vdi_verify_msg)
        self.assertFalse(f_nom.preempted)
        self.assertEqual(f_nom.guard_mode, "WMEX_NORMAL")
        self.assertIsNone(f_nom.display_message_annunciator)
        self.assertFalse(f_nom.constitutional_invariants["flight_control_authorized"])
        _assert_no_floats_in_vdi_ops(self, f_nom.vdi_ops)

        # Cross-window preemptive MessageWindow pop-up (WatchingGuard strong preemption)
        msg = comp.raise_message(
            title="THM15_DK_PREEMPT",
            body="Remote llm::peer0 sm: blocked and D_K exceeded 0.08",
            severity="CRITICAL",
            source_window_id=w1.window_id,
            a_tau=3,
            phi_4=0.512,
            d_k=0.145,
            preempt=True,
        )
        f_pre = comp.compile_vdi()
        self.assertTrue(f_pre.vdi_verified, f_pre.vdi_verify_msg)
        self.assertTrue(f_pre.preempted)
        self.assertEqual(f_pre.guard_mode, "MESSAGE_PREEMPT")
        self.assertEqual(f_pre.active_message_id, msg.msg_id)
        self.assertIsNotNone(f_pre.display_message_annunciator)
        assert f_pre.display_message_annunciator is not None
        self.assertIn("THM15_DK_PREEMPT", f_pre.display_message_annunciator)
        self.assertIn("A=3", f_pre.display_message_annunciator)
        self.assertTrue(all(f_pre.invariants_ok.values()))
        _assert_no_floats_in_vdi_ops(self, f_pre.vdi_ops)

        # External verify_vdi_stream check confirms strict [0, 32767] integer NDC
        ok_ext, msg_ext = verify_vdi_stream(f_pre.vdi_ops)
        self.assertTrue(ok_ext, msg_ext)
        for op in f_pre.vdi_ops:
            for pt in op.get("pts", []):
                self.assertIsInstance(pt, int)
                self.assertGreaterEqual(pt, NDC_MIN)
                self.assertLessEqual(pt, NDC_MAX)

        # Defer MessageWindow to StatusWindow -> clears foreground preemption, increments deferred count
        deferred = comp.defer_message()
        self.assertIsNotNone(deferred)
        f_def = comp.compile_vdi()
        self.assertTrue(f_def.vdi_verified)
        self.assertFalse(f_def.preempted)
        self.assertEqual(f_def.guard_mode, "WMEX_NORMAL")
        self.assertEqual(f_def.deferred_count, 1)
        self.assertIn("DEFERRED=1", comp.status_window.last_status_line)

        # Restore deferred message back to foreground -> preempts again, then acknowledge clears it
        restored = comp.restore_deferred(msg.msg_id)
        self.assertIsNotNone(restored)
        f_res = comp.compile_vdi()
        self.assertTrue(f_res.preempted)
        self.assertEqual(f_res.deferred_count, 0)

        acked = comp.acknowledge_message()
        self.assertIsNotNone(acked)
        assert acked is not None
        self.assertTrue(acked.acknowledged)
        f_clr = comp.compile_vdi()
        self.assertFalse(f_clr.preempted)
        self.assertEqual(f_clr.guard_mode, "WMEX_NORMAL")
        self.assertTrue(all(f_clr.invariants_ok.values()))
        self.assertTrue(TAINT_PREEMPT > 0)


class TestFlexOSProofSuiteAndObligations(unittest.TestCase):
    def test_csid386_coff_fastload_alignment_zero_residual(self) -> None:
        self.assertEqual(align_4096(0), 0)
        self.assertEqual(align_4096(1), 4096)
        self.assertEqual(align_4096(0x1000 + 0x11C78), 0x13000)
        ok, residual = check_coff_fastload_alignment(
            CSID386_COFF_REF["text_start"],
            CSID386_COFF_REF["tsize"],
            CSID386_COFF_REF["stk_size"],
            CSID386_COFF_REF["data_start"],
        )
        self.assertTrue(ok)
        self.assertEqual(residual, 0)

        bad_ok, bad_res = check_coff_fastload_alignment(0x1000, 0x11C78, 0x1000, 0x15000)
        self.assertFalse(bad_ok)
        self.assertEqual(bad_res, 0x1000)

    def test_positive_nominal_pass_and_all_8_adversarial_counterexamples(self) -> None:
        suite = FlexOSProofSuite()
        r1 = suite.step(
            FlexOSTickObservation(
                asr_depth=4,
                net_oip_active=3,
                probs=(0.90, 0.05, 0.03, 0.02),
                arm_distributions=((0.90, 0.05, 0.03, 0.02), (0.88, 0.06, 0.04, 0.02)),
            )
        )
        self.assertTrue(r1.wrapper_report.all_ok)
        self.assertFalse(r1.wrapper_report.preempted)
        self.assertEqual(r1.coff_residual_bytes, 0)
        self.assertEqual(r1.prev_state["pre_oip"], 0)
        self.assertTrue(r1.since_states["since_loclname_locked"])
        self.assertTrue(r1.since_states["since_v86_contained"])

        r2 = suite.step(FlexOSTickObservation(asr_depth=6, net_oip_active=5))
        self.assertEqual(r2.prev_state["pre_oip"], 3)
        self.assertEqual(r2.prev_state["pre_asr_depth"], 4)
        self.assertTrue(all(suite.invariant_summary().values()))

        # Adversarial single-invariant counterexamples for EVERY invariant I1..I8
        adversarial = {
            "I1": FlexOSTickObservation(asr_depth=65),
            "I2": FlexOSTickObservation(p_evbits=0x00000001, p_evflg=0x00000003),
            "I3": FlexOSTickObservation(cancel_cleared_bit=True, bit_has_ev_nocancel=True),
            "I4": FlexOSTickObservation(ring=3, seg_system=True),
            "I5": FlexOSTickObservation(sm_open_granted=True, proc_mid=0x04),
            "I6": FlexOSTickObservation(loclname_mutated_twice=True),
            "I7": FlexOSTickObservation(v86_active=True, v86_cpl=3, v86_iopl=0, v86_lin_addr=0x110000),
            "I8": FlexOSTickObservation(coff_fastload_ok=True, coff_data_start=0x13000),
        }
        self.assertEqual(tuple(sorted(adversarial.keys())), FLEXOS_INVARIANT_IDS)
        for inv_id, bad_obs in adversarial.items():
            probe = FlexOSProofSuite(stream_id=f"fdr::adv_{inv_id}:")
            res = probe.step(bad_obs)
            self.assertIn(inv_id, res.wrapper_report.violated, f"{inv_id} was not flagged")
            self.assertFalse(res.wrapper_report.all_ok)
            self.assertTrue(res.wrapper_report.preempted)
            self.assertEqual(res.wrapper_report.active_mode, "SAFE_PREEMPT")
            self.assertGreater(res.cancel_mask_emitted, 0)
            self.assertFalse(probe.invariant_summary()[inv_id])

    def test_kloster_preemption_coupling_and_fdr_capsule_tamper_detection(self) -> None:
        # Empty superlevel set A_tau == 0 triggers ABSTAIN strong preemption
        s_abstain = FlexOSProofSuite(tau=0.15, phi4_commit=0.65)
        res_abs = s_abstain.step(FlexOSTickObservation(probs=(0.10,) * 10))
        self.assertTrue(res_abs.wrapper_report.all_ok)  # kernel invariants OK
        self.assertTrue(res_abs.wrapper_report.preempted)  # metacog gate preempted
        self.assertEqual(res_abs.metacog["a_tau"], 0)
        self.assertEqual(res_abs.metacog["decision"], "ABSTAIN")
        self.assertTrue(res_abs.since_states["since_metacog_preempt"])

        # Theorem 15 Kloster-Jensen disagreement D_K > dk_threshold triggers strong preemption
        s_dk = FlexOSProofSuite(dk_threshold=0.08)
        res_dk = s_dk.step(
            FlexOSTickObservation(
                arm_distributions=((0.93, 0.03, 0.02, 0.02), (0.02, 0.03, 0.93, 0.02))
            )
        )
        self.assertTrue(res_dk.wrapper_report.preempted)
        self.assertGreater(res_dk.metacog["dk_shannon"], 0.08)
        self.assertGreater(res_dk.cancel_mask_emitted, 0)

        # Replay capsule export -> verify -> tamper detection
        exported = s_dk.export_replay_capsule()
        ok, msg = FlexOSProofSuite.verify_replay_capsule(exported)
        self.assertTrue(ok, msg)

        tampered = copy.deepcopy(exported)
        tampered["capsule"]["records"][0]["payload"]["cancel_mask"] = 0
        ok_t, msg_t = FlexOSProofSuite.verify_replay_capsule(tampered)
        self.assertFalse(ok_t)
        self.assertIn("tampered", msg_t)

    def test_deterministic_bench_runner_and_hygiene(self) -> None:
        bench = run_flexos_obligations_bench()
        self.assertEqual(tuple(bench["invariants_checked"]), FLEXOS_INVARIANT_IDS)
        self.assertTrue(bench["nominal_all_ok"])
        self.assertEqual(bench["csid386_coff_residual_bytes"], 0)
        self.assertEqual(bench["adversarial_total"], 8)
        self.assertEqual(bench["adversarial_caught_count"], 8)
        self.assertTrue(bench["metacog_abstain_preempted"])
        self.assertTrue(bench["metacog_dk_preempted"])
        self.assertTrue(bench["fdr_capsule_verified"])
        self.assertTrue(bench["fdr_tamper_detected"])
        self.assertEqual(bench["constitutional_invariants"], CONSTITUTIONAL_INVARIANTS)

        # Zero U+2014 em dashes across JSON output and all four newly created files
        self.assertNotIn("\u2014", json.dumps(bench))
        repo = Path(__file__).resolve().parents[1]
        for rel in (
            "src/hexnet_dri/flexnet_svc.py",
            "src/sync_gem/wmex_alert.py",
            "src/kildall_core/flexos_obligations.py",
            "tests/test_flexos_integration.py",
        ):
            text = (repo / rel).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"Found U+2014 em dash in {rel}")


if __name__ == "__main__":
    unittest.main()
