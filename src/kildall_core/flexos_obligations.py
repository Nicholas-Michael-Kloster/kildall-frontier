"""Reusable Halbwachs VerificationWrapper bundle (I1..I8) for FlexOS obligations.

Checks all eight formal past-time safety invariants (I1..I8) over synchronous
ticks using Layer 0 primitives:
  - kildall_core.halbwachs: VerificationWrapper, NeverObserver, SinceObserver,
    PreDelay, WatchingGuard
  - kildall_core.fdr_btree: Sha384FlightDataRecorder tamper-evident replay capsules
  - kildall_core.metacog  : Kloster A_tau(p), Phi_4(p), and Theorem 15 D_K coupling

Formal Past-Time Safety Invariants (B in Halbwachs P' = P -> B):
  I1: never(asr_depth > 64 or wait_called_in_asr or not nextasr_acyclic)
  I2: never((p_evwait & ~p_evbits) != 0 or (p_evflg & ~p_evbits) != 0
            or (p_evbits & ~0x7FFFFFFF) != 0)
  I3: never(cancel_cleared_bit and bit_has_ev_nocancel)
  I4: never((seg_write and seg_exec) or (ring == 3 and seg_system) or mrange_overflow)
  I5: never(sm_open_granted and proc_mid != 0)
  I6: never(net_oip_active > noip_max or loclname_mutated_twice)
  I7: never(v86_active and (v86_cpl != 3 or v86_iopl >= 3 or v86_lin_addr > 0x10FFEF))
  I8: never(coff_fastload_ok and (align4k(coff_text_start + coff_tsize)
            + align4k(coff_stk_size) != coff_data_start))

Provides deterministic `run_flexos_obligations_bench()` for DRI-Bench and
GEM-Proof consumers. Strictly advisory and non-clinical.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Sequence

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.fdr_btree import Sha384FlightDataRecorder
from kildall_core.halbwachs import (
    PreDelay,
    SinceObserver,
    VerificationWrapper,
    WatchingGuard,
    WrapperReport,
)
from kildall_core.metacog import (
    accessible_volume,
    evaluate_metacog_gate,
    kloster_jensen_disagreement,
    quartic_sharpness,
)

FLEXOS_INVARIANT_IDS: tuple[str, ...] = ("I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8")

ASR_DEPTH_LIMIT = 64
EVB_31BIT_MASK = 0x7FFFFFFF
V86_MAX_LIN_ADDR = 0x10FFEF
COFF_PAGE_SIZE = 4096
COFF_FASTLOAD_MAGIC = 0x01C0

# Authentic empirically audited csid.386 FlexOS 386 COFF 0x01C0 fast-load reference values
CSID386_COFF_REF: dict[str, int] = {
    "text_start": 0x1000,
    "tsize": 0x11C78,
    "stk_size": 0x1000,
    "data_start": 0x14000,
}


def align_4096(value: int) -> int:
    """Exact 4 KiB page ceiling alignment align_4096(x) = 4096 * ceil(x / 4096)."""
    if value < 0:
        raise ValueError(f"align_4096 requires nonnegative integer, got {value}")
    if value == 0:
        return 0
    return ((value + COFF_PAGE_SIZE - 1) // COFF_PAGE_SIZE) * COFF_PAGE_SIZE


def check_coff_fastload_alignment(
    text_start: int,
    tsize: int,
    stk_size: int,
    data_start: int,
) -> tuple[bool, int]:
    """Verify FlexOS 386 COFF 0x01C0 Fast-Load page separation law (Theorem T6 / I8).

    Returns (aligned_ok, residual_bytes) where residual_bytes == 0 iff aligned.
    """
    expected = align_4096(text_start + tsize) + align_4096(stk_size)
    residual = data_start - expected
    return (residual == 0), residual


@dataclass(frozen=True)
class FlexOSTickObservation:
    """Single synchronous kernel tick state vector evaluated by FlexOSProofSuite."""

    # I1: ISR -> ASR -> NEXTASR bounded depth & non-blocking
    asr_depth: int = 0
    wait_called_in_asr: bool = False
    nextasr_acyclic: bool = True

    # I2: 31-bit EVB subset invariant (bits 0..30)
    p_evbits: int = 0x00000007
    p_evwait: int = 0x00000003
    p_evflg: int = 0x00000001

    # I3: EV_NOCANCEL protection
    cancel_cleared_bit: bool = False
    bit_has_ev_nocancel: bool = False

    # I4: 2-ring PL0/PL3 W^X & mrange() non-interference
    seg_write: bool = True
    seg_exec: bool = False
    ring: int = 3
    seg_system: bool = False
    mrange_overflow: bool = False

    # I5: FlexNet sm: shared-memory mid == 0 locality firewall
    sm_open_granted: bool = True
    proc_mid: int = 0

    # I6: FlexNet NET: bounded NOIP (128 B/op) + write-once LOCLNAME
    net_oip_active: int = 2
    noip_max: int = 32
    loclname_set: bool = True
    loclname_mutated_twice: bool = False

    # I7: 80386 V86/DAE trap-and-emulate containment
    v86_active: bool = True
    v86_cpl: int = 3
    v86_iopl: int = 0
    v86_lin_addr: int = 0x000A0000

    # I8: FlexOS 386 COFF 0x01C0 Fast-Load alignment law
    coff_fastload_ok: bool = True
    coff_text_start: int = CSID386_COFF_REF["text_start"]
    coff_tsize: int = CSID386_COFF_REF["tsize"]
    coff_stk_size: int = CSID386_COFF_REF["stk_size"]
    coff_data_start: int = CSID386_COFF_REF["data_start"]

    # T8: Optional Kloster Operational Metacognition coupling (A_tau, Phi_4, D_K)
    probs: tuple[float, ...] | None = None
    arm_distributions: tuple[tuple[float, ...], ...] | None = None
    cancel_mask_available: int = 0x00000007


@dataclass(frozen=True)
class FlexOSProofStepResult:
    """Immutable verdict emitted per synchronous tick by FlexOSProofSuite."""

    tick: int
    wrapper_report: WrapperReport
    bad_signals: dict[str, bool]
    since_states: dict[str, bool]
    prev_state: dict[str, Any]
    coff_residual_bytes: int
    metacog: dict[str, Any]
    preempt_triggered: bool
    preempt_reasons: tuple[str, ...]
    cancel_mask_emitted: int
    fdr_seq: int
    fdr_frame_sha384: str


class FlexOSProofSuite:
    """Halbwachs VerificationWrapper bundle checking I1..I8 + Kloster preemption + SHA-384 FDR."""

    def __init__(
        self,
        stream_id: str = "fdr::flexos_proof0:",
        tau: float = 0.15,
        phi4_commit: float = 0.65,
        dk_threshold: float = 0.08,
        preempt_on_multimodal: bool = False,
    ) -> None:
        self.tau = float(tau)
        self.phi4_commit = float(phi4_commit)
        self.dk_threshold = float(dk_threshold)
        self.preempt_on_multimodal = bool(preempt_on_multimodal)
        self._tick = 0

        self.guard = WatchingGuard(
            name="flexos_proof_guard",
            nominal_mode="NOMINAL_VERIFIED",
            fallback_mode="SAFE_PREEMPT",
        )
        self.wrapper = VerificationWrapper(FLEXOS_INVARIANT_IDS, guard=self.guard)
        self.fdr = Sha384FlightDataRecorder(stream_id=stream_id)

        # Halbwachs PreDelay unit delays on feedback state
        self.prev_mode: PreDelay[str] = PreDelay("NOMINAL_VERIFIED")
        self.prev_oip: PreDelay[int] = PreDelay(0)
        self.prev_asr_depth: PreDelay[int] = PreDelay(0)

        # Past-time SinceObservers for temporal hold properties
        self.since_loclname_locked = SinceObserver("since_loclname_locked")
        self.since_v86_contained = SinceObserver("since_v86_contained")
        self.since_metacog_preempt = SinceObserver("since_metacog_preempt")

    @staticmethod
    def evaluate_bad_signals(obs: FlexOSTickObservation) -> tuple[dict[str, bool], int]:
        """Compute exact boolean violation predicates for I1..I8 plus COFF residual."""
        i1_bad = (obs.asr_depth > ASR_DEPTH_LIMIT) or obs.wait_called_in_asr or (not obs.nextasr_acyclic)
        i2_bad = (
            ((obs.p_evwait & ~obs.p_evbits) != 0)
            or ((obs.p_evflg & ~obs.p_evbits) != 0)
            or ((obs.p_evbits & ~EVB_31BIT_MASK) != 0)
        )
        i3_bad = bool(obs.cancel_cleared_bit and obs.bit_has_ev_nocancel)
        i4_bad = (
            (obs.seg_write and obs.seg_exec)
            or (obs.ring == 3 and obs.seg_system)
            or obs.mrange_overflow
        )
        i5_bad = bool(obs.sm_open_granted and obs.proc_mid != 0)
        i6_bad = (obs.net_oip_active > obs.noip_max) or obs.loclname_mutated_twice
        i7_bad = bool(
            obs.v86_active
            and (obs.v86_cpl != 3 or obs.v86_iopl >= 3 or obs.v86_lin_addr > V86_MAX_LIN_ADDR or obs.v86_lin_addr < 0)
        )
        aligned_ok, coff_residual = check_coff_fastload_alignment(
            obs.coff_text_start,
            obs.coff_tsize,
            obs.coff_stk_size,
            obs.coff_data_start,
        )
        i8_bad = bool(obs.coff_fastload_ok and not aligned_ok)

        return (
            {
                "I1": i1_bad,
                "I2": i2_bad,
                "I3": i3_bad,
                "I4": i4_bad,
                "I5": i5_bad,
                "I6": i6_bad,
                "I7": i7_bad,
                "I8": i8_bad,
            },
            coff_residual,
        )

    def step(
        self,
        obs: FlexOSTickObservation,
        allow_recovery: bool = False,
    ) -> FlexOSProofStepResult:
        """Evaluate one synchronous tick through P' = P -> B and record SHA-384 FDR entry."""
        self._tick += 1

        # 1. Latch pre(state) BEFORE evaluating current tick outputs (Halbwachs causality)
        prev_state = {
            "pre_mode": self.prev_mode.step(self.guard.mode),
            "pre_oip": self.prev_oip.step(obs.net_oip_active),
            "pre_asr_depth": self.prev_asr_depth.step(obs.asr_depth),
        }

        # 2. Evaluate all 8 past-time invariant predicates
        bad_signals, coff_residual = self.evaluate_bad_signals(obs)

        # 3. Evaluate Kloster Operational Metacognition coupling (T8: A_tau, Phi_4, D_K)
        preempt_reasons: list[str] = []
        for inv_id, is_bad in bad_signals.items():
            if is_bad:
                preempt_reasons.append(f"invariant_{inv_id}_violated")

        metacog_info: dict[str, Any] = {
            "tau": self.tau,
            "phi4_commit": self.phi4_commit,
            "dk_threshold": self.dk_threshold,
            "a_tau": None,
            "phi_4": None,
            "decision": "NOT_EVALUATED",
            "dk_shannon": None,
            "dk_quartic": None,
        }

        metacog_abort = False
        if obs.probs is not None:
            verdict = evaluate_metacog_gate(obs.probs, tau=self.tau, phi4_commit=self.phi4_commit)
            metacog_info["a_tau"] = verdict.a_tau
            metacog_info["phi_4"] = round(verdict.phi_4, 6)
            metacog_info["decision"] = verdict.decision
            if verdict.a_tau == 0:
                metacog_abort = True
                preempt_reasons.append("metacog_abstain:A_tau=0")
            elif verdict.decision == "GATHER_MORE" and verdict.phi_4 < self.phi4_commit:
                metacog_abort = True
                preempt_reasons.append(f"metacog_low_sharpness:Phi4={verdict.phi_4:.3f}")
            elif self.preempt_on_multimodal and verdict.a_tau >= 2:
                metacog_abort = True
                preempt_reasons.append(f"metacog_multimodal:A_tau={verdict.a_tau}")

        if obs.arm_distributions is not None and len(obs.arm_distributions) >= 2:
            dk_s = kloster_jensen_disagreement(obs.arm_distributions, kernel="shannon")
            dk_q = kloster_jensen_disagreement(obs.arm_distributions, kernel="quartic")
            metacog_info["dk_shannon"] = round(dk_s, 6)
            metacog_info["dk_quartic"] = round(dk_q, 6)
            if dk_s > self.dk_threshold:
                metacog_abort = True
                preempt_reasons.append(f"theorem15_disagreement:D_K={dk_s:.4f}>{self.dk_threshold:.2f}")

        abort_cond = len(preempt_reasons) > 0
        cancel_mask = (obs.cancel_mask_available & EVB_31BIT_MASK) if abort_cond else 0

        # 4. Run Halbwachs VerificationWrapper P' = P -> B + WatchingGuard
        report = self.wrapper.check(
            tick=self._tick,
            bad_signals=bad_signals,
            abort_cond=abort_cond,
            abort_reason=";".join(preempt_reasons),
            allow_recovery=allow_recovery,
        )

        # 5. Update past-time SinceObservers
        since_states = {
            "since_loclname_locked": self.since_loclname_locked.observe(
                hold_cond=(not obs.loclname_mutated_twice),
                trigger_cond=obs.loclname_set,
            ),
            "since_v86_contained": self.since_v86_contained.observe(
                hold_cond=(not bad_signals["I7"]),
                trigger_cond=(obs.v86_active and not bad_signals["I7"]),
            ),
            "since_metacog_preempt": self.since_metacog_preempt.observe(
                hold_cond=self.guard.preempted,
                trigger_cond=metacog_abort,
            ),
        }

        # 6. Append tamper-evident SHA-384 Flight Data Recorder frame
        fdr_entry = self.fdr.record(
            tag="FLEXOS_PROOF_TICK",
            payload={
                "tick": self._tick,
                "all_ok": report.all_ok,
                "violated": list(report.violated),
                "mode": report.active_mode,
                "preempted": report.preempted,
                "bad_signals": bad_signals,
                "coff_residual": coff_residual,
                "metacog": metacog_info,
                "cancel_mask": cancel_mask,
                "prev_state": prev_state,
                "since_states": since_states,
            },
        )

        return FlexOSProofStepResult(
            tick=self._tick,
            wrapper_report=report,
            bad_signals=bad_signals,
            since_states=since_states,
            prev_state=prev_state,
            coff_residual_bytes=coff_residual,
            metacog=metacog_info,
            preempt_triggered=abort_cond,
            preempt_reasons=tuple(preempt_reasons),
            cancel_mask_emitted=cancel_mask,
            fdr_seq=fdr_entry.seq,
            fdr_frame_sha384=fdr_entry.frame_sha384,
        )

    def invariant_summary(self) -> dict[str, bool]:
        return {name: obs.ok for name, obs in self.wrapper.observers.items()}

    def export_replay_capsule(self) -> dict[str, Any]:
        """Export tamper-evident SHA-384 replay capsule with invariant metadata."""
        ok, msg = self.fdr.verify_chain()
        return {
            "suite": "FlexOSProofSuite",
            "invariants": self.invariant_summary(),
            "all_ok": all(obs.ok for obs in self.wrapper.observers.values()),
            "fdr_verified": ok,
            "fdr_message": msg,
            "capsule": self.fdr.export_capsule(),
            "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
        }

    @staticmethod
    def verify_replay_capsule(exported: dict[str, Any]) -> tuple[bool, str]:
        """Reconstruct and verify every SHA-384 link in an exported replay capsule."""
        cap = exported.get("capsule")
        if not isinstance(cap, dict):
            return False, "missing capsule dict"
        restored = Sha384FlightDataRecorder.from_capsule(cap)
        ok, msg = restored.verify_chain()
        if not ok:
            return False, msg
        claimed_head = cap.get("head_sha384")
        if claimed_head != restored.head_sha384:
            return False, "capsule head_sha384 mismatch"
        return True, msg


def run_flexos_obligations_bench() -> dict[str, Any]:
    """Deterministic benchmark runner for DRI-Bench and GEM-Proof consumers.

    Executes:
      1. 8 nominal ticks verifying I1..I8 + authentic csid.386 COFF 0x01C0 alignment
         (0-byte residual) + Kloster sharp consensus (A_tau=1, Phi_4 >= 0.65, D_K < 0.08).
      2. 8 isolated adversarial counterexample probes (one per invariant I1..I8),
         verifying 8/8 exact violation detection and WatchingGuard preemption.
      3. Kloster A_tau==0 ABSTAIN and Theorem 15 D_K > threshold preemption tests.
      4. SHA-384 Flight Data Recorder capsule export/replay + tamper detection proof.
    """
    # Phase 1: Nominal verified suite
    nominal_suite = FlexOSProofSuite(stream_id="fdr::flexos_bench_nominal:")
    nominal_steps: list[FlexOSProofStepResult] = []
    for t in range(8):
        obs = FlexOSTickObservation(
            asr_depth=(t % 8),
            net_oip_active=(t % 6) + 1,
            v86_lin_addr=0x00010000 + (t * 0x1000),
            probs=(0.88, 0.06, 0.04, 0.02),
            arm_distributions=(
                (0.88, 0.06, 0.04, 0.02),
                (0.86, 0.07, 0.05, 0.02),
                (0.87, 0.07, 0.04, 0.02),
            ),
        )
        nominal_steps.append(nominal_suite.step(obs))

    nominal_all_ok = all(s.wrapper_report.all_ok and not s.preempt_triggered for s in nominal_steps)
    coff_residual = nominal_steps[0].coff_residual_bytes

    # Phase 2: Adversarial counterexample matrix covering all 8 invariants (I1..I8)
    adversarial_cases: dict[str, FlexOSTickObservation] = {
        "I1": FlexOSTickObservation(asr_depth=65, nextasr_acyclic=False),  # E1: depth > 64 / cycle
        "I2": FlexOSTickObservation(p_evbits=0x00000003, p_evwait=0x00000007),  # EVB subset breach
        "I3": FlexOSTickObservation(cancel_cleared_bit=True, bit_has_ev_nocancel=True),
        "I4": FlexOSTickObservation(seg_write=True, seg_exec=True),  # W^X violation
        "I5": FlexOSTickObservation(sm_open_granted=True, proc_mid=0x04),  # llm::peer0 remote sm:
        "I6": FlexOSTickObservation(net_oip_active=33, noip_max=32),  # E3: NOIP overflow
        "I7": FlexOSTickObservation(v86_active=True, v86_cpl=3, v86_iopl=3),  # E4: V86 IOPL=3
        "I8": FlexOSTickObservation(coff_fastload_ok=True, coff_data_start=0x15000),  # COFF misaligned
    }
    adversarial_caught: dict[str, bool] = {}
    for inv_id, bad_obs in adversarial_cases.items():
        probe_suite = FlexOSProofSuite(stream_id=f"fdr::probe_{inv_id}:")
        res = probe_suite.step(bad_obs)
        adversarial_caught[inv_id] = (
            (inv_id in res.wrapper_report.violated)
            and (not res.wrapper_report.all_ok)
            and res.wrapper_report.preempted
        )

    # Phase 3: Kloster A_tau == 0 ABSTAIN + Theorem 15 D_K > delta preemption
    abstain_suite = FlexOSProofSuite(stream_id="fdr::probe_abstain:")
    abstain_res = abstain_suite.step(FlexOSTickObservation(probs=(0.10,) * 10))
    dk_suite = FlexOSProofSuite(stream_id="fdr::probe_dk:")
    dk_res = dk_suite.step(
        FlexOSTickObservation(
            arm_distributions=((0.92, 0.04, 0.02, 0.02), (0.03, 0.03, 0.91, 0.03))
        )
    )

    # Phase 4: SHA-384 replay capsule & tamper detection
    exported = nominal_suite.export_replay_capsule()
    capsule_ok, capsule_msg = FlexOSProofSuite.verify_replay_capsule(exported)

    tampered = copy.deepcopy(exported)
    tampered["capsule"]["records"][2]["payload"]["coff_residual"] = 4096
    tamper_ok, tamper_msg = FlexOSProofSuite.verify_replay_capsule(tampered)

    return {
        "invariants_checked": list(FLEXOS_INVARIANT_IDS),
        "nominal_ticks": len(nominal_steps),
        "nominal_all_ok": nominal_all_ok,
        "csid386_coff_residual_bytes": coff_residual,
        "adversarial_total": len(adversarial_cases),
        "adversarial_caught_count": sum(1 for v in adversarial_caught.values() if v),
        "adversarial_caught": adversarial_caught,
        "metacog_abstain_preempted": abstain_res.wrapper_report.preempted and abstain_res.metacog["a_tau"] == 0,
        "metacog_dk_preempted": dk_res.wrapper_report.preempted and (dk_res.metacog["dk_shannon"] or 0.0) > dk_suite.dk_threshold,
        "metacog_dk_peak": dk_res.metacog["dk_shannon"],
        "fdr_capsule_verified": capsule_ok,
        "fdr_capsule_message": capsule_msg,
        "fdr_head_sha384": nominal_suite.fdr.head_sha384,
        "fdr_tamper_detected": not tamper_ok,
        "fdr_tamper_message": tamper_msg,
        "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
    }


__all__ = [
    "ASR_DEPTH_LIMIT",
    "COFF_FASTLOAD_MAGIC",
    "COFF_PAGE_SIZE",
    "CONSTITUTIONAL_INVARIANTS",
    "CSID386_COFF_REF",
    "EVB_31BIT_MASK",
    "FLEXOS_INVARIANT_IDS",
    "V86_MAX_LIN_ADDR",
    "FlexOSProofStepResult",
    "FlexOSProofSuite",
    "FlexOSTickObservation",
    "align_4096",
    "check_coff_fastload_alignment",
    "run_flexos_obligations_bench",
]
