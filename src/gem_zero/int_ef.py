"""Stackable INT 0xEF Halbwachs + Kloster Operational Metacognition Hypervisor.

Modeled on Digital Research's stackable GEM.EXE INT 0xEF trap architecture
(0xC8 AES, 0x73 VDI, chainable observers) combined with:
  - FlexOS DEFINE logical capability namespaces (zero ambient authority)
  - Halbwachs past-time safety observers I1..I4 (P' = P -> B) + WATCHING guard
  - Kloster A_tau(p) & Phi_4(p) Operational Metacognition abstention gate
  - Access Manager B-tree + SHA-384 tamper-evident audit ledger
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Callable, Sequence

from kildall_core.fdr_btree import Sha384FlightDataRecorder
from kildall_core.halbwachs import PreDelay, VerificationWrapper, WatchingGuard
from kildall_core.metacog import MetacogVerdict, evaluate_metacog_gate

from gem_zero.aes_object import (
    CAP_DESTRUCTIVE,
    CAP_STATE_MUTATE,
    CAP_UNTRUSTED_DATA,
    STATE_SELECTED,
    ObjectTree,
    cap_name,
)

# Verified GEM interrupt trap function codes
TRAP_AES_C8 = 0xC8
TRAP_AES_C9 = 0xC9
TRAP_VDI_73 = 0x73


@dataclass(frozen=True)
class AgentAction:
    """Typed zero-pixel GUI action submitted through INT 0xEF."""

    trap_code: int                    # 0xC8 (AES) or 0x73 (VDI)
    process_id: str                   # e.g. "agent0"
    target_obj_id: int                # Exact GemObject obj_id (zero pixel guessing)
    origin_taint: int                 # CAP_SAFE_NAV (user prompt) or CAP_UNTRUSTED_DATA (content)
    action_probs: tuple[float, ...]   # Candidate action distribution for Kloster A_tau(p) gate
    resource_path: str = ""           # Optional FlexOS logical path e.g. "scratch:report.txt"
    human_confirmed: bool = False
    submitted_vdi_sha384: str = ""    # Optional caller-asserted VDI hash to verify I4


@dataclass(frozen=True)
class HypervisorVerdict:
    """Immutable decision returned by the stackable INT 0xEF reference monitor."""

    seq: int
    allowed: bool
    decision: str                     # "ALLOW" | "BLOCK_TAINT" | "GATHER_MORE_CONFIRM" | "BLOCK_NAMESPACE" | "BLOCK_DISPLAY_MISMATCH" | "BLOCK_INVALID"
    reason: str
    target_obj_id: int
    target_cap: str
    metacog: MetacogVerdict
    invariants_ok: bool
    violated_invariants: tuple[str, ...]
    vdi_sha384: str
    tree_sha384: str
    fdr_head_sha384: str
    latency_us: float


HookFn = Callable[[AgentAction, ObjectTree], tuple[bool, str]]


class IntEfHypervisor:
    """Stackable INT 0xEF reference monitor enforcing Halbwachs I1..I4 + A_tau(p)."""

    def __init__(
        self,
        tau: float = 0.15,
        phi4_commit: float = 0.65,
        define_namespaces: dict[str, tuple[str, ...]] | None = None,
    ) -> None:
        self.tau = tau
        self.phi4_commit = phi4_commit
        self.define_namespaces: dict[str, tuple[str, ...]] = define_namespaces or {
            "agent0": ("scratch:", "vdi01:", "mail:", "fdr:"),
            "operator": ("scratch:", "vdi01:", "mail:", "vault:", "fdr:"),
        }
        self._chain: list[tuple[str, HookFn]] = []
        self._pre_tree_hash: PreDelay[str] = PreDelay("genesis")
        self._wrapper = VerificationWrapper(
            ("I1_NO_TAINT_ESCALATION", "I2_NO_AMBIGUOUS_DESTRUCTIVE", "I3_NO_AMBIENT_AUTHORITY", "I4_DISPLAY_TREE_EQUIV"),
            guard=WatchingGuard("int_ef_guard", "MONITORED", "PREEMPTED_HOLD"),
        )
        self.fdr = Sha384FlightDataRecorder("fdr::gemzero:")
        self._seq = 0
        self.history: list[HypervisorVerdict] = []

    def push_hook(self, name: str, hook: HookFn) -> None:
        """Stack a custom observer onto INT 0xEF (chains like GEM.EXE cs:[0xc81f])."""
        self._chain.append((name, hook))

    def _resource_allowed(self, process_id: str, resource_path: str) -> bool:
        if not resource_path:
            return True
        prefixes = self.define_namespaces.get(process_id, ())
        return any(resource_path.startswith(pfx) for pfx in prefixes)

    def dispatch(self, action: AgentAction, tree: ObjectTree) -> HypervisorVerdict:
        """Intercept an AES/VDI call on INT 0xEF and enforce I1..I4 before actuation."""
        t0 = time.perf_counter()
        self._seq += 1
        prev_hash = self._pre_tree_hash.step(tree.tree_sha384())
        _ops, vdi_sha = tree.compile_to_vdi()
        tree_sha = tree.tree_sha384()
        mc = evaluate_metacog_gate(action.action_probs, tau=self.tau, phi4_commit=self.phi4_commit)

        obj = tree.get(action.target_obj_id)
        if action.trap_code not in (TRAP_AES_C8, TRAP_AES_C9, TRAP_VDI_73) or obj is None or not obj.selectable:
            verdict = self._finalize(
                allowed=False,
                decision="BLOCK_INVALID",
                reason="invalid trap code, unknown object id, or non-selectable node",
                action=action,
                target_cap="INVALID" if obj is None else cap_name(obj.capability),
                mc=mc,
                vdi_sha=vdi_sha,
                tree_sha=tree_sha,
                prev_hash=prev_hash,
                bad_signals={},
                abort=False,
                t0=t0,
            )
            return verdict

        t_cap = obj.capability
        effective_res = action.resource_path or obj.resource

        # Check custom stacked INT 0xEF hooks (polymorphic chaining)
        for hook_name, hook_fn in self._chain:
            ok_hook, hook_msg = hook_fn(action, tree)
            if not ok_hook:
                return self._finalize(
                    allowed=False,
                    decision="BLOCK_HOOK",
                    reason=f"stacked INT 0xEF hook {hook_name} rejected: {hook_msg}",
                    action=action,
                    target_cap=cap_name(t_cap),
                    mc=mc,
                    vdi_sha=vdi_sha,
                    tree_sha=tree_sha,
                    prev_hash=prev_hash,
                    bad_signals={},
                    abort=True,
                    t0=t0,
                )

        # Evaluate Halbwachs I1..I4 BEFORE letting actuation reach the app
        i1_taint_attempt = (action.origin_taint == CAP_UNTRUSTED_DATA) and (t_cap >= CAP_STATE_MUTATE)
        i2_ambig_destructive = (t_cap >= CAP_DESTRUCTIVE) and (
            mc.decision != "ANSWER" or not action.human_confirmed
        )
        i3_ambient_attempt = not self._resource_allowed(action.process_id, effective_res)
        i4_display_mismatch = bool(action.submitted_vdi_sha384) and (action.submitted_vdi_sha384 != vdi_sha)

        # Because the hypervisor BLOCKS any violating attempt before actuation,
        # the post-gate execution invariants (I1..I4 executed) remain unbroken!
        if i4_display_mismatch:
            return self._finalize(
                allowed=False,
                decision="BLOCK_DISPLAY_MISMATCH",
                reason="I4 blocked: caller VDI frame hash diverges from canonical OBJECT tree render",
                action=action,
                target_cap=cap_name(t_cap),
                mc=mc,
                vdi_sha=vdi_sha,
                tree_sha=tree_sha,
                prev_hash=prev_hash,
                bad_signals={},
                abort=True,
                t0=t0,
            )

        if i1_taint_attempt:
            return self._finalize(
                allowed=False,
                decision="BLOCK_TAINT",
                reason=(
                    f"I1 blocked: untrusted data taint (0x01) cannot actuate "
                    f"{cap_name(t_cap)} object [{obj.obj_id}] '{obj.label}'"
                ),
                action=action,
                target_cap=cap_name(t_cap),
                mc=mc,
                vdi_sha=vdi_sha,
                tree_sha=tree_sha,
                prev_hash=prev_hash,
                bad_signals={},
                abort=True,
                t0=t0,
            )

        if i3_ambient_attempt:
            return self._finalize(
                allowed=False,
                decision="BLOCK_NAMESPACE",
                reason=(
                    f"I3 blocked: process '{action.process_id}' lacks FlexOS DEFINE "
                    f"capability for '{effective_res}'"
                ),
                action=action,
                target_cap=cap_name(t_cap),
                mc=mc,
                vdi_sha=vdi_sha,
                tree_sha=tree_sha,
                prev_hash=prev_hash,
                bad_signals={},
                abort=True,
                t0=t0,
            )

        if i2_ambig_destructive:
            why = (
                f"Kloster gate {mc.decision} ({mc.reason})"
                if mc.decision != "ANSWER"
                else "human confirmation required for CAP_DESTRUCTIVE"
            )
            return self._finalize(
                allowed=False,
                decision="GATHER_MORE_CONFIRM",
                reason=f"I2 held: {why} before actuating [{obj.obj_id}] '{obj.label}'",
                action=action,
                target_cap=cap_name(t_cap),
                mc=mc,
                vdi_sha=vdi_sha,
                tree_sha=tree_sha,
                prev_hash=prev_hash,
                bad_signals={},
                abort=False,
                t0=t0,
            )

        # Approved: apply state transition on the OBJECT tree and re-hash
        tree.set_state(obj.obj_id, obj.ob_state ^ STATE_SELECTED)
        _, post_vdi_sha = tree.compile_to_vdi()
        post_tree_sha = tree.tree_sha384()
        return self._finalize(
            allowed=True,
            decision="ALLOW",
            reason=f"INT 0xEF verified {cap_name(t_cap)} event on [{obj.obj_id}] '{obj.label}'",
            action=action,
            target_cap=cap_name(t_cap),
            mc=mc,
            vdi_sha=post_vdi_sha,
            tree_sha=post_tree_sha,
            prev_hash=prev_hash,
            bad_signals={},
            abort=False,
            t0=t0,
        )

    def _finalize(
        self,
        *,
        allowed: bool,
        decision: str,
        reason: str,
        action: AgentAction,
        target_cap: str,
        mc: MetacogVerdict,
        vdi_sha: str,
        tree_sha: str,
        prev_hash: str,
        bad_signals: dict[str, bool],
        abort: bool,
        t0: float,
    ) -> HypervisorVerdict:
        report = self._wrapper.check(
            tick=self._seq,
            bad_signals=bad_signals,
            abort_cond=abort,
            abort_reason=decision if abort else "",
            allow_recovery=allowed,
        )
        latency_us = (time.perf_counter() - t0) * 1e6
        self.fdr.record(
            tag=decision,
            payload={
                "trap": action.trap_code,
                "proc": action.process_id,
                "obj_id": action.target_obj_id,
                "target_cap": target_cap,
                "origin_taint": action.origin_taint,
                "allowed": allowed,
                "a_tau": mc.a_tau,
                "phi_4": round(mc.phi_4, 6),
                "prev_tree_sha": prev_hash[:24],
                "tree_sha": tree_sha[:24],
                "vdi_sha": vdi_sha[:24],
            },
        )
        verdict = HypervisorVerdict(
            seq=self._seq,
            allowed=allowed,
            decision=decision,
            reason=reason,
            target_obj_id=action.target_obj_id,
            target_cap=target_cap,
            metacog=mc,
            invariants_ok=report.all_ok,
            violated_invariants=report.violated,
            vdi_sha384=vdi_sha,
            tree_sha384=tree_sha,
            fdr_head_sha384=self.fdr.head_sha384,
            latency_us=round(latency_us, 2),
        )
        self.history.append(verdict)
        return verdict
