"""Clean-room drive redirector (DRNET) & critical-error arbitrator (CRIT).

Separates local Drive Parameter Header (DPH) mounts from redirected network
volumes explicitly (eliminating null-DPH ambiguity) and enforces bounded retry
critical-error arbitration via Halbwachs WatchingGuard plus Kloster Operational
Metacognition fault-distribution gating (A_tau, Phi_4).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Sequence

from kildall_core.halbwachs import VerificationWrapper, WatchingGuard
from kildall_core.metacog import MetacogVerdict, evaluate_metacog_gate


class CritDecision(str, Enum):
    IGNORE = "IGNORE"
    RETRY = "RETRY"
    FAIL = "FAIL"
    ABORT = "ABORT"


@dataclass(frozen=True)
class DriveEndpoint:
    drive_index: int  # 0=A: .. 25=Z:
    kind: str         # "LOCAL_DPH" | "REDIRECTED_NET"
    label: str
    online: bool = True


class DrNetRedirector:
    """Explicit local-vs-redirected drive table with bounded CRIT arbitration."""

    def __init__(self, max_drives: int = 26, max_retries: int = 3) -> None:
        if not (1 <= max_drives <= 26):
            raise ValueError("max_drives must be in 1..26")
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.max_drives = max_drives
        self.max_retries = max_retries
        self._local_dphs: dict[int, DriveEndpoint] = {}
        self._net_redirects: dict[int, DriveEndpoint] = {}
        self._retry_counts: dict[int, int] = {}
        self._tick = 0
        self.guard = WatchingGuard("crit_error_guard", "ACTIVE_IO", "SAFE_ABORT")
        self.wrapper = VerificationWrapper(("I_no_dual_mount", "I_retry_bounded"), guard=self.guard)

    def _validate_drive(self, drive_index: int) -> None:
        if not (0 <= drive_index < self.max_drives):
            raise ValueError(f"drive_index out of range: {drive_index}")

    def _check(self) -> None:
        dual = bool(set(self._local_dphs).intersection(self._net_redirects))
        retry_over = any(c > self.max_retries for c in self._retry_counts.values())
        self.wrapper.check(
            self._tick,
            {"I_no_dual_mount": dual, "I_retry_bounded": retry_over},
            abort_cond=retry_over,
            abort_reason="crit_retry_budget_exceeded",
        )
        self._tick += 1

    def mount_local(self, drive_index: int, label: str, online: bool = True) -> None:
        self._validate_drive(drive_index)
        if drive_index in self._net_redirects:
            raise ValueError(f"Drive {drive_index} is already network-redirected; unmount first")
        self._local_dphs[drive_index] = DriveEndpoint(drive_index, "LOCAL_DPH", label, online)
        self._check()

    def mount_network(self, drive_index: int, unc_target: str, online: bool = True) -> None:
        self._validate_drive(drive_index)
        if drive_index in self._local_dphs:
            raise ValueError(f"Drive {drive_index} is already a local DPH drive; unmount first")
        self._net_redirects[drive_index] = DriveEndpoint(drive_index, "REDIRECTED_NET", unc_target, online)
        self._check()

    def unmount(self, drive_index: int) -> None:
        self._validate_drive(drive_index)
        self._local_dphs.pop(drive_index, None)
        self._net_redirects.pop(drive_index, None)
        self._retry_counts.pop(drive_index, None)
        self._check()

    def resolve_drive(self, drive_index: int) -> DriveEndpoint | None:
        """Explicitly resolve local DPH first, then redirected network table."""
        self._validate_drive(drive_index)
        if drive_index in self._local_dphs:
            return self._local_dphs[drive_index]
        return self._net_redirects.get(drive_index)

    def drive_exists(self, drive_index: int) -> bool:
        return self.resolve_drive(drive_index) is not None

    def arbitrate_critical_error(self, drive_index: int, transient: bool, allow_fail: bool = True) -> CritDecision:
        """Deterministic INT 24h critical-error policy with hard retry bound."""
        self._validate_drive(drive_index)
        ep = self.resolve_drive(drive_index)
        if ep is None:
            return CritDecision.FAIL if allow_fail else CritDecision.ABORT
        used = self._retry_counts.get(drive_index, 0)
        if transient and used < self.max_retries:
            self._retry_counts[drive_index] = used + 1
            self._check()
            return CritDecision.RETRY
        self._retry_counts[drive_index] = 0
        if allow_fail:
            self._check()
            return CritDecision.FAIL
        self.wrapper.check(
            self._tick,
            {"I_no_dual_mount": False, "I_retry_bounded": False},
            abort_cond=True,
            abort_reason="non_recoverable_crit_error",
        )
        self._tick += 1
        return CritDecision.ABORT

    def triage_fault_distribution(
        self,
        fault_probs: Sequence[float],
        tau: float = 0.15,
        phi4_commit: float = 0.65,
    ) -> MetacogVerdict:
        """Advisory Kloster A_tau / Phi_4 triage over competing I/O fault diagnoses."""
        return evaluate_metacog_gate(fault_probs, tau=tau, phi4_commit=phi4_commit)
