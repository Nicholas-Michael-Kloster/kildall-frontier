"""Clean-room DR-DOS architectural primitives grounded in kildall_core.

Implements six verified clean-room architectural models derived from public
specifications and empirical systems invariants of layered DOS/BDOS kernels:
  1. pcmode_shim: Dual-kernel syscall bridge (INT 21h-style API -> BDOS #113)
  2. deblock_cache: Sector deblocking + AccessManager B-Tree directory cache
  3. emm386_v86: Dynamic real/V86 paging monitor + LIM 4.0 16 KB page frames
  4. password_acl: v1 ambient PD-chain vs. v2 attenuated HMAC-SHA384 ACL lattice
  5. drnet_redirector: Local DPH vs. remote drive redirector + CRIT arbitrator
  6. rom_loader: XIP split-segment ROM loader + bounded zero-run codec verifier

Zero proprietary Digital Research source code or binaries are contained in this
package. All runtime checks enforce Halbwachs synchronous observers and
constitutional non-clinical advisory invariants.
"""

from __future__ import annotations

from kildall_core import CONSTITUTIONAL_INVARIANTS

from drdos_cleanroom.deblock_cache import DeblockingCache
from drdos_cleanroom.drnet_redirector import CritDecision, DrNetRedirector, DriveEndpoint
from drdos_cleanroom.emm386_v86 import CpuExecMode, Emm386V86Monitor
from drdos_cleanroom.password_acl import (
    AccessLevel,
    AmbientPdAclV1,
    CapabilityAclV2,
    CapabilityToken,
)
from drdos_cleanroom.pcmode_shim import BdosRequest, PcModeKernel
from drdos_cleanroom.rom_loader import RomImageSpec, RomSplitLoader, decode_zero_run_bounded, encode_zero_run

__all__ = [
    "CONSTITUTIONAL_INVARIANTS",
    "AccessLevel",
    "AmbientPdAclV1",
    "BdosRequest",
    "CapabilityAclV2",
    "CapabilityToken",
    "CpuExecMode",
    "CritDecision",
    "DeblockingCache",
    "DrNetRedirector",
    "DriveEndpoint",
    "Emm386V86Monitor",
    "PcModeKernel",
    "RomImageSpec",
    "RomSplitLoader",
    "decode_zero_run_bounded",
    "encode_zero_run",
]
