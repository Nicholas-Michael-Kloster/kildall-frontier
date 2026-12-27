# Clean-Room DR-DOS Architectural Primitives (`drdos_cleanroom`)

This package implements six clean-room operating-system primitives inspired by layered DOS/BDOS kernel specifications and verified by Halbwachs past-time observers (`PreDelay`, `NeverObserver`, `WatchingGuard`) over Layer 0 `kildall_core`.

```text
  Guest / Shell --> pcmode_shim (INT 21h -> BDOS #113, handle/lock conservation)
                         |--> password_acl (v1 ambient PD flaw vs. v2 HMAC-SHA384)
                         |--> drnet_redirector (local DPH vs. net + bounded CRIT)
                         +--> deblock_cache (sector deblocking + B-Tree FASTOPEN)
  Protected V86 --> emm386_v86 (dynamic Real <-> V86 paging, LIM 4.0, DR0@FFFF0)
  ROM / Boot    --> rom_loader (XIP split-segment loader + bounded zero-run codec)
```

## Runnable Three-Line Example

```python
from drdos_cleanroom import Emm386V86Monitor, PcModeKernel
mon = Emm386V86Monitor(total_ems_pages=16, dynamic_mode_switch=True)
h = mon.allocate_handle(4); mon.map_page(h, 0, 0)
assert mon.cr0_pe and mon.eflags_vm  # enters V86 paging on first active mapping
```

## Scope and Failure Boundaries

- Models architectural state transitions, finite resource invariants, and security boundaries in pure Python over `kildall_core`; it is not a cycle-accurate x86 CPU emulator and does not contain any proprietary Digital Research source code or binaries.
- Real-mode physical memory isolation outside V86 paging and arbitrary self-modifying TSR behavior remain outside the modeled safety boundary.
- Advisory computational research tooling only (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).

## Deterministic Verification

```bash
python3 -m unittest discover -s tests -p "test_drdos_cleanroom.py" -v
```
