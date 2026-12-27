# Layered Dual-Kernel Emulation, V86 Paging, and Capability Access Control in DR-DOS 3.41

This monograph analyzes the layered architecture of DR-DOS 3.41 across empirical static triage, headless QEMU i386 telemetry, and clean-room synchronous reactive models. It pairs a `v1 -> flaw -> v2` formal verification framework with four SymPy zero-residual theorems covering sector deblocking, LIM EMS 4.0 window injectivity, finite handle-and-lock conservation, and attenuated HMAC-SHA384 capability lattices.

```text
  EMM386 / DRBIOS ---> [ DRBDOS: PCMODE || FDOS ] <--- COMMAND / Utilities
                               |
                        Halbwachs Observer B
                    (never leak / never dirty evict)
                               |
                              OK
```

## Contents

- `paper/paper.tex` and `paper.pdf`: Publication-grade single-column LaTeX manuscript with monochrome symmetric vector figures (`paper/figures/fig1`..`fig4`).
- `scripts/generate_figures.py`: Deterministic Matplotlib generator for all four monochrome Halbwachs figures (`.pdf` and 300 DPI `.png`).
- `verify_proof_packet.py`: Machine-checks Theorems 1-4 in SymPy to exact zero symbolic residual and writes `evidence/proof_packet_receipt.json`.
- `SHA384SUMS.txt`: Cryptographic integrity manifest sealing the manuscript, scripts, and proof receipts.

## Scope and Failure Boundaries

- Contains zero proprietary Digital Research source code, disassembly listings, or binary payloads; all clean-room primitives live in `../../src/drdos_cleanroom/`.
- Formal invariants hold under stated assumptions (`A1-A4`); unisolated 16-bit real-mode memory overwrites and arbitrary self-modifying TSR hooks fall outside the verified boundary.
- Non-clinical computational systems research (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).

## Deterministic Verification

```bash
python3 verify_proof_packet.py && python3 scripts/generate_figures.py && sha384sum -c SHA384SUMS.txt
```
