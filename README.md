# kildall-frontier

Five clean-room frontier systems architectures derived from Digital Research and GEM (1976-1991) specifications, unified on a shared deterministic core (`15-bit integer VDI`, `Access Manager` B-tree with `SHA-384` chaining, Halbwachs synchronous past-time observers, and Kloster Operational Metacognition `A_tau(p)` / `Phi_4(p)` / Theorem 15 `D_K`).

```text
  +----------------------------------------------------------------------+
  | Layer 0 (kildall_core): 15-bit VDI | AccessMgr B-Tree/SHA384 |       |
  |                         Halbwachs pre/never/WATCHING | A_tau/Phi_4/D_K
  +----------------------------------------------------------------------+
  | [1] GEM-Zero   : Zero-pixel AI agent OS (AES OBJECT cap-tag+INT 0xEF)|
  | [2] DRI-Bench  : 15-year 4-ISA binary-RE benchmark & GEM.EXE trace   |
  | [3] SyncGEM    : Zero-mode-confusion EVB kernel + 6-DOF flight plant |
  | [4] HexNet-DRI : 5-byte CP/NET + FlexNet + ChaCha20/Ed25519 + D_K    |
  | [5] GEM-Proof  : .vdi-proof self-verifying vector scientific figures |
  +----------------------------------------------------------------------+
  | Unified Loopback GEM 3.1 Desktop (127.0.0.1:8788, Strict CSP, 0 CDN) |
  +----------------------------------------------------------------------+
```

## Quick Start

```bash
python3 run.py bench-all --verify-all
python3 run.py verify-clean-room
python3 run.py serve --port 8788
```

Open `http://127.0.0.1:8788/` locally to inspect all five pillars across three monitor palettes (`GEM 3.1`, `Phosphor HUD`, and `Atari SM124 Monochrome`).

## Five Pillars

| Pillar | Problem Addressed | Digital Research / GEM Primitive | Key Measured Property |
| :--- | :--- | :--- | :--- |
| **1. `GEM-Zero`** | GUI AI agents burn thousands of vision tokens on DOM screenshots and fail under invisible prompt injection. | 24-byte GEM AES `OBJECT` struct with immutable capability/taint tier in the reserved high byte of `ob_type`, mediated by stackable `INT 0xEF` interposition. | `0.0%` prompt-injection ASR (`12/12` blocked), `8/8` ambiguous destructive calls held (`A_tau >= 2`), `100%` benign accuracy, compact zero-pixel observations. |
| **2. `DRI-Bench`** | Reverse-engineering and LLM-decompiler benchmarks rely on small synthetic toys rather than multi-decade production OS evolution. | Checksum-anchored task suite spanning 339 deduplicated MZ records, 4 ISAs (`8080/Z80`, `x86`, `68K`, `Z8000`), `desk303` overflows (`0x8f22`, `0x19eb`), and `GEM.EXE` `INT 0xEF` analysis. | `357` deterministic benchmark tasks; resolves `GEM.EXE` `0x00bf18` (`CX=0x0473`) as the `gsx2` VDI/GSX syscall trampoline chaining through `cs:[0xc81f]`. |
| **3. `SyncGEM`** | Real-time controllers and operator HMIs desynchronize under asynchronous scheduling (Mode Confusion). | FlexOS `EVB` priority dispatcher (`0..255`), Halbwachs `pre(state)` / `never` / `WATCHING`, and 15-bit integer `GSX/GEM VDI` HUD (`0..32767` NDC). | Playable `100 Hz` quaternion 6-DOF flight plant (`DRI-X1/G2/S3`, Monterey RWY 28), `I1..I5` verified (`display_mode_hash == controller_mode_hash`), `v1` async race contrast. |
| **4. `HexNet-DRI`** | Edge and multi-agent clusters carry heavyweight TCP/JSON/container overhead without cryptographic node isolation. | 5-byte `CP/NET 1.0` packet header (`FMT, DID, SID, FNC, SIZ`) + `FlexNet` `node::device:\path` capability allowlists + `ChaCha20-Poly1305` / `Ed25519` / `HKDF-SHA256`. | `100%` tamper and replay rejection, default-deny capability enforcement, Theorem 15 `D_K` Byzantine outlier attribution and `WATCHING` isolation. |
| **5. `GEM-Proof`** | Static PNG/SVG scientific figures cannot be audited against raw source tables after export. | `.vdi-proof` container binding an `Access Manager` B-tree dataset index, deterministic plot recipe, 15-bit integer VDI opcodes, and `SHA-384` receipts. | Independent re-execution catches even a `+1` NDC vertex shift or re-sealed receipt forgery; monochrome SVG export emits zero `<ellipse>` tags. |

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `python3 run.py serve --port 8788` | Launch the loopback-only (`127.0.0.1`) strict-CSP GEM 3.1 workbench |
| `python3 run.py bench-all --verify-all` | Run all 5 pillar benchmarks and seal a cross-pillar `.vdi-proof` figure |
| `python3 run.py gem-zero` | Run the 40-episode Zero-Pixel vs. Screenshot/DOM benchmark |
| `python3 run.py dri-bench` | Run the 357-task multi-ISA binary-RE benchmark |
| `python3 run.py sync-gem --ticks 2000` | Run the 6-DOF WCET and Halbwachs `I1..I5` flight-envelope suite |
| `python3 run.py hexnet` | Run the authenticated 5-byte `CP/NET` + `D_K` fault-injection suite |
| `python3 run.py gem-proof` | Run the `.vdi-proof` bit-exact verification and tamper-rejection suite |
| `python3 run.py verify-clean-room` | Verify zero proprietary DRI files, zero em dashes, strict CSP, and zero secrets |

## Failure Boundaries & Constitutional Notice

- **Clean-Room IP Boundary:** This repository contains zero Digital Research proprietary source code, extracted binaries, or third-party books. When run without a local read-only archive at `/media/cowboy/research/GEM`, `DRI-Bench` falls back cleanly to its self-contained checksum manifest fixture.
- **Not Certified Avionics or Clinical Software:** `SyncGEM` models non-weaponized civil/experimental aerodynamics for software verification research only. It is not DO-178C/ARINC 653 certified and must never control real aircraft or clinical hardware (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`, `flight_control_authorized=False`).
- **Scope Limits:** `GEM-Zero` enforces capability and taint boundaries inside `GemObject`-native apps; arbitrary external HTML web pages outside the `OBJECT` protocol remain outside its trust model. `HexNet-DRI` demonstrates authenticated framing in software without hardware lockstep TMR.

## Verification

```bash
python3 -m unittest discover -s tests -v
python3 run.py bench-all --verify-all
python3 run.py verify-clean-room
node --check ui/vdi_canvas.js && node --check ui/desktop.js && node --check ui/audio.js
python3 tests/playwright_suite_audit.py
```
