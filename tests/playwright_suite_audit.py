"""Headless Playwright E2E visual and functional audit across all 5 GEM 3.1 desktop pillars."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import threading

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kildall_suite.server import create_server


def run_audit(screenshot_dir: Path | None = None) -> dict:
    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    console_errors: list[str] = []
    page_errors: list[str] = []
    shots: list[str] = []

    if screenshot_dir is not None:
        screenshot_dir.mkdir(parents=True, exist_ok=True)

    try:
        with sync_playwright() as p:
            launch_kwargs: dict = {"headless": True}
            chrome = Path("/usr/bin/google-chrome")
            if chrome.is_file():
                launch_kwargs["executable_path"] = str(chrome)
            browser = p.chromium.launch(**launch_kwargs)
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            base = f"http://127.0.0.1:{port}"
            page.goto(base, wait_until="networkidle")
            page.wait_for_timeout(300)

            # 1. Pillar 1: GEM-Zero (trigger untrusted prompt injection & ambiguous destructive gate)
            page.click('[data-gz-act="prompt_injection"]')
            page.wait_for_timeout(180)
            page.click('[data-gz-act="ambiguous_destructive"]')
            page.wait_for_timeout(180)
            gz_trace = page.locator("#gz-trace").inner_text()
            assert "BLOCK_TAINT" in gz_trace, f"missing BLOCK_TAINT in {gz_trace}"
            assert "GATHER_MORE_CONFIRM" in gz_trace, f"missing GATHER_MORE_CONFIRM in {gz_trace}"
            gz_nonzero = page.evaluate(
                """() => {
                    const c = document.getElementById('canvas-gem-zero');
                    const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
                    let n = 0;
                    for (let i = 0; i < d.length; i += 64) if (d[i] > 20 || d[i+1] > 20 || d[i+2] > 20) n++;
                    return n;
                }"""
            )
            assert gz_nonzero > 50, f"GEM-Zero canvas appears blank ({gz_nonzero})"
            if screenshot_dir is not None:
                p1_shot = screenshot_dir / "01_gem_zero_hypervisor.png"
                page.screenshot(path=str(p1_shot), full_page=False)
                shots.append(str(p1_shot))

            # 2. Pillar 2: DRI-Bench
            page.click('[data-tab="dri-bench"]')
            page.wait_for_timeout(250)
            db_gemexe = page.locator("#db-gemexe").inner_text()
            assert "0x00bf18" in db_gemexe or "bf18" in db_gemexe.lower(), "missing GEM.EXE 0x00bf18 trace"
            if screenshot_dir is not None:
                p2_shot = screenshot_dir / "02_dri_bench_lineage.png"
                page.screenshot(path=str(p2_shot), full_page=False)
                shots.append(str(p2_shot))

            # 3. Pillar 3: SyncGEM 6-DOF Flight Simulator (Phosphor HUD theme!)
            page.click('[data-tab="sync-gem"]')
            page.click('[data-theme="phosphor"]')
            page.wait_for_timeout(450)
            sg_nonzero = page.evaluate(
                """() => {
                    const c = document.getElementById('canvas-sync-gem');
                    const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
                    let n = 0;
                    for (let i = 0; i < d.length; i += 64) if (d[i] > 20 || d[i+1] > 20 || d[i+2] > 20) n++;
                    return n;
                }"""
            )
            assert sg_nonzero > 50, f"SyncGEM HUD canvas appears blank ({sg_nonzero})"
            if screenshot_dir is not None:
                p3_shot = screenshot_dir / "03_syncgem_flight_hud.png"
                page.screenshot(path=str(p3_shot), full_page=False)
                shots.append(str(p3_shot))

            # 4. Pillar 4: HexNet-DRI (GEM 3.1 theme + Byzantine D_K + AEAD Tamper)
            page.click('[data-theme="gem3"]')
            page.click('[data-tab="hexnet"]')
            page.wait_for_timeout(200)
            page.click('[data-hn-fault="tamper"]')
            page.wait_for_timeout(180)
            page.click('[data-hn-fault="byzantine_disagree"]')
            page.wait_for_timeout(220)
            hn_nodes = page.locator("#hn-nodes").inner_text()
            assert "llm::peer0" in hn_nodes, "missing Byzantine node info"
            if screenshot_dir is not None:
                p4_shot = screenshot_dir / "04_hexnet_dri_mesh.png"
                page.screenshot(path=str(p4_shot), full_page=False)
                shots.append(str(p4_shot))

            # 5. Pillar 5: GEM-Proof (SM124 Monochrome + live 5-pillar proof + 1-NDC tamper check)
            page.click('[data-tab="gem-proof"]')
            page.click('[data-theme="sm124"]')
            page.wait_for_timeout(200)
            page.click('[data-gp-kind="live_bench"]')
            page.wait_for_timeout(220)
            gp_badge_ok = page.locator("#gp-status-badge").inner_text()
            assert "VERIFIED" in gp_badge_ok, f"expected VERIFIED, got {gp_badge_ok}"
            if screenshot_dir is not None:
                p5_shot = screenshot_dir / "05_gem_proof_verified_sm124.png"
                page.screenshot(path=str(p5_shot), full_page=False)
                shots.append(str(p5_shot))

            page.click("#btn-gp-tamper")
            page.wait_for_timeout(220)
            gp_badge_bad = page.locator("#gp-status-badge").inner_text()
            assert "REJECTED" in gp_badge_bad, f"expected REJECTED after +1 NDC tamper, got {gp_badge_bad}"

            browser.close()
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)

    result = {
        "pass": len(console_errors) == 0 and len(page_errors) == 0,
        "console_errors": console_errors,
        "page_errors": page_errors,
        "screenshots": shots,
    }
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots", type=Path, default=None)
    args = parser.parse_args()
    res = run_audit(args.screenshots)
    print(json.dumps(res, indent=2))
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
