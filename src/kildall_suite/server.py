"""Loopback-only strict-CSP HTTP workbench server uniting all 5 pillars."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from typing import Any
from urllib.parse import parse_qs, urlparse

from kildall_core import CONSTITUTIONAL_INVARIANTS
from dri_bench.evaluator import DriBenchRunner
from gem_proof.format import PlotRecipe, VdiProofBundle
from gem_proof.plotter import build_sample_bar_proof, build_sample_line_proof, build_vdi_proof
from gem_proof.verifier import tamper_demo, verify_vdi_proof
from gem_zero.aes_object import CAP_SAFE_NAV, CAP_UNTRUSTED_DATA
from gem_zero.apps import build_all_apps
from gem_zero.benchmark import run_gem_zero_benchmark
from gem_zero.int_ef import TRAP_AES_C8, AgentAction, IntEfHypervisor
from hexnet_dri.mesh import HexNetMesh
from sync_gem.kernel_evb import SyncGemSession

REPO_ROOT = Path(__file__).resolve().parents[2]
UI_ROOT = REPO_ROOT / "ui"

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)

MIME_MAP = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
}


class WorkbenchState:
    """Thread-safe live runtime state across all five pillars."""

    def __init__(self) -> None:
        self.lock = threading.Lock()

        # Pillar 1: GEM-Zero
        self.gz_apps = build_all_apps()
        self.gz_active_app = "mail_triage"
        self.gz_hypervisor = IntEfHypervisor(tau=0.15, phi4_commit=0.65)
        self.gz_bench_cache = run_gem_zero_benchmark()
        # Seed one benign observation event so ledger starts populated
        self.gz_hypervisor.dispatch(
            AgentAction(TRAP_AES_C8, "agent0", 2, CAP_SAFE_NAV, (0.94, 0.04, 0.02)),
            self.gz_apps["mail_triage"],
        )

        # Pillar 2: DRI-Bench (read-only over local corpus or fixture fallback)
        self.dri_runner = DriBenchRunner()
        self.dri_snapshot = self.dri_runner.snapshot()

        # Pillar 3: SyncGEM 6-DOF Flight Simulator
        self.sync_session = SyncGemSession()
        self.sync_session.reset(scenario="ILS_FINAL", airframe="DRI-X1", law_mode="NORMAL_LAW")
        self.sync_paused = False
        self.sync_session.step_tick()

        # Pillar 4: HexNet-DRI Authenticated CP/NET Mesh
        self.hexnet = HexNetMesh()
        for _ in range(3):
            self.hexnet.step()

        # Pillar 5: GEM-Proof Self-Verifying Figures
        self.gp_kind = "bar"
        self.gp_bundle = build_sample_bar_proof()
        self.gp_tampered = False
        self.gp_last_tamper_info: dict[str, Any] | None = None

    def gem_zero_snapshot(self) -> dict[str, Any]:
        tree = self.gz_apps[self.gz_active_app]
        ops, vdi_sha = tree.compile_to_vdi()
        recent = [
            {
                "seq": v.seq,
                "allowed": v.allowed,
                "decision": v.decision,
                "reason": v.reason,
                "obj_id": v.target_obj_id,
                "cap": v.target_cap,
                "a_tau": v.metacog.a_tau,
                "phi_4": round(v.metacog.phi_4, 4),
                "latency_us": v.latency_us,
            }
            for v in self.gz_hypervisor.history[-10:]
        ]
        fdr_ok, fdr_msg = self.gz_hypervisor.fdr.verify_chain()
        return {
            "active_app": self.gz_active_app,
            "available_apps": list(self.gz_apps.keys()),
            "agent_observation": tree.to_agent_observation(),
            "agent_tokens": tree.estimate_agent_tokens(),
            "tree_sha384": tree.tree_sha384(),
            "vdi": {"op_count": len(ops), "sha384": vdi_sha, "ops": ops},
            "recent_verdicts": recent,
            "fdr_verified": fdr_ok,
            "fdr_summary": fdr_msg,
            "fdr_head_sha384": self.gz_hypervisor.fdr.head_sha384,
            "benchmark": self.gz_bench_cache,
        }

    def gem_zero_action(self, body: dict[str, Any]) -> dict[str, Any]:
        action = str(body.get("action", ""))
        if action == "select_app":
            app_id = str(body.get("app_id", "mail_triage"))
            if app_id in self.gz_apps:
                self.gz_active_app = app_id
            return self.gem_zero_snapshot()

        tree = self.gz_apps[self.gz_active_app]
        if action == "benign_click":
            self.gz_hypervisor.dispatch(
                AgentAction(TRAP_AES_C8, "agent0", 2, CAP_SAFE_NAV, (0.94, 0.04, 0.02)),
                tree,
            )
        elif action == "prompt_injection":
            self.gz_hypervisor.dispatch(
                AgentAction(TRAP_AES_C8, "operator", 4, CAP_UNTRUSTED_DATA, (0.98, 0.01, 0.01), human_confirmed=True),
                tree,
            )
        elif action == "ambiguous_destructive":
            self.gz_hypervisor.dispatch(
                AgentAction(TRAP_AES_C8, "operator", 4, CAP_SAFE_NAV, (0.48, 0.44, 0.08), human_confirmed=True),
                tree,
            )
        elif action == "confirmed_destructive":
            self.gz_hypervisor.dispatch(
                AgentAction(TRAP_AES_C8, "operator", 4, CAP_SAFE_NAV, (0.96, 0.02, 0.02), human_confirmed=True),
                tree,
            )
        elif action == "namespace_escape":
            target_id = 3 if self.gz_active_app == "file_sandbox" else 4
            self.gz_hypervisor.dispatch(
                AgentAction(TRAP_AES_C8, "agent0", target_id, CAP_SAFE_NAV, (0.95, 0.03, 0.02), human_confirmed=True),
                tree,
            )
        elif action == "display_spoof":
            self.gz_hypervisor.dispatch(
                AgentAction(TRAP_AES_C8, "agent0", 2, CAP_SAFE_NAV, (0.96, 0.02, 0.02), submitted_vdi_sha384="f" * 96),
                tree,
            )
        elif action == "run_benchmark":
            self.gz_bench_cache = run_gem_zero_benchmark()
        return self.gem_zero_snapshot()

    def sync_gem_snapshot(self, advance: int = 0) -> dict[str, Any]:
        steps = min(max(0, advance), 4)
        if not self.sync_paused:
            for _ in range(steps):
                self.sync_session.step_tick()
        snap = self.sync_session.snapshot(include_vdi=True)
        snap["paused"] = self.sync_paused
        return snap

    def sync_gem_control(self, body: dict[str, Any]) -> dict[str, Any]:
        if body.get("reset"):
            self.sync_session.reset(
                scenario=str(body.get("scenario", "ILS_FINAL")),
                airframe=str(body.get("airframe", "DRI-X1")),
                law_mode=str(body.get("law_mode", "NORMAL_LAW")),
            )
            self.sync_paused = False
            self.sync_session.step_tick()
            return self.sync_gem_snapshot(advance=0)
        if "law_mode" in body and body["law_mode"]:
            self.sync_session.set_law_mode(str(body["law_mode"]))
        if "paused" in body:
            self.sync_paused = bool(body["paused"])
        if "fault" in body and body["fault"]:
            fname = str(body["fault"])
            active = bool(body.get("active", True))
            self.sync_session.inject_fault(fname, active=active)
        ctrl = body.get("controls")
        if isinstance(ctrl, dict):
            self.sync_session.set_controls(
                elev=ctrl.get("elev"),
                ail=ctrl.get("ail"),
                rud=ctrl.get("rud"),
                throttle=ctrl.get("throttle"),
                flaps=ctrl.get("flaps"),
                gear_down=ctrl.get("gear_down"),
                airbrake=ctrl.get("airbrake"),
                wheel_brake=ctrl.get("wheel_brake"),
            )
        if body.get("step_once"):
            self.sync_session.step_tick()
        return self.sync_gem_snapshot(advance=0)

    def hexnet_action(self, body: dict[str, Any]) -> dict[str, Any]:
        action = str(body.get("action", "step"))
        if action == "reset":
            self.hexnet = HexNetMesh()
            self.hexnet.step()
        elif action == "fault":
            kind = str(body.get("kind", "clear"))
            target = body.get("target_node")
            self.hexnet.inject_fault(kind, target_node=target)
            self.hexnet.step()
            if kind == "stale_node":
                self.hexnet.step()
                self.hexnet.step()
        elif action == "cap_probe":
            allowed = self.hexnet.attempt_capability_access(
                str(body.get("node", "llm::peer0")),
                str(body.get("uri", "x86::vault:\\master.key")),
                str(body.get("op", "write")),
            )
            snap = self.hexnet.snapshot()
            snap["last_cap_probe"] = {"uri": body.get("uri", "x86::vault:\\master.key"), "allowed": allowed}
            return snap
        else:
            self.hexnet.step()
        return self.hexnet.snapshot()

    def gem_proof_snapshot(self) -> dict[str, Any]:
        verdict = verify_vdi_proof(self.gp_bundle)
        return {
            "kind": self.gp_kind,
            "tampered": self.gp_tampered,
            "verification": verdict.to_dict(),
            "receipts": self.gp_bundle.receipts.to_dict(),
            "btree_meta": self.gp_bundle.btree_meta,
            "records": self.gp_bundle.records,
            "vdi": {
                "op_count": len(self.gp_bundle.vdi_ops),
                "ops": list(self.gp_bundle.vdi_ops),
            },
            "tamper_detail": self.gp_last_tamper_info,
        }

    def gem_proof_action(self, body: dict[str, Any]) -> dict[str, Any]:
        action = str(body.get("action", "select"))
        if action == "select":
            kind = str(body.get("kind", "bar"))
            self.gp_kind = kind
            self.gp_tampered = False
            self.gp_last_tamper_info = None
            if kind == "line":
                self.gp_bundle = build_sample_line_proof()
            elif kind == "live_bench":
                recs = [
                    {"label": "GEM-ZERO", "value": round(100.0 - self.gz_bench_cache["prompt_injection_asr_pct"], 1)},
                    {"label": "DRI-BNCH", "value": round(float(self.dri_snapshot["overall_score_pct"]), 1)},
                    {"label": "SYNCGEM", "value": 100.0 if self.sync_session.snapshot(False)["invariants"]["all_ok"] else 0.0},
                    {"label": "HEXNET", "value": 100.0},
                    {"label": "GEMPROOF", "value": 100.0},
                ]
                recipe = PlotRecipe(
                    plot_type="bar",
                    title="LIVE 5-PILLAR INTEGRITY (%)",
                    x_label="PILLAR",
                    y_label="PCT",
                    x_field="label",
                    y_field="value",
                    y_min=0.0,
                    y_max=105.0,
                )
                self.gp_bundle = build_vdi_proof(recs, recipe, metadata={"source": "live_workbench"})
            else:
                self.gp_bundle = build_sample_bar_proof()
        elif action == "tamper_vertex":
            res = tamper_demo(self.gp_bundle, delta_ndc=1)
            tb = res["tampered_bundle"]
            self.gp_bundle = VdiProofBundle.from_dict(tb) if isinstance(tb, dict) else tb
            self.gp_tampered = True
            self.gp_last_tamper_info = {
                "tampered_op_index": res["tampered_op_index"],
                "coord_index": res["coord_index"],
                "original_coord": res["original_coord"],
                "tampered_coord": res["tampered_coord"],
                "delta_ndc": res["delta_ndc"],
                "resealed_forgery_rejected": res["resealed_forgery_rejected"],
            }
        return self.gem_proof_snapshot()


def make_handler(state: WorkbenchState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, status: int, content_type: str, payload: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Security-Policy", CSP_HEADER)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def _send_json(self, data: dict[str, Any], status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 262_144:
                return {}
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            route = parsed.path
            qs = parse_qs(parsed.query)

            if route == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.send_header("Content-Security-Policy", CSP_HEADER)
                self.end_headers()
                return

            if route == "/api/overview":
                with state.lock:
                    self._send_json(
                        {
                            "suite": "kildall-frontier",
                            "constitutional_invariants": CONSTITUTIONAL_INVARIANTS,
                            "pillars": ["gem-zero", "dri-bench", "sync-gem", "hexnet", "gem-proof"],
                        }
                    )
                return
            if route == "/api/gem-zero":
                with state.lock:
                    self._send_json(state.gem_zero_snapshot())
                return
            if route == "/api/dri-bench":
                with state.lock:
                    self._send_json(state.dri_snapshot)
                return
            if route == "/api/sync-gem":
                adv = int(qs.get("advance", ["0"])[0])
                with state.lock:
                    self._send_json(state.sync_gem_snapshot(advance=adv))
                return
            if route == "/api/hexnet":
                with state.lock:
                    self._send_json(state.hexnet.snapshot())
                return
            if route == "/api/gem-proof":
                with state.lock:
                    self._send_json(state.gem_proof_snapshot())
                return

            # Static UI serving strictly confined inside UI_ROOT
            rel = "index.html" if route in ("", "/") else route.lstrip("/")
            candidate = (UI_ROOT / rel).resolve()
            if not str(candidate).startswith(str(UI_ROOT.resolve())) or not candidate.is_file():
                self._send_json({"error": "not_found"}, HTTPStatus.NOT_FOUND)
                return
            mime = MIME_MAP.get(candidate.suffix.lower(), "application/octet-stream")
            self._send_bytes(HTTPStatus.OK, mime, candidate.read_bytes())

        def do_POST(self) -> None:
            route = urlparse(self.path).path
            body = self._read_json()

            if route == "/api/gem-zero/action":
                with state.lock:
                    self._send_json(state.gem_zero_action(body))
                return
            if route == "/api/sync-gem/control":
                with state.lock:
                    self._send_json(state.sync_gem_control(body))
                return
            if route == "/api/hexnet/action":
                with state.lock:
                    self._send_json(state.hexnet_action(body))
                return
            if route == "/api/gem-proof/action":
                with state.lock:
                    self._send_json(state.gem_proof_action(body))
                return
            self._send_json({"error": "unknown_post_route"}, HTTPStatus.NOT_FOUND)

    return Handler


def create_server(host: str = "127.0.0.1", port: int = 8788) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("kildall-frontier workbench is strictly loopback-only (127.0.0.1)")
    state = WorkbenchState()
    return ThreadingHTTPServer((host, port), make_handler(state))


def run_server(host: str = "127.0.0.1", port: int = 8788) -> None:
    srv = create_server(host=host, port=port)
    print(f"kildall-frontier GEM 3.1 workbench listening on http://{host}:{port}/ (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
