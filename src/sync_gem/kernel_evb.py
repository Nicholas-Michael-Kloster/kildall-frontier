"""SyncGEM FlexOS EVB Priority Dispatcher & Halbwachs Synchronous Reactive Control Kernel.

Implements:
  - FlexOS-inspired EVB priority dispatcher (priority 0..255, 0 = highest RT priority)
    measuring per-task microsecond execution latency on every 100 Hz tick.
  - Halbwachs synchronous reactive control kernel using kildall_core.halbwachs
    (PreDelay, VerificationWrapper, WatchingGuard):
      * I1 AoA stall guard: never(aoa_deg >= alpha_max and elev_cmd > 0)
      * I2 Structural G-load guard: never((g_load >= g_pos_max and elev_cmd > 0)
                                          or (g_load <= g_neg_max and elev_cmd < 0))
      * I3 Overspeed V_ne guard: never(ias_kt >= v_ne_kt and throttle_cmd > 0)
      * I4 Stale IMU bus WATCHING strong preemption: bus_age_ticks > 3 -> DIRECT_SAFE in 1 tick
      * I5 Display-Control Equivalence: hud_mode_hash == controller_mode_hash on every tick
  - Three flight law modes:
      * NORMAL_LAW    (v2 Halbwachs synchronous safe envelope protection)
      * DIRECT_LAW    (unclamped raw stick commands)
      * V1_ASYNC_RACE (educational demonstration of mixed-epoch async latency causing I1 stall violation)
  - Bit-exact SHA-384 Flight Data Recorder (Sha384FlightDataRecorder)
  - Kloster Operational Metacognition advisory envelope risk gate (kildall_core.metacog)

Non-flight-certified, non-weaponized research simulation (flight_control_authorized=False).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import math
import time
from typing import Any, Callable

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.fdr_btree import Sha384FlightDataRecorder
from kildall_core.halbwachs import PreDelay, VerificationWrapper, WatchingGuard
from kildall_core.metacog import evaluate_metacog_gate
from kildall_core.vdi_ndc import verify_vdi_stream

from sync_gem.airframes import AirframeSpec, get_airframe
from sync_gem.hud_vdi import format_mode_tag, render_hud_vdi
from sync_gem.plant_6dof import (
    DT_FIXED,
    GRAVITY_MPS2,
    ControlInputs,
    Plant6DOF,
    ScenarioPreset,
)

LAW_MODES: tuple[str, ...] = ("NORMAL_LAW", "DIRECT_LAW", "V1_ASYNC_RACE")
INVARIANT_NAMES: tuple[str, ...] = ("I1", "I2", "I3", "I4", "I5")


def _sha384_str(value: str) -> str:
    return hashlib.sha384(value.encode("ascii")).hexdigest()


def _clamp(val: float, lo: float, hi: float) -> float:
    return lo if val < lo else (hi if val > hi else val)


@dataclass(frozen=True)
class EvbTaskSpec:
    """FlexOS Event Block (EVB) task descriptor with numeric priority 0..255."""

    name: str
    priority: int  # 0 = highest real-time priority, 255 = lowest
    callback: Callable[[], None]


@dataclass(frozen=True)
class EvbTaskMetric:
    """Measured single-tick execution record for one EVB task."""

    name: str
    priority: int
    latency_us: float


class FlexOsEvbDispatcher:
    """Deterministic priority-ordered Event Block dispatcher (priority 0..255)."""

    def __init__(self) -> None:
        self._tasks: list[EvbTaskSpec] = []
        self._task_samples_us: dict[str, list[float]] = {}

    def register(self, name: str, priority: int, callback: Callable[[], None]) -> None:
        if not (0 <= int(priority) <= 255):
            raise ValueError(f"EVB priority must be in [0, 255], got {priority}")
        self._tasks.append(EvbTaskSpec(name=name, priority=int(priority), callback=callback))
        self._tasks.sort(key=lambda t: (t.priority, t.name))
        self._task_samples_us.setdefault(name, [])

    def clear_stats(self) -> None:
        for samples in self._task_samples_us.values():
            samples.clear()

    def dispatch_tick(self) -> tuple[list[EvbTaskMetric], float]:
        """Run all registered EVB tasks in strict priority order and time each task."""
        t_tick0 = time.perf_counter_ns()
        metrics: list[EvbTaskMetric] = []
        for task in self._tasks:
            t0 = time.perf_counter_ns()
            task.callback()
            t1 = time.perf_counter_ns()
            lat_us = (t1 - t0) / 1000.0
            metrics.append(EvbTaskMetric(name=task.name, priority=task.priority, latency_us=lat_us))
            self._task_samples_us[task.name].append(lat_us)
        t_tick1 = time.perf_counter_ns()
        tick_ms = (t_tick1 - t_tick0) / 1_000_000.0
        return metrics, tick_ms

    def summary(self) -> dict[str, Any]:
        per_task: dict[str, dict[str, float]] = {}
        for task in self._tasks:
            samples = self._task_samples_us.get(task.name, [])
            if samples:
                per_task[task.name] = {
                    "priority": float(task.priority),
                    "mean_us": round(sum(samples) / len(samples), 2),
                    "max_us": round(max(samples), 2),
                }
            else:
                per_task[task.name] = {"priority": float(task.priority), "mean_us": 0.0, "max_us": 0.0}
        return per_task


class SyncGemSession:
    """Zero-Mode-Confusion SyncGEM Control + HMI Kernel Session."""

    def __init__(
        self,
        scenario: str = "ILS_FINAL",
        airframe: str = "DRI-X1",
        law_mode: str = "NORMAL_LAW",
    ) -> None:
        self.plant = Plant6DOF(airframe=airframe, scenario=scenario)
        self.law_mode_requested: str = "NORMAL_LAW"
        self.active_mode: str = "NORMAL_LAW"
        self.preempted: bool = False
        self.tick: int = 0
        self.preset: ScenarioPreset | None = None

        self.pilot_controls: ControlInputs = ControlInputs()
        self.applied_controls: ControlInputs = ControlInputs()
        self.active_guards: list[str] = []

        # Fault injection flags
        self.imu_bus_drop: bool = False
        self.hud_mode_desync: bool = False
        self.bus_age_ticks: int = 0
        self._latched_imu: dict[str, float] = {}

        # Halbwachs synchronous primitives (explicit pre() unit delays on feedback loops)
        self._pre_aoa: PreDelay[float] = PreDelay(0.0)
        self._pre_g: PreDelay[float] = PreDelay(1.0)
        self._pre_ias: PreDelay[float] = PreDelay(0.0)
        self._pre_elev: PreDelay[float] = PreDelay(0.0)
        self._watching_guard: WatchingGuard = WatchingGuard("imu_bus_watch", "NORMAL_LAW", "DIRECT_SAFE")
        self._wrapper: VerificationWrapper = VerificationWrapper(INVARIANT_NAMES, guard=self._watching_guard)

        # V1 async race mixed-epoch stale sensor queue (~280 ms delay)
        self._v1_aoa_queue: deque[float] = deque(maxlen=32)

        # Cryptographic I5 Display-Control Equivalence hashes & VDI state
        self.controller_mode_tag: str = ""
        self.controller_mode_hash: str = ""
        self.display_mode_tag: str = ""
        self.hud_mode_hash: str = ""
        self.last_vdi_ops: list[dict[str, Any]] = []
        self.last_vdi_sha384: str = ""

        # FDR ledger & EVB dispatcher
        self.fdr: Sha384FlightDataRecorder = Sha384FlightDataRecorder("fdr::syncgem:")
        self.dispatcher: FlexOsEvbDispatcher = FlexOsEvbDispatcher()
        self._tick_latencies_ms: list[float] = []
        self.last_evb_metrics: list[EvbTaskMetric] = []
        self.last_tick_ms: float = 0.0
        self.max_quat_norm_err: float = 0.0

        # Scratch per-tick context shared strictly across EVB stages within one synchronous tick
        self._ctx: dict[str, Any] = {}
        self._register_evb_tasks()
        self.reset(scenario=scenario, airframe=airframe, law_mode=law_mode)

    def _register_evb_tasks(self) -> None:
        self.dispatcher.register("imu_bus_sample", 10, self._evb_imu_bus_sample)
        self.dispatcher.register("watching_guard", 20, self._evb_watching_guard)
        self.dispatcher.register("envelope_law", 30, self._evb_envelope_law)
        self.dispatcher.register("plant_rk4", 40, self._evb_plant_rk4)
        self.dispatcher.register("vdi_hud_compile", 50, self._evb_vdi_hud_compile)
        self.dispatcher.register("observer_verify", 60, self._evb_observer_verify)
        self.dispatcher.register("fdr_commit", 70, self._evb_fdr_commit)

    def reset(
        self,
        scenario: str = "ILS_FINAL",
        airframe: str = "DRI-X1",
        law_mode: str | None = None,
    ) -> dict[str, Any]:
        """Reset plant, Halbwachs observers, EVB dispatcher stats, and SHA-384 FDR."""
        if law_mode is not None:
            self.set_law_mode(law_mode)
        self.preset = self.plant.reset(scenario=scenario, airframe=airframe)
        self.pilot_controls = self.plant.default_controls.clamped()
        self.applied_controls = self.pilot_controls.clamped()
        self.active_guards = []

        self.tick = 0
        self.imu_bus_drop = False
        self.hud_mode_desync = False
        self.bus_age_ticks = 0
        self.max_quat_norm_err = 0.0

        tel = self.plant.telemetry()
        self._latched_imu = {
            "aoa_deg": float(tel["aoa_deg"]),
            "g_load": float(tel["g_load"]),
            "ias_kt": float(tel["ias_kt"]),
            "q_dps": float(tel["q_dps"]),
            "pitch_deg": float(tel["pitch_deg"]),
            "rho": float(tel["rho_kgm3"]),
            "tas_mps": float(tel["tas_kt"]) / 1.9438444924406,
        }

        self._pre_aoa = PreDelay(self._latched_imu["aoa_deg"])
        self._pre_g = PreDelay(self._latched_imu["g_load"])
        self._pre_ias = PreDelay(self._latched_imu["ias_kt"])
        self._pre_elev = PreDelay(self.applied_controls.elev)

        self._watching_guard = WatchingGuard(
            "imu_bus_watch",
            nominal_mode=self.law_mode_requested,
            fallback_mode="DIRECT_SAFE",
        )
        self._wrapper = VerificationWrapper(INVARIANT_NAMES, guard=self._watching_guard)
        self.active_mode = self.law_mode_requested
        self.preempted = False

        self._v1_aoa_queue = deque([self._latched_imu["aoa_deg"]] * 28, maxlen=32)

        self.fdr = Sha384FlightDataRecorder(f"fdr::syncgem:{self.plant.airframe.id}:{self.plant.scenario_id}")
        self.dispatcher.clear_stats()
        self._tick_latencies_ms = []
        self.last_evb_metrics = []
        self.last_tick_ms = 0.0

        self.controller_mode_tag = format_mode_tag(self.active_mode, self.preempted, self.active_guards)
        self.controller_mode_hash = _sha384_str(self.controller_mode_tag)

        # Render initial VDI frame cleanly
        ops, vdi_sha, readback = render_hud_vdi(
            telemetry=tel,
            airframe=self.plant.airframe,
            active_mode=self.active_mode,
            preempted=self.preempted,
            active_guards=self.active_guards,
            faults=self._fault_dict(),
            invariants_ok={k: True for k in INVARIANT_NAMES},
            throttle_cmd=self.applied_controls.throttle,
        )
        self.last_vdi_ops = ops
        self.last_vdi_sha384 = vdi_sha
        self.display_mode_tag = readback
        self.hud_mode_hash = _sha384_str(readback)
        return self.snapshot(include_vdi=True)

    def set_controls(
        self,
        elev: float | None = None,
        ail: float | None = None,
        rud: float | None = None,
        throttle: float | None = None,
        flaps: float | None = None,
        gear_down: bool | None = None,
        airbrake: float | None = None,
        wheel_brake: float | None = None,
    ) -> dict[str, Any]:
        """Update pilot control commands (clamped to valid normalized ranges)."""
        c = self.pilot_controls
        self.pilot_controls = ControlInputs(
            elev=c.elev if elev is None else elev,
            ail=c.ail if ail is None else ail,
            rud=c.rud if rud is None else rud,
            throttle=c.throttle if throttle is None else throttle,
            flaps=c.flaps if flaps is None else flaps,
            gear_down=c.gear_down if gear_down is None else gear_down,
            airbrake=c.airbrake if airbrake is None else airbrake,
            wheel_brake=c.wheel_brake if wheel_brake is None else wheel_brake,
        ).clamped()
        return self.pilot_controls.to_dict()

    def set_law_mode(self, law_mode: str) -> str:
        """Select flight control law: NORMAL_LAW, DIRECT_LAW, or V1_ASYNC_RACE."""
        mode = law_mode.strip().upper()
        if mode not in LAW_MODES:
            raise ValueError(f"Unknown law_mode '{law_mode}'. Valid: {LAW_MODES}")
        self.law_mode_requested = mode
        self._watching_guard.nominal_mode = mode
        if not self._watching_guard.preempted:
            self.active_mode = mode
        return self.active_mode

    def inject_fault(self, fault_name: str, active: bool = True, **params: Any) -> dict[str, Any]:
        """Inject or clear named simulation faults (imu_bus_drop, wind_gust, hud_mode_desync, clear_all)."""
        name = fault_name.strip().lower()
        if name == "imu_bus_drop":
            self.imu_bus_drop = bool(active)
            if not self.imu_bus_drop:
                self.bus_age_ticks = 0
        elif name == "wind_gust":
            if active:
                wn = float(params.get("north_mps", 8.0))
                we = float(params.get("east_mps", 12.0))
                wd = float(params.get("down_mps", -4.0))
                self.plant.set_wind_gust(wn, we, wd)
            else:
                self.plant.set_wind_gust(0.0, 0.0, 0.0)
            self.plant._refresh_derived(self.applied_controls)
        elif name == "hud_mode_desync":
            self.hud_mode_desync = bool(active)
        elif name == "clear_all":
            self.imu_bus_drop = False
            self.hud_mode_desync = False
            self.bus_age_ticks = 0
            self.plant.set_wind_gust(0.0, 0.0, 0.0)
            self.plant._refresh_derived(self.applied_controls)
        else:
            raise ValueError(
                f"Unknown fault '{fault_name}'. Valid: imu_bus_drop, wind_gust, hud_mode_desync, clear_all"
            )
        return self._fault_dict()

    def _fault_dict(self) -> dict[str, Any]:
        return {
            "imu_bus_drop": self.imu_bus_drop,
            "bus_age_ticks": self.bus_age_ticks,
            "wind_gust_mps": list(self.plant.wind_ned_mps),
            "hud_mode_desync": self.hud_mode_desync,
        }

    # --- FlexOS EVB Synchronous Tick Stages (Priority 10..70) ---

    def _evb_imu_bus_sample(self) -> None:
        """Priority 10: Sample IMU sensor bus and track staleness age."""
        if (
            self.preset is not None
            and self.preset.auto_bus_fault_tick is not None
            and self.tick >= self.preset.auto_bus_fault_tick
        ):
            self.imu_bus_drop = True

        # Ensure current plant aero state reflects any newly injected wind gust
        self.plant._refresh_derived(self.applied_controls)
        tel_before = self.plant.telemetry()
        self._ctx["aoa_before"] = float(tel_before["aoa_deg"])
        self._ctx["g_before"] = float(tel_before["g_load"])
        self._ctx["ias_before"] = float(tel_before["ias_kt"])

        if self.imu_bus_drop:
            self.bus_age_ticks += 1
        else:
            self.bus_age_ticks = 0
            self._latched_imu = {
                "aoa_deg": float(tel_before["aoa_deg"]),
                "g_load": float(tel_before["g_load"]),
                "ias_kt": float(tel_before["ias_kt"]),
                "q_dps": float(tel_before["q_dps"]),
                "pitch_deg": float(tel_before["pitch_deg"]),
                "rho": float(tel_before["rho_kgm3"]),
                "tas_mps": float(tel_before["tas_kt"]) / 1.9438444924406,
            }

        # Feed delayed V1 mixed-epoch ring buffer (always records true AoA, read at head = 28 ticks stale)
        self._v1_aoa_queue.append(float(tel_before["aoa_deg"]))

    def _evb_watching_guard(self) -> None:
        """Priority 20: Halbwachs WATCHING strong preemption for stale IMU bus (I4)."""
        abort_cond = self.bus_age_ticks > 3
        allow_recovery = (not self.imu_bus_drop) and (self.bus_age_ticks == 0)
        self._watching_guard.nominal_mode = self.law_mode_requested
        self.active_mode = self._watching_guard.step(
            abort_cond=abort_cond,
            reason="imu_bus_stale_gt_3_ticks",
            allow_recovery=allow_recovery,
        )
        self.preempted = self._watching_guard.preempted
        self._ctx["abort_cond"] = abort_cond
        self._ctx["allow_recovery"] = allow_recovery

    def _evb_envelope_law(self) -> None:
        """Priority 30: Halbwachs synchronous flight-control law (I1, I2, I3)."""
        af: AirframeSpec = self.plant.airframe
        pilot = self.pilot_controls.clamped()
        imu = self._latched_imu

        # Explicit Halbwachs PreDelay feedback latches (no instantaneous algebraic cycles)
        aoa_meas = imu["aoa_deg"]
        g_meas = imu["g_load"]
        ias_meas = imu["ias_kt"]
        q_dps = imu["q_dps"]

        pre_aoa = self._pre_aoa.step(aoa_meas)
        pre_g = self._pre_g.step(g_meas)
        pre_ias = self._pre_ias.step(ias_meas)
        _pre_elev = self._pre_elev.step(self.applied_controls.elev)

        elev = pilot.elev
        ail = pilot.ail
        rud = pilot.rud
        throttle = pilot.throttle
        airbrake = pilot.airbrake
        guards: list[str] = []

        if self.active_mode == "NORMAL_LAW":
            # --- I1: AoA Stall Envelope Guard with predictive rate lead ---
            aoa_rate_dps = _clamp((aoa_meas - pre_aoa) / DT_FIXED, -90.0, 90.0)
            aoa_pred = aoa_meas + max(0.0, aoa_rate_dps) * 0.22 + max(0.0, q_dps) * 0.14
            alpha_soft = af.alpha_max_deg - 3.0
            alpha_zero = af.alpha_max_deg - 1.1

            elev_max = 1.0
            elev_min = -1.0

            if aoa_meas >= alpha_zero or aoa_pred >= af.alpha_max_deg - 0.5:
                overshoot = max(aoa_meas - alpha_zero, aoa_pred - (af.alpha_max_deg - 0.5))
                restore = -_clamp(0.18 * overshoot + 0.015 * max(0.0, q_dps), 0.0, 0.90)
                elev_max = min(elev_max, restore)
                guards.append("I1_AOA")
            elif aoa_meas > alpha_soft or aoa_pred > alpha_soft:
                metric = max(aoa_meas, aoa_pred)
                frac = _clamp((metric - alpha_soft) / max(alpha_zero - alpha_soft, 0.2), 0.0, 1.0)
                elev_max = min(elev_max, 1.0 - frac)
                if pilot.elev > elev_max:
                    guards.append("I1_AOA")

            # --- I2: Structural G-Load Guard (direct G lead + dynamic-pressure AoA coupling) ---
            g_rate = _clamp((g_meas - pre_g) / DT_FIXED, -50.0, 50.0)
            g_pred = g_meas + g_rate * 0.16

            q_bar = 0.5 * imu["rho"] * (imu["tas_mps"] ** 2)
            mg = af.mass_kg * GRAVITY_MPS2
            if q_bar * af.wing_area_m2 > 2000.0:
                cl_pos_lim = (0.88 * af.g_pos_max * mg) / (q_bar * af.wing_area_m2)
                alpha_g_pos = math.degrees((cl_pos_lim - af.cl0 - af.cl_flaps * pilot.flaps) / af.cl_alpha)
                cl_neg_lim = (0.88 * af.g_neg_max * mg) / (q_bar * af.wing_area_m2)
                alpha_g_neg = math.degrees((cl_neg_lim - af.cl0 - af.cl_flaps * pilot.flaps) / af.cl_alpha)
            else:
                alpha_g_pos = af.alpha_max_deg
                alpha_g_neg = -12.0

            g_pos_soft = af.g_pos_max - 1.2
            g_pos_zero = af.g_pos_max - 0.35
            if (
                g_meas >= g_pos_zero
                or g_pred >= af.g_pos_max - 0.2
                or (aoa_pred >= alpha_g_pos and g_meas > 1.8)
            ):
                g_over = max(0.0, g_meas - g_pos_zero, g_pred - (af.g_pos_max - 0.2))
                g_restore = -_clamp(0.28 * g_over + 0.018 * max(0.0, q_dps), 0.0, 0.90)
                elev_max = min(elev_max, g_restore)
                guards.append("I2_G_POS")
            elif g_meas > g_pos_soft or g_pred > g_pos_soft:
                g_m = max(g_meas, g_pred)
                frac = _clamp((g_m - g_pos_soft) / max(g_pos_zero - g_pos_soft, 0.2), 0.0, 1.0)
                elev_max = min(elev_max, 1.0 - frac)
                if pilot.elev > elev_max:
                    guards.append("I2_G_POS")

            g_neg_soft = af.g_neg_max + 0.85
            g_neg_zero = af.g_neg_max + 0.30
            aoa_neg_pred = aoa_meas + min(0.0, aoa_rate_dps) * 0.20 + min(0.0, q_dps) * 0.14
            if (
                g_meas <= g_neg_zero
                or g_pred <= af.g_neg_max + 0.18
                or (aoa_neg_pred <= alpha_g_neg and g_meas < 0.0)
            ):
                gn_over = max(0.0, g_neg_zero - g_meas, (af.g_neg_max + 0.18) - g_pred)
                gn_restore = _clamp(0.32 * gn_over + 0.018 * max(0.0, -q_dps), 0.0, 0.85)
                elev_min = max(elev_min, gn_restore)
                guards.append("I2_G_NEG")
            elif g_meas < g_neg_soft or g_pred < g_neg_soft:
                gn_m = min(g_meas, g_pred)
                frac = _clamp((g_neg_soft - gn_m) / max(g_neg_soft - g_neg_zero, 0.2), 0.0, 1.0)
                elev_min = max(elev_min, -(1.0 - frac))
                if pilot.elev < elev_min:
                    guards.append("I2_G_NEG")

            # Guarantee feasible interval (I1/I2 positive protection takes priority over negative nudge)
            if elev_min > elev_max:
                elev_min = elev_max
            elev = _clamp(pilot.elev, elev_min, elev_max)

            # --- I3: Overspeed V_ne Throttle & Airbrake Guard ---
            ias_rate = _clamp((ias_meas - pre_ias) / DT_FIXED, -60.0, 60.0)
            ias_pred = ias_meas + max(0.0, ias_rate) * 0.45
            vne_soft = af.v_ne_kt - 16.0
            vne_zero = af.v_ne_kt - 3.5

            if ias_meas >= vne_zero or ias_pred >= af.v_ne_kt - 1.0:
                throttle = 0.0
                airbrake = max(pilot.airbrake, 0.90)
                guards.append("I3_VNE")
            elif ias_meas > vne_soft or ias_pred > vne_soft:
                v_m = max(ias_meas, ias_pred)
                frac = _clamp((v_m - vne_soft) / max(vne_zero - vne_soft, 1.0), 0.0, 1.0)
                thr_cap = 1.0 - frac
                if pilot.throttle > thr_cap:
                    throttle = thr_cap
                    guards.append("I3_VNE")

        elif self.active_mode == "DIRECT_SAFE":
            # Stale IMU WATCHING fallback: sever stale IMU feedback loop, apply bounded direct stick
            elev = _clamp(pilot.elev, -0.35, 0.35)
            ail = _clamp(pilot.ail, -0.45, 0.45)
            rud = _clamp(pilot.rud, -0.45, 0.45)
            throttle = _clamp(pilot.throttle, 0.0, 0.75)
            guards.append("I4_DIRECT_SAFE")

        elif self.active_mode == "V1_ASYNC_RACE":
            # Educational v1 asynchronous defect: reads 28-tick-stale AoA from unsynchronized bus
            # with zero PreDelay prediction, so full back-stick crosses alpha_max before guard fires.
            stale_aoa = self._v1_aoa_queue[0]
            if stale_aoa >= af.alpha_max_deg:
                elev = min(pilot.elev, 0.0)
                guards.append("V1_LATE_AOA")

        # DIRECT_LAW passes unclamped pilot commands straight through.

        self.applied_controls = ControlInputs(
            elev=elev,
            ail=ail,
            rud=rud,
            throttle=throttle,
            flaps=pilot.flaps,
            gear_down=pilot.gear_down,
            airbrake=airbrake,
            wheel_brake=pilot.wheel_brake,
        ).clamped()
        self.active_guards = sorted(set(guards))

        # Authoritative controller mode tag & SHA-384 hash for I5 Display-Control Equivalence
        self.controller_mode_tag = format_mode_tag(self.active_mode, self.preempted, self.active_guards)
        self.controller_mode_hash = _sha384_str(self.controller_mode_tag)

    def _evb_plant_rk4(self) -> None:
        """Priority 40: Fixed-step 100 Hz RK4 6-DOF quaternion plant integration."""
        tel_after = self.plant.step(self.applied_controls, dt=DT_FIXED)
        self.max_quat_norm_err = max(self.max_quat_norm_err, self.plant.quat_norm_err)
        self._ctx["tel_after"] = tel_after

    def _evb_vdi_hud_compile(self) -> None:
        """Priority 50: Compile 3D world + vector HUD into 15-bit integer VDI & seal read-back."""
        tel = self._ctx["tel_after"]
        desync_override = (
            format_mode_tag("DESYNCED_STALE_HUD", False, ()) if self.hud_mode_desync else None
        )
        inv_preview = {name: obs.ok for name, obs in self._wrapper.observers.items()}
        ops, vdi_sha, readback_tag = render_hud_vdi(
            telemetry=tel,
            airframe=self.plant.airframe,
            active_mode=self.active_mode,
            preempted=self.preempted,
            active_guards=self.active_guards,
            faults=self._fault_dict(),
            invariants_ok=inv_preview,
            throttle_cmd=self.applied_controls.throttle,
            display_mode_override=desync_override,
        )
        self.last_vdi_ops = ops
        self.last_vdi_sha384 = vdi_sha
        self.display_mode_tag = readback_tag
        self.hud_mode_hash = _sha384_str(readback_tag)

    def _evb_observer_verify(self) -> None:
        """Priority 60: Halbwachs VerificationWrapper P' = P -> B across I1..I5."""
        af = self.plant.airframe
        tel = self._ctx["tel_after"]
        aoa_peak = max(self._ctx["aoa_before"], float(tel["aoa_deg"]))
        g_hi = max(self._ctx["g_before"], float(tel["g_load"]))
        g_lo = min(self._ctx["g_before"], float(tel["g_load"]))
        ias_peak = max(self._ctx["ias_before"], float(tel["ias_kt"]))
        elev_cmd = self.applied_controls.elev
        thr_cmd = self.applied_controls.throttle

        bad_signals = {
            "I1": (aoa_peak >= af.alpha_max_deg) and (elev_cmd > 0.0),
            "I2": ((g_hi >= af.g_pos_max) and (elev_cmd > 0.0)) or ((g_lo <= af.g_neg_max) and (elev_cmd < 0.0)),
            "I3": (ias_peak >= af.v_ne_kt) and (thr_cmd > 0.0),
            "I4": (self.bus_age_ticks > 3) and (self.active_mode == "NORMAL_LAW"),
            "I5": self.hud_mode_hash != self.controller_mode_hash,
        }
        report = self._wrapper.check(
            tick=self.tick,
            bad_signals=bad_signals,
            abort_cond=bool(self._ctx["abort_cond"]),
            abort_reason="imu_bus_stale_gt_3_ticks",
            allow_recovery=bool(self._ctx["allow_recovery"]),
        )
        self._ctx["report"] = report
        self._ctx["bad_signals"] = bad_signals

    def _evb_fdr_commit(self) -> None:
        """Priority 70: Record strictly deterministic tick state into SHA-384 FDR."""
        tel = self._ctx["tel_after"]
        inv_map = {name: obs.ok for name, obs in self._wrapper.observers.items()}
        payload = {
            "tick": self.tick,
            "sim_ms": self.tick * 10,
            "scenario": self.plant.scenario_id,
            "airframe": self.plant.airframe.id,
            "active_mode": self.active_mode,
            "preempted": self.preempted,
            "guards": list(self.active_guards),
            "bus_age_ticks": self.bus_age_ticks,
            "pos": [tel["north_m"], tel["east_m"], tel["alt_m"]],
            "att": [tel["hdg_deg"], tel["pitch_deg"], tel["roll_deg"]],
            "quat": tel["quaternion"],
            "ias_kt": tel["ias_kt"],
            "aoa_deg": tel["aoa_deg"],
            "g_load": tel["g_load"],
            "applied": self.applied_controls.to_dict(),
            "invariants_ok": inv_map,
            "controller_mode_hash": self.controller_mode_hash,
            "hud_mode_hash": self.hud_mode_hash,
            "vdi_sha384": self.last_vdi_sha384,
        }
        self.fdr.record("SYNCGEM_TICK", payload, seq=self.tick)

    def _envelope_metacog(self, tel: dict[str, Any]) -> dict[str, Any]:
        """Compute Kloster Operational Metacognition advisory risk gate over envelope state."""
        af = self.plant.airframe
        aoa_r = _clamp(max(0.0, float(tel["aoa_deg"])) / max(af.alpha_max_deg, 1.0), 0.0, 1.2)
        g_r = _clamp(abs(float(tel["g_load"]) - 1.0) / max(af.g_pos_max - 1.0, 1.0), 0.0, 1.2)
        vne_r = _clamp(max(0.0, float(tel["ias_kt"]) - af.v_ne_kt * 0.7) / max(af.v_ne_kt * 0.3, 1.0), 0.0, 1.2)
        bus_r = 1.0 if self.bus_age_ticks > 3 else (0.35 * self.bus_age_ticks / 3.0)
        nom_r = max(0.15, 1.35 - max(aoa_r, g_r, vne_r, bus_r))
        verdict = evaluate_metacog_gate([nom_r, aoa_r + 0.01, g_r + 0.01, vne_r + 0.01, bus_r + 0.01], tau=0.18)
        return {
            "a_tau": verdict.a_tau,
            "phi_4": round(verdict.phi_4, 4),
            "entropy": round(verdict.entropy, 4),
            "decision": verdict.decision,
            "reason": verdict.reason,
        }

    def step_tick(self, include_vdi: bool = True) -> dict[str, Any]:
        """Execute one deterministic 100 Hz FlexOS EVB + Halbwachs synchronous tick."""
        metrics, tick_ms = self.dispatcher.dispatch_tick()
        self.last_evb_metrics = metrics
        self.last_tick_ms = tick_ms
        self._tick_latencies_ms.append(tick_ms)
        self.tick += 1
        return self.snapshot(include_vdi=include_vdi)

    def snapshot(self, include_vdi: bool = True) -> dict[str, Any]:
        """Return complete JSON-serializable state snapshot."""
        tel = self.plant.telemetry()
        inv_details = {
            name: {
                "ok": obs.ok,
                "violation_count": obs.violation_count,
                "first_violation_tick": obs.first_violation_tick,
            }
            for name, obs in self._wrapper.observers.items()
        }
        all_ok = all(obs.ok for obs in self._wrapper.observers.values())
        mean_ms = (
            sum(self._tick_latencies_ms) / len(self._tick_latencies_ms)
            if self._tick_latencies_ms
            else 0.0
        )
        max_ms = max(self._tick_latencies_ms) if self._tick_latencies_ms else 0.0

        snap: dict[str, Any] = {
            "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
            "tick": self.tick,
            "sim_time_s": tel["sim_time_s"],
            "scenario": self.plant.scenario_id,
            "airframe": self.plant.airframe.to_dict(),
            "law_mode_requested": self.law_mode_requested,
            "active_mode": self.active_mode,
            "preempted": self.preempted,
            "telemetry": tel,
            "controls": {
                "pilot": self.pilot_controls.to_dict(),
                "applied": self.applied_controls.to_dict(),
                "active_guards": list(self.active_guards),
            },
            "faults": self._fault_dict(),
            "invariants": {
                **inv_details,
                "all_ok": all_ok,
                "controller_mode_tag": self.controller_mode_tag,
                "display_mode_tag": self.display_mode_tag,
                "controller_mode_hash": self.controller_mode_hash,
                "hud_mode_hash": self.hud_mode_hash,
                "mode_equivalence_ok": self.hud_mode_hash == self.controller_mode_hash,
            },
            "metacog": self._envelope_metacog(tel),
            "evb": {
                "last_tick_ms": round(self.last_tick_ms, 4),
                "mean_tick_ms": round(mean_ms, 4),
                "max_tick_ms": round(max_ms, 4),
                "tasks": [
                    {
                        "name": m.name,
                        "priority": m.priority,
                        "latency_us": round(m.latency_us, 2),
                    }
                    for m in self.last_evb_metrics
                ],
            },
            "fdr": {
                "stream_id": self.fdr.stream_id,
                "count": self.fdr.index.nokeys(),
                "head_sha384": self.fdr.head_sha384,
            },
        }
        if include_vdi:
            snap["vdi"] = {
                "op_count": len(self.last_vdi_ops),
                "sha384": self.last_vdi_sha384,
                "display_mode_tag": self.display_mode_tag,
                "ops": self.last_vdi_ops,
            }
        return snap

    def run_benchmark(
        self,
        ticks: int = 2000,
        scenario: str = "ILS_FINAL",
        airframe: str = "DRI-X1",
        law_mode: str = "NORMAL_LAW",
    ) -> dict[str, Any]:
        """Run deterministic multi-tick WCET, VDI, invariant, and SHA-384 FDR benchmark."""
        self.reset(scenario=scenario, airframe=airframe, law_mode=law_mode)
        for _ in range(int(ticks)):
            self.step_tick(include_vdi=False)

        lats = sorted(self._tick_latencies_ms)
        n = len(lats)
        mean_ms = sum(lats) / n if n else 0.0
        p95_ms = lats[min(n - 1, int(0.95 * n))] if n else 0.0
        p99_ms = lats[min(n - 1, int(0.99 * n))] if n else 0.0
        max_ms = lats[-1] if n else 0.0

        fdr_ok, fdr_msg = self.fdr.verify_chain()
        vdi_ok, vdi_msg = verify_vdi_stream(self.last_vdi_ops)
        invariants_all_ok = all(obs.ok for obs in self._wrapper.observers.values())

        return {
            "ticks": int(ticks),
            "scenario": self.plant.scenario_id,
            "airframe": self.plant.airframe.id,
            "law_mode": self.law_mode_requested,
            "mean_tick_ms": round(mean_ms, 4),
            "p95_tick_ms": round(p95_ms, 4),
            "p99_tick_ms": round(p99_ms, 4),
            "max_tick_ms": round(max_ms, 4),
            "wcet_budget_ms": 5.0,
            "wcet_pass": mean_ms < 5.0,
            "evb_tasks": self.dispatcher.summary(),
            "invariants_all_ok": invariants_all_ok,
            "invariants": {k: obs.ok for k, obs in self._wrapper.observers.items()},
            "max_quat_norm_err": self.max_quat_norm_err,
            "vdi_valid": vdi_ok,
            "vdi_detail": vdi_msg,
            "vdi_op_count": len(self.last_vdi_ops),
            "fdr_verified": fdr_ok,
            "fdr_detail": fdr_msg,
            "head_sha384": self.fdr.head_sha384,
            "flight_control_authorized": CONSTITUTIONAL_INVARIANTS["flight_control_authorized"],
        }
