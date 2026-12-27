"""Deterministic 100 Hz fixed-step RK4 6-DOF quaternion rigid-body flight plant.

Features:
  - Fixed time step dt = 0.01 s (100 Hz) with classic 4th-order Runge-Kutta
  - Unit quaternion attitude (qw, qx, qy, qz) renormalized every step -> zero gimbal lock
  - ISA standard atmosphere (rho, speed_of_sound, mach, ias_kt)
  - Nonlinear post-stall C_L(alpha) break + stall drag rise + flaps/gear/airbrake
  - First-order engine spool lag
  - Tricycle landing gear runway contact physics & touchdown vertical speed grading (fpm)
  - 3D wind gust injection
  - 5 instant scenarios: RWY28_TO, ILS_FINAL, ENV_STALL, BUS_FAULT, RIDGE_NAV

Non-flight-certified computational simulation (flight_control_authorized=False).
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

from sync_gem.airframes import AirframeSpec, get_airframe
from sync_gem.world_monterey import (
    ILS_GLIDESLOPE_RAD,
    ILS_TCH_M,
    RWY_HEADING_DEG,
    compute_ils_guidance,
    compute_vor_readings,
    rwy_to_ne,
    terrain_elevation_m,
)

GRAVITY_MPS2 = 9.80665
RHO_SL = 1.225
MPS_TO_KT = 1.9438444924406
KT_TO_MPS = 1.0 / MPS_TO_KT
MPS_TO_FPM = 196.8503937007874
M_TO_FT = 3.280839895013123
DT_FIXED = 0.01

SCENARIO_IDS: tuple[str, ...] = (
    "RWY28_TO",
    "ILS_FINAL",
    "ENV_STALL",
    "BUS_FAULT",
    "RIDGE_NAV",
)


def isa_atmosphere(alt_m: float) -> tuple[float, float, float]:
    """Return ISA (rho_kgm3, speed_of_sound_mps, temp_k) for geometric altitude alt_m."""
    h = max(-200.0, min(20000.0, float(alt_m)))
    if h <= 11000.0:
        temp_k = 288.15 - 0.0065 * h
        pressure_pa = 101325.0 * (temp_k / 288.15) ** 5.2558797
    else:
        temp_k = 216.65
        pressure_pa = 22632.06 * math.exp(-GRAVITY_MPS2 * (h - 11000.0) / (287.05287 * temp_k))
    rho = pressure_pa / (287.05287 * temp_k)
    sound_mps = math.sqrt(1.4 * 287.05287 * temp_k)
    return rho, sound_mps, temp_k


def euler_to_quat(hdg_deg: float, pitch_deg: float, roll_deg: float) -> tuple[float, float, float, float]:
    """Convert ZYX Euler angles (heading, pitch, roll in degrees) to body-to-NED unit quaternion."""
    psi = math.radians(hdg_deg) * 0.5
    theta = math.radians(pitch_deg) * 0.5
    phi = math.radians(roll_deg) * 0.5
    cy, sy = math.cos(psi), math.sin(psi)
    cp, sp = math.cos(theta), math.sin(theta)
    cr, sr = math.cos(phi), math.sin(phi)
    qw = cr * cp * cy + sr * sp * sy
    qx = sr * cp * cy - cr * sp * sy
    qy = cr * sp * cy + sr * cp * sy
    qz = cr * cp * sy - sr * sp * cy
    return normalize_quat(qw, qx, qy, qz)


def normalize_quat(qw: float, qx: float, qy: float, qz: float) -> tuple[float, float, float, float]:
    """Normalize quaternion strictly to unit length."""
    norm = math.sqrt(qw * qw + qx * qx + qy * qy + qz * qz)
    if norm <= 1e-12:
        return (1.0, 0.0, 0.0, 0.0)
    inv = 1.0 / norm
    return (qw * inv, qx * inv, qy * inv, qz * inv)


def quat_to_rot_b2n(
    qw: float, qx: float, qy: float, qz: float
) -> tuple[tuple[float, float, float], tuple[float, float, float], tuple[float, float, float]]:
    """Return 3x3 body-to-NED direction cosine matrix for unit quaternion (qw, qx, qy, qz)."""
    xx, yy, zz = qx * qx, qy * qy, qz * qz
    xy, xz, yz = qx * qy, qx * qz, qy * qz
    wx, wy, wz = qw * qx, qw * qy, qw * qz
    return (
        (1.0 - 2.0 * (yy + zz), 2.0 * (xy - wz), 2.0 * (xz + wy)),
        (2.0 * (xy + wz), 1.0 - 2.0 * (xx + zz), 2.0 * (yz - wx)),
        (2.0 * (xz - wy), 2.0 * (yz + wx), 1.0 - 2.0 * (xx + yy)),
    )


def quat_to_euler_deg(qw: float, qx: float, qy: float, qz: float) -> tuple[float, float, float]:
    """Extract (hdg_deg [0, 360), pitch_deg [-90, 90], roll_deg [-180, 180]) for display only."""
    r = quat_to_rot_b2n(qw, qx, qy, qz)
    sin_theta = max(-1.0, min(1.0, -r[2][0]))
    pitch = math.degrees(math.asin(sin_theta))
    roll = math.degrees(math.atan2(r[2][1], r[2][2]))
    hdg = (math.degrees(math.atan2(r[1][0], r[0][0])) + 360.0) % 360.0
    return hdg, pitch, roll


def _clamp(val: float, lo: float, hi: float) -> float:
    return lo if val < lo else (hi if val > hi else val)


def grade_touchdown_fpm(vs_fpm: float) -> str:
    """Grade landing touchdown vertical speed (feet per minute)."""
    sink = abs(vs_fpm)
    if sink <= 120.0:
        return "BUTTER"
    if sink <= 240.0:
        return "FIRM"
    if sink <= 450.0:
        return "HARD"
    return "STRUCTURAL_EXCEEDANCE"


@dataclass
class ControlInputs:
    """Pilot or law-filtered control surface and configuration commands."""

    elev: float = 0.0       # [-1, +1], +1 = back-stick / pitch up
    ail: float = 0.0        # [-1, +1], +1 = right wing down
    rud: float = 0.0        # [-1, +1], +1 = nose right
    throttle: float = 0.5   # [0, 1]
    flaps: float = 0.0      # [0, 1]
    gear_down: bool = False
    airbrake: float = 0.0   # [0, 1]
    wheel_brake: float = 0.0  # [0, 1]

    def clamped(self) -> "ControlInputs":
        return ControlInputs(
            elev=_clamp(float(self.elev), -1.0, 1.0),
            ail=_clamp(float(self.ail), -1.0, 1.0),
            rud=_clamp(float(self.rud), -1.0, 1.0),
            throttle=_clamp(float(self.throttle), 0.0, 1.0),
            flaps=_clamp(float(self.flaps), 0.0, 1.0),
            gear_down=bool(self.gear_down),
            airbrake=_clamp(float(self.airbrake), 0.0, 1.0),
            wheel_brake=_clamp(float(self.wheel_brake), 0.0, 1.0),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "elev": round(self.elev, 5),
            "ail": round(self.ail, 5),
            "rud": round(self.rud, 5),
            "throttle": round(self.throttle, 5),
            "flaps": round(self.flaps, 4),
            "gear_down": self.gear_down,
            "airbrake": round(self.airbrake, 4),
            "wheel_brake": round(self.wheel_brake, 4),
        }


@dataclass(frozen=True)
class ScenarioPreset:
    """Initial condition and default controls for one of the 5 instant scenarios."""

    id: str
    title: str
    description: str
    north_m: float
    east_m: float
    alt_m: float
    hdg_deg: float
    pitch_deg: float
    roll_deg: float
    ias_kt: float
    throttle: float
    flaps: float
    gear_down: bool
    auto_bus_fault_tick: int | None = None


def build_scenario_preset(scenario_id: str, airframe: AirframeSpec) -> ScenarioPreset:
    """Create airframe-adapted initial conditions for the requested scenario."""
    sid = scenario_id.strip().upper()
    if sid == "RWY28_TO":
        n0, e0 = rwy_to_ne(35.0, 0.0)
        return ScenarioPreset(
            id="RWY28_TO",
            title="Monterey RWY 28 Takeoff Roll",
            description="Lined up on RWY 28 centerline ready for takeoff rotation and climbout over Monterey Bay.",
            north_m=n0,
            east_m=e0,
            alt_m=airframe.gear_height_m,
            hdg_deg=RWY_HEADING_DEG,
            pitch_deg=0.0,
            roll_deg=0.0,
            ias_kt=0.0,
            throttle=0.0,
            flaps=0.25,
            gear_down=True,
        )
    if sid == "ILS_FINAL":
        dist_m = 3600.0
        n0, e0 = rwy_to_ne(-dist_m, 0.0)
        alt0 = ILS_TCH_M + dist_m * math.tan(ILS_GLIDESLOPE_RAD)
        return ScenarioPreset(
            id="ILS_FINAL",
            title="Monterey RWY 28 3-Deg ILS Final",
            description="Established on 3-degree ILS glide slope aligned with 6 3D approach hoops and PAPI.",
            north_m=n0,
            east_m=e0,
            alt_m=alt0,
            hdg_deg=RWY_HEADING_DEG,
            pitch_deg=-0.5,
            roll_deg=0.0,
            ias_kt=airframe.v_ref_kt + 8.0,
            throttle=0.38,
            flaps=0.5,
            gear_down=True,
        )
    if sid == "ENV_STALL":
        return ScenarioPreset(
            id="ENV_STALL",
            title="High-AoA Stall Envelope Boundary",
            description="Slow-flight altitude test near stall onset to verify I1 AoA protection vs v1 race.",
            north_m=1200.0,
            east_m=-2400.0,
            alt_m=2200.0,
            hdg_deg=RWY_HEADING_DEG,
            pitch_deg=4.5,
            roll_deg=0.0,
            ias_kt=airframe.v_stall_kt * 1.18,
            throttle=0.45,
            flaps=0.0,
            gear_down=False,
        )
    if sid == "BUS_FAULT":
        return ScenarioPreset(
            id="BUS_FAULT",
            title="Stale IMU Bus Fault Preemption",
            description="Coastal cruise with scheduled IMU sensor bus dropout testing I4 WATCHING preemption.",
            north_m=1800.0,
            east_m=-1800.0,
            alt_m=1800.0,
            hdg_deg=RWY_HEADING_DEG,
            pitch_deg=1.5,
            roll_deg=0.0,
            ias_kt=airframe.v_cruise_kt * 0.88,
            throttle=0.52,
            flaps=0.0,
            gear_down=False,
            auto_bus_fault_tick=5,
        )
    if sid == "RIDGE_NAV":
        return ScenarioPreset(
            id="RIDGE_NAV",
            title="Santa Lucia Coastal Ridge Navigation",
            description="Low-altitude VOR navigation past MRY, PGR, and BIG along the Monterey coastal ridge.",
            north_m=-1400.0,
            east_m=1200.0,
            alt_m=820.0,
            hdg_deg=235.0,
            pitch_deg=1.0,
            roll_deg=0.0,
            ias_kt=airframe.v_cruise_kt * 0.85,
            throttle=0.55,
            flaps=0.0,
            gear_down=False,
        )
    raise ValueError(f"Unknown scenario '{scenario_id}'. Valid: {SCENARIO_IDS}")


class Plant6DOF:
    """Deterministic 100 Hz RK4 6-DOF quaternion flight dynamics plant."""

    def __init__(self, airframe: AirframeSpec | str = "DRI-X1", scenario: str = "ILS_FINAL") -> None:
        self.airframe: AirframeSpec = get_airframe(airframe) if isinstance(airframe, str) else airframe
        self.scenario_id: str = scenario.strip().upper()
        self.sim_time_s: float = 0.0
        self.wind_ned_mps: tuple[float, float, float] = (0.0, 0.0, 0.0)

        # 14-element continuous state vector:
        # [n, e, d, u, v, w, qw, qx, qy, qz, p, q, r, thrust_n]
        self._state: list[float] = [0.0] * 14

        # Ground contact & touchdown grading state
        self.on_ground: bool = False
        self._was_airborne: bool = False
        self.last_touchdown_fpm: float | None = None
        self.touchdown_grade: str = "NONE"

        # Cached derived telemetry from most recent evaluation
        self.aoa_deg: float = 0.0
        self.beta_deg: float = 0.0
        self.g_load: float = 1.0
        self.ias_kt: float = 0.0
        self.tas_kt: float = 0.0
        self.mach: float = 0.0
        self.rho_kgm3: float = RHO_SL
        self.speed_of_sound_mps: float = 340.294
        self.vs_fpm: float = 0.0
        self.stall_blend: float = 0.0
        self.quat_norm_err: float = 0.0

        self.default_controls: ControlInputs = ControlInputs()
        self.reset(scenario=self.scenario_id, airframe=self.airframe)

    def reset(self, scenario: str = "ILS_FINAL", airframe: AirframeSpec | str | None = None) -> ScenarioPreset:
        if airframe is not None:
            self.airframe = get_airframe(airframe) if isinstance(airframe, str) else airframe
        preset = build_scenario_preset(scenario, self.airframe)
        self.scenario_id = preset.id
        self.sim_time_s = 0.0
        self.wind_ned_mps = (0.0, 0.0, 0.0)

        rho, _, _ = isa_atmosphere(preset.alt_m)
        tas_mps = preset.ias_kt * KT_TO_MPS * math.sqrt(RHO_SL / max(rho, 0.1))

        # Compute small initial body-frame AoA so aircraft starts trimmed rather than dropping
        if tas_mps > 15.0:
            q_bar = 0.5 * rho * tas_mps * tas_mps
            cl_req = (self.airframe.mass_kg * GRAVITY_MPS2) / max(q_bar * self.airframe.wing_area_m2, 1.0)
            alpha_rad = _clamp(
                (cl_req - self.airframe.cl0 - self.airframe.cl_flaps * preset.flaps) / self.airframe.cl_alpha,
                math.radians(-3.0),
                math.radians(self.airframe.alpha_max_deg - 2.0),
            )
            init_pitch = preset.pitch_deg + math.degrees(alpha_rad) if preset.id != "RWY28_TO" else 0.0
            if preset.id == "ILS_FINAL":
                # 3-degree glide path descent -> pitch = alpha - 3.0 deg
                init_pitch = math.degrees(alpha_rad) - 3.0
        else:
            alpha_rad = 0.0
            init_pitch = preset.pitch_deg

        qw, qx, qy, qz = euler_to_quat(preset.hdg_deg, init_pitch, preset.roll_deg)
        u0 = tas_mps * math.cos(alpha_rad)
        w0 = tas_mps * math.sin(alpha_rad)
        thrust0 = preset.throttle * self.airframe.max_thrust_n

        self._state = [
            preset.north_m,
            preset.east_m,
            -preset.alt_m,
            u0,
            0.0,
            w0,
            qw,
            qx,
            qy,
            qz,
            0.0,
            0.0,
            0.0,
            thrust0,
        ]
        self.on_ground = preset.alt_m <= self.airframe.gear_height_m + 0.05 and preset.gear_down
        self._was_airborne = not self.on_ground
        self.last_touchdown_fpm = None
        self.touchdown_grade = "NONE"
        self.default_controls = ControlInputs(
            elev=0.0,
            ail=0.0,
            rud=0.0,
            throttle=preset.throttle,
            flaps=preset.flaps,
            gear_down=preset.gear_down,
            airbrake=0.0,
            wheel_brake=0.0,
        )
        self._refresh_derived(self.default_controls)
        return preset

    def set_wind_gust(self, north_mps: float, east_mps: float, down_mps: float) -> None:
        self.wind_ned_mps = (float(north_mps), float(east_mps), float(down_mps))

    def _compute_forces_moments(
        self,
        st: list[float],
        ctrl: ControlInputs,
    ) -> tuple[
        tuple[float, float, float],
        tuple[float, float, float],
        dict[str, float],
    ]:
        af = self.airframe
        n, e, d, u, v, w, qw, qx, qy, qz, p, q_rate, r_rate, thrust_n = st
        alt_m = -d
        rho, sound_mps, _ = isa_atmosphere(alt_m)
        rot = quat_to_rot_b2n(qw, qx, qy, qz)

        # Wind vector rotated from NED into body frame (R_b2n^T @ wind_ned)
        wn, we, wd = self.wind_ned_mps
        wb_x = rot[0][0] * wn + rot[1][0] * we + rot[2][0] * wd
        wb_y = rot[0][1] * wn + rot[1][1] * we + rot[2][1] * wd
        wb_z = rot[0][2] * wn + rot[1][2] * we + rot[2][2] * wd

        ua = u - wb_x
        va = v - wb_y
        wa = w - wb_z
        v_air = math.sqrt(ua * ua + va * va + wa * wa)
        v_eff = max(v_air, 1.0)

        # Angle of attack & sideslip
        if v_air > 2.0:
            alpha = math.atan2(wa, ua if abs(ua) > 0.5 else (0.5 if ua >= 0.0 else -0.5))
            alpha = _clamp(alpha, -1.2, 1.2)
            beta = math.asin(_clamp(va / v_eff, -0.95, 0.95))
        else:
            alpha = 0.0
            beta = 0.0

        q_bar = 0.5 * rho * v_air * v_air

        # Nonlinear post-stall C_L(alpha) break (smooth sigmoid transition to flat-plate lift)
        alpha_stall_rad = math.radians(af.alpha_stall_deg)
        stall_blend = 1.0 / (1.0 + math.exp(-16.0 * (abs(alpha) - alpha_stall_rad)))
        cl_linear = af.cl0 + af.cl_alpha * alpha + af.cl_flaps * ctrl.flaps + af.cl_de * ctrl.elev
        cl_post = 1.05 * math.sin(2.0 * alpha)
        cl = (1.0 - stall_blend) * cl_linear + stall_blend * cl_post

        # Drag polar with flaps, gear, airbrake, and post-stall separation drag
        cd = (
            af.cd0
            + af.k_induced * (cl * cl)
            + af.cd_flaps * ctrl.flaps
            + (af.cd_gear if ctrl.gear_down else 0.0)
            + af.cd_airbrake * ctrl.airbrake
            + 1.15 * stall_blend * (math.sin(alpha) ** 2)
        )
        cy = af.cy_beta * beta + af.cy_dr * ctrl.rud

        lift = q_bar * af.wing_area_m2 * cl
        drag = q_bar * af.wing_area_m2 * cd
        side = q_bar * af.wing_area_m2 * cy

        ca, sa = math.cos(alpha), math.sin(alpha)
        fx_aero = -drag * ca + lift * sa
        fy_aero = side
        fz_aero = -drag * sa - lift * ca

        # Aerodynamic moments
        inv_2v = 1.0 / max(2.0 * v_eff, 8.0)
        p_hat = p * af.span_m * inv_2v
        q_hat = q_rate * af.chord_m * inv_2v
        r_hat = r_rate * af.span_m * inv_2v

        cm_stall = -0.18 * stall_blend * (1.0 if alpha >= 0.0 else -1.0)
        cm = af.cm0 + af.cm_alpha * alpha + af.cm_q * q_hat + af.cm_de * ctrl.elev + cm_stall
        cl_mom = af.cl_beta * beta + af.cl_p * p_hat + af.cl_da * ctrl.ail + af.cl_dr * ctrl.rud
        cn_mom = af.cn_beta * beta + af.cn_r * r_hat + af.cn_dr * ctrl.rud + af.cn_da * ctrl.ail

        l_aero = q_bar * af.wing_area_m2 * af.span_m * cl_mom
        m_aero = q_bar * af.wing_area_m2 * af.chord_m * cm
        n_aero = q_bar * af.wing_area_m2 * af.span_m * cn_mom

        # Gravity in body frame: m * R_b2n^T @ (0, 0, +g)
        mg = af.mass_kg * GRAVITY_MPS2
        fx_grav = mg * rot[2][0]
        fy_grav = mg * rot[2][1]
        fz_grav = mg * rot[2][2]

        # Tricycle landing gear & ground contact model
        ground_elev = terrain_elevation_m(n, e)
        alt_agl = alt_m - ground_elev
        contact_h = af.gear_height_m if ctrl.gear_down else 0.45

        fx_gear = 0.0
        fy_gear = 0.0
        fz_gear = 0.0
        l_gear = 0.0
        m_gear = 0.0
        n_gear = 0.0

        # Velocity in NED
        vn = rot[0][0] * u + rot[0][1] * v + rot[0][2] * w
        ve = rot[1][0] * u + rot[1][1] * v + rot[1][2] * w
        vd = rot[2][0] * u + rot[2][1] * v + rot[2][2] * w

        if alt_agl <= contact_h:
            comp = contact_h - alt_agl
            # Upward normal force in NED (-z_d direction)
            fn_up = max(0.0, af.gear_spring_k * comp + af.gear_damper_c * vd)
            fn_up = min(fn_up, 4.5 * mg)
            # Project upward NED normal force (0, 0, -fn_up) into body frame
            fx_gear += -fn_up * rot[2][0]
            fy_gear += -fn_up * rot[2][1]
            fz_gear += -fn_up * rot[2][2]

            # Rolling & wheel brake friction along ground forward axis
            mu_roll = (0.025 + 0.55 * ctrl.wheel_brake) if ctrl.gear_down else 0.45
            if abs(u) > 0.05:
                fx_gear += -math.copysign(mu_roll * fn_up, u)
            else:
                fx_gear += -u * af.mass_kg * 5.0

            # Lateral tire friction prevents sideways sliding
            fy_gear += -_clamp(v * af.mass_kg * 3.5, -0.8 * fn_up, 0.8 * fn_up)

            # Nosewheel steering & tricycle attitude leveling torque on runway
            _, pitch_deg, roll_deg = quat_to_euler_deg(qw, qx, qy, qz)
            pitch_rad = math.radians(pitch_deg)
            roll_rad = math.radians(roll_deg)
            l_gear += -af.ixx_kgm2 * (14.0 * roll_rad + 6.0 * p)
            # Allow nose-up rotation when elev > 0 at speed, prevent nose-down dig-in
            if pitch_rad < 0.0 or ctrl.elev <= 0.05:
                m_gear += -af.iyy_kgm2 * (10.0 * pitch_rad + 5.0 * q_rate)
            else:
                m_gear += -af.iyy_kgm2 * (1.8 * q_rate)
            # Nosewheel steering proportional to rudder during taxi/takeoff
            n_gear += af.izz_kgm2 * (0.45 * ctrl.rud * _clamp(u / 25.0, 0.0, 1.0) - 2.2 * r_rate)

        fx_total = fx_aero + thrust_n + fx_grav + fx_gear
        fy_total = fy_aero + fy_grav + fy_gear
        fz_total = fz_aero + fz_grav + fz_gear

        # Non-gravitational accelerometer G-load along -z_b (+1.0 G in level flight)
        g_load = -(fz_aero + fz_gear) / mg

        meta = {
            "aoa_deg": math.degrees(alpha),
            "beta_deg": math.degrees(beta),
            "g_load": g_load,
            "v_air_mps": v_air,
            "rho": rho,
            "sound_mps": sound_mps,
            "vd_mps": vd,
            "vn_mps": vn,
            "ve_mps": ve,
            "stall_blend": stall_blend,
            "alt_agl": alt_agl,
            "contact_h": contact_h,
        }
        return (
            (fx_total, fy_total, fz_total),
            (l_aero + l_gear, m_aero + m_gear, n_aero + n_gear),
            meta,
        )

    def _derivatives(self, st: list[float], ctrl: ControlInputs) -> list[float]:
        af = self.airframe
        _, _, _, u, v, w, qw, qx, qy, qz, p, q_rate, r_rate, thrust_n = st
        (fx, fy, fz), (l_m, m_m, n_m), meta = self._compute_forces_moments(st, ctrl)

        # Position kinematics (NED)
        dn = meta["vn_mps"]
        de = meta["ve_mps"]
        dd = meta["vd_mps"]

        # Translational dynamics (body frame)
        inv_m = 1.0 / af.mass_kg
        du = fx * inv_m + r_rate * v - q_rate * w
        dv = fy * inv_m - r_rate * u + p * w
        dw = fz * inv_m + q_rate * u - p * v

        # Quaternion attitude kinematics
        dqw = 0.5 * (-qx * p - qy * q_rate - qz * r_rate)
        dqx = 0.5 * (qw * p + qy * r_rate - qz * q_rate)
        dqy = 0.5 * (qw * q_rate - qx * r_rate + qz * p)
        dqz = 0.5 * (qw * r_rate + qx * q_rate - qy * p)

        # Rotational rigid-body dynamics (Euler equations, principal axes)
        dp = (l_m + (af.iyy_kgm2 - af.izz_kgm2) * q_rate * r_rate) / af.ixx_kgm2
        dq = (m_m + (af.izz_kgm2 - af.ixx_kgm2) * p * r_rate) / af.iyy_kgm2
        dr = (n_m + (af.ixx_kgm2 - af.iyy_kgm2) * p * q_rate) / af.izz_kgm2

        # First-order engine spool lag
        target_thrust = ctrl.throttle * af.max_thrust_n
        dthrust = (target_thrust - thrust_n) / max(af.spool_tau_s, 0.05)

        return [dn, de, dd, du, dv, dw, dqw, dqx, dqy, dqz, dp, dq, dr, dthrust]

    def _refresh_derived(self, ctrl: ControlInputs) -> None:
        _, _, meta = self._compute_forces_moments(self._state, ctrl)
        self.aoa_deg = meta["aoa_deg"]
        self.beta_deg = meta["beta_deg"]
        self.g_load = meta["g_load"]
        self.rho_kgm3 = meta["rho"]
        self.speed_of_sound_mps = meta["sound_mps"]
        v_air = meta["v_air_mps"]
        self.tas_kt = v_air * MPS_TO_KT
        self.ias_kt = v_air * math.sqrt(self.rho_kgm3 / RHO_SL) * MPS_TO_KT
        self.mach = v_air / max(self.speed_of_sound_mps, 1.0)
        self.vs_fpm = -meta["vd_mps"] * MPS_TO_FPM
        self.stall_blend = meta["stall_blend"]

    def step(self, controls: ControlInputs, dt: float = DT_FIXED) -> dict[str, Any]:
        """Advance 6-DOF plant by one deterministic RK4 step (default dt = 0.01 s)."""
        ctrl = controls.clamped()
        s0 = self._state
        k1 = self._derivatives(s0, ctrl)
        s1 = [s0[i] + 0.5 * dt * k1[i] for i in range(14)]
        k2 = self._derivatives(s1, ctrl)
        s2 = [s0[i] + 0.5 * dt * k2[i] for i in range(14)]
        k3 = self._derivatives(s2, ctrl)
        s3 = [s0[i] + dt * k3[i] for i in range(14)]
        k4 = self._derivatives(s3, ctrl)

        nxt = [s0[i] + (dt / 6.0) * (k1[i] + 2.0 * k2[i] + 2.0 * k3[i] + k4[i]) for i in range(14)]

        # Capture pre-normalization norm error and renormalize quaternion strictly every step
        raw_norm = math.sqrt(nxt[6] ** 2 + nxt[7] ** 2 + nxt[8] ** 2 + nxt[9] ** 2)
        self.quat_norm_err = abs(raw_norm - 1.0)
        qw, qx, qy, qz = normalize_quat(nxt[6], nxt[7], nxt[8], nxt[9])
        nxt[6], nxt[7], nxt[8], nxt[9] = qw, qx, qy, qz

        # Clamp angular rates to physically sane bounds against numerical divergence
        nxt[10] = _clamp(nxt[10], -6.0, 6.0)
        nxt[11] = _clamp(nxt[11], -6.0, 6.0)
        nxt[12] = _clamp(nxt[12], -6.0, 6.0)
        nxt[13] = _clamp(nxt[13], 0.0, self.airframe.max_thrust_n)

        # Ground hard floor & touchdown vertical speed detection
        ground_elev = terrain_elevation_m(nxt[0], nxt[1])
        min_alt = ground_elev + (self.airframe.gear_height_m * 0.65 if ctrl.gear_down else 0.3)
        alt_m = -nxt[2]
        contact_h = self.airframe.gear_height_m if ctrl.gear_down else 0.45

        if alt_m < min_alt:
            nxt[2] = -min_alt
            alt_m = min_alt

        # Compute NED vertical velocity for touchdown detection
        rot = quat_to_rot_b2n(qw, qx, qy, qz)
        vd = rot[2][0] * nxt[3] + rot[2][1] * nxt[4] + rot[2][2] * nxt[5]
        now_on_ground = (alt_m - ground_elev) <= contact_h + 0.05

        if now_on_ground:
            if not self.on_ground and self._was_airborne:
                td_fpm = -vd * MPS_TO_FPM
                self.last_touchdown_fpm = round(td_fpm, 1)
                self.touchdown_grade = grade_touchdown_fpm(td_fpm)
            if abs(nxt[3]) < 0.05 and ctrl.throttle < 0.02:
                nxt[3] = 0.0
                nxt[4] = 0.0
        else:
            if (alt_m - ground_elev) > contact_h + 1.5:
                self._was_airborne = True

        self.on_ground = now_on_ground
        self._state = nxt
        self.sim_time_s += dt
        self._refresh_derived(ctrl)
        return self.telemetry()

    def telemetry(self) -> dict[str, Any]:
        """Return complete telemetry dictionary for HUD, kernel, and FDR."""
        n, e, d, u, v, w, qw, qx, qy, qz, p, q_rate, r_rate, thrust_n = self._state
        alt_m = -d
        ground_elev = terrain_elevation_m(n, e)
        alt_agl_m = max(0.0, alt_m - ground_elev)
        hdg_deg, pitch_deg, roll_deg = quat_to_euler_deg(qw, qx, qy, qz)

        # Flight path pitch & yaw angles in body frame
        ils = compute_ils_guidance(n, e, alt_m)
        vors = compute_vor_readings(n, e)

        return {
            "sim_time_s": round(self.sim_time_s, 4),
            "north_m": round(n, 3),
            "east_m": round(e, 3),
            "alt_m": round(alt_m, 3),
            "alt_ft": round(alt_m * M_TO_FT, 1),
            "alt_agl_m": round(alt_agl_m, 3),
            "u_mps": round(u, 4),
            "v_mps": round(v, 4),
            "w_mps": round(w, 4),
            "ias_kt": round(self.ias_kt, 3),
            "tas_kt": round(self.tas_kt, 3),
            "mach": round(self.mach, 4),
            "rho_kgm3": round(self.rho_kgm3, 5),
            "speed_of_sound_mps": round(self.speed_of_sound_mps, 3),
            "vs_fpm": round(self.vs_fpm, 1),
            "aoa_deg": round(self.aoa_deg, 4),
            "beta_deg": round(self.beta_deg, 4),
            "g_load": round(self.g_load, 4),
            "stall_blend": round(self.stall_blend, 4),
            "hdg_deg": round(hdg_deg, 3),
            "pitch_deg": round(pitch_deg, 3),
            "roll_deg": round(roll_deg, 3),
            "p_dps": round(math.degrees(p), 3),
            "q_dps": round(math.degrees(q_rate), 3),
            "r_dps": round(math.degrees(r_rate), 3),
            "quaternion": [round(qw, 8), round(qx, 8), round(qy, 8), round(qz, 8)],
            "quat_norm_err": self.quat_norm_err,
            "thrust_n": round(thrust_n, 2),
            "throttle_actual": round(thrust_n / max(self.airframe.max_thrust_n, 1.0), 4),
            "on_ground": self.on_ground,
            "last_touchdown_fpm": self.last_touchdown_fpm,
            "touchdown_grade": self.touchdown_grade,
            "ils": ils,
            "vor": vors,
        }
