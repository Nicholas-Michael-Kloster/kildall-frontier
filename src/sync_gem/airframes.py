"""Non-weaponized clean-room airframe specifications for SyncGEM (Pillar 3).

All aircraft models are strictly non-weaponized civil or experimental research
airframes intended solely for deterministic control-kernel verification
(flight_control_authorized=False, weaponized=False).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class AirframeSpec:
    """Immutable 6-DOF aerodynamic and structural envelope specification."""

    id: str
    name: str
    category: str
    description: str

    # Mass & geometry
    mass_kg: float
    wing_area_m2: float
    chord_m: float
    span_m: float
    max_thrust_n: float

    # Structural & aerodynamic envelope limits
    v_ne_kt: float
    alpha_max_deg: float
    g_pos_max: float
    g_neg_max: float

    # Primary lift & drag coefficients
    cl_alpha: float
    cd0: float
    cl0: float
    alpha_stall_deg: float
    k_induced: float

    # Control surface & high-lift increments
    cl_de: float
    cl_flaps: float
    cd_flaps: float
    cd_gear: float
    cd_airbrake: float

    # Principal moments of inertia (kg * m^2)
    ixx_kgm2: float
    iyy_kgm2: float
    izz_kgm2: float

    # Longitudinal stability & damping derivatives (body frame)
    cm0: float
    cm_alpha: float
    cm_q: float
    cm_de: float

    # Lateral-directional stability & damping derivatives (body frame)
    cy_beta: float
    cy_dr: float
    cl_beta: float
    cl_p: float
    cl_da: float
    cl_dr: float
    cn_beta: float
    cn_r: float
    cn_dr: float
    cn_da: float

    # Propulsion & landing gear parameters
    spool_tau_s: float
    gear_height_m: float
    gear_spring_k: float
    gear_damper_c: float

    # Reference speeds (knots IAS)
    v_stall_kt: float
    v_rot_kt: float
    v_ref_kt: float
    v_cruise_kt: float

    # Hard non-weaponized & non-certified guard flags
    weaponized: bool = False
    flight_control_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


DRI_X1 = AirframeSpec(
    id="DRI-X1",
    name="DRI-X1 Experimental Agile Research Jet Trainer",
    category="Experimental Research Jet Trainer",
    description="Non-weaponized twin-spool agile research jet trainer for high-authority envelope protection studies.",
    mass_kg=4800.0,
    wing_area_m2=16.8,
    chord_m=2.15,
    span_m=8.4,
    max_thrust_n=36000.0,
    v_ne_kt=420.0,
    alpha_max_deg=16.0,
    g_pos_max=6.5,
    g_neg_max=-2.5,
    cl_alpha=4.9,
    cd0=0.022,
    cl0=0.14,
    alpha_stall_deg=17.5,
    k_induced=0.085,
    cl_de=0.32,
    cl_flaps=0.55,
    cd_flaps=0.045,
    cd_gear=0.032,
    cd_airbrake=0.095,
    ixx_kgm2=4200.0,
    iyy_kgm2=14500.0,
    izz_kgm2=17800.0,
    cm0=0.015,
    cm_alpha=-0.62,
    cm_q=-14.0,
    cm_de=0.58,
    cy_beta=-0.45,
    cy_dr=0.16,
    cl_beta=-0.09,
    cl_p=-0.46,
    cl_da=0.20,
    cl_dr=0.015,
    cn_beta=0.14,
    cn_r=-0.22,
    cn_dr=0.10,
    cn_da=-0.010,
    spool_tau_s=0.45,
    gear_height_m=1.80,
    gear_spring_k=145000.0,
    gear_damper_c=26000.0,
    v_stall_kt=102.0,
    v_rot_kt=118.0,
    v_ref_kt=135.0,
    v_cruise_kt=280.0,
)

DRI_G2 = AirframeSpec(
    id="DRI-G2",
    name="DRI-G2 Civil General Aviation Trainer",
    category="Civil General Aviation Trainer",
    description="Non-weaponized single-propeller civil primary trainer with benign stall characteristics.",
    mass_kg=1150.0,
    wing_area_m2=16.2,
    chord_m=1.50,
    span_m=11.0,
    max_thrust_n=3400.0,
    v_ne_kt=165.0,
    alpha_max_deg=14.5,
    g_pos_max=3.8,
    g_neg_max=-1.52,
    cl_alpha=5.1,
    cd0=0.030,
    cl0=0.28,
    alpha_stall_deg=16.0,
    k_induced=0.055,
    cl_de=0.36,
    cl_flaps=0.62,
    cd_flaps=0.050,
    cd_gear=0.015,
    cd_airbrake=0.060,
    ixx_kgm2=1280.0,
    iyy_kgm2=1820.0,
    izz_kgm2=2670.0,
    cm0=0.025,
    cm_alpha=-0.80,
    cm_q=-15.0,
    cm_de=0.65,
    cy_beta=-0.40,
    cy_dr=0.15,
    cl_beta=-0.11,
    cl_p=-0.50,
    cl_da=0.17,
    cl_dr=0.012,
    cn_beta=0.12,
    cn_r=-0.20,
    cn_dr=0.09,
    cn_da=-0.012,
    spool_tau_s=0.25,
    gear_height_m=1.35,
    gear_spring_k=48000.0,
    gear_damper_c=9500.0,
    v_stall_kt=48.0,
    v_rot_kt=56.0,
    v_ref_kt=68.0,
    v_cruise_kt=115.0,
)

DRI_S3 = AirframeSpec(
    id="DRI-S3",
    name="DRI-S3 Swept-Wing Transonic Research Testbed",
    category="Transonic Research Testbed",
    description="Non-weaponized swept-wing transonic flight-dynamics research platform for envelope limiting.",
    mass_kg=9200.0,
    wing_area_m2=28.5,
    chord_m=2.60,
    span_m=13.8,
    max_thrust_n=54000.0,
    v_ne_kt=480.0,
    alpha_max_deg=14.0,
    g_pos_max=4.5,
    g_neg_max=-1.8,
    cl_alpha=4.5,
    cd0=0.020,
    cl0=0.18,
    alpha_stall_deg=15.5,
    k_induced=0.068,
    cl_de=0.28,
    cl_flaps=0.65,
    cd_flaps=0.052,
    cd_gear=0.036,
    cd_airbrake=0.110,
    ixx_kgm2=14500.0,
    iyy_kgm2=32000.0,
    izz_kgm2=42000.0,
    cm0=0.020,
    cm_alpha=-0.72,
    cm_q=-16.0,
    cm_de=0.60,
    cy_beta=-0.48,
    cy_dr=0.16,
    cl_beta=-0.12,
    cl_p=-0.48,
    cl_da=0.16,
    cl_dr=0.014,
    cn_beta=0.15,
    cn_r=-0.24,
    cn_dr=0.10,
    cn_da=-0.008,
    spool_tau_s=0.65,
    gear_height_m=2.10,
    gear_spring_k=260000.0,
    gear_damper_c=46000.0,
    v_stall_kt=106.0,
    v_rot_kt=120.0,
    v_ref_kt=134.0,
    v_cruise_kt=330.0,
)

AIRFRAMES: dict[str, AirframeSpec] = {
    DRI_X1.id: DRI_X1,
    DRI_G2.id: DRI_G2,
    DRI_S3.id: DRI_S3,
}


def get_airframe(airframe_id: str) -> AirframeSpec:
    """Return an immutable non-weaponized AirframeSpec by ID."""
    key = airframe_id.strip().upper()
    if key not in AIRFRAMES:
        raise ValueError(f"Unknown airframe '{airframe_id}'. Valid: {sorted(AIRFRAMES)}")
    return AIRFRAMES[key]


def list_airframes() -> list[dict[str, Any]]:
    """List all available non-weaponized airframes as serializable dicts."""
    return [spec.to_dict() for spec in AIRFRAMES.values()]
