"""Pillar 3 (SyncGEM): Zero-Mode-Confusion Control + HMI Kernel with 6-DOF Flight Simulator.

Clean-room research implementation combining:
  - Non-weaponized 6-DOF quaternion rigid-body flight plant (100 Hz RK4)
  - 3D Monterey / Pacific Grove coastal runway, ILS hoops, PAPI, VOR, and ridge geometry
  - FlexOS-inspired EVB priority dispatcher (0..255)
  - Halbwachs synchronous reactive control kernel (PreDelay, VerificationWrapper, WatchingGuard)
  - 15-bit integer GSX / GEM VDI 3D frustum-clipped HUD with cryptographic I5 mode equivalence
  - Bit-exact SHA-384 Flight Data Recorder replay

Strictly non-weaponized and non-flight-certified (flight_control_authorized=False).
"""

from __future__ import annotations

from sync_gem.airframes import (
    AIRFRAMES,
    DRI_G2,
    DRI_S3,
    DRI_X1,
    AirframeSpec,
    get_airframe,
    list_airframes,
)
from sync_gem.hud_vdi import extract_display_mode_tag, format_mode_tag, render_hud_vdi
from sync_gem.kernel_evb import (
    INVARIANT_NAMES,
    LAW_MODES,
    EvbTaskMetric,
    EvbTaskSpec,
    FlexOsEvbDispatcher,
    SyncGemSession,
)
from sync_gem.plant_6dof import (
    DT_FIXED,
    SCENARIO_IDS,
    ControlInputs,
    Plant6DOF,
    ScenarioPreset,
    build_scenario_preset,
    euler_to_quat,
    grade_touchdown_fpm,
    isa_atmosphere,
    normalize_quat,
    quat_to_euler_deg,
    quat_to_rot_b2n,
)
from sync_gem.world_monterey import (
    ILS_HOOPS,
    PAPI_POSITIONS,
    RIDGE_PEAKS,
    STATIC_WORLD_SEGMENTS,
    VOR_BEACONS,
    WorldSegment,
    build_papi_segments,
    compute_ils_guidance,
    compute_vor_readings,
    ne_to_rwy,
    rwy_to_ne,
    terrain_elevation_m,
    world_summary,
)

__all__ = [
    "AIRFRAMES",
    "AirframeSpec",
    "ControlInputs",
    "DRI_G2",
    "DRI_S3",
    "DRI_X1",
    "DT_FIXED",
    "EvbTaskMetric",
    "EvbTaskSpec",
    "FlexOsEvbDispatcher",
    "ILS_HOOPS",
    "INVARIANT_NAMES",
    "LAW_MODES",
    "PAPI_POSITIONS",
    "Plant6DOF",
    "RIDGE_PEAKS",
    "SCENARIO_IDS",
    "STATIC_WORLD_SEGMENTS",
    "ScenarioPreset",
    "SyncGemSession",
    "VOR_BEACONS",
    "WorldSegment",
    "build_papi_segments",
    "build_scenario_preset",
    "compute_ils_guidance",
    "compute_vor_readings",
    "euler_to_quat",
    "extract_display_mode_tag",
    "format_mode_tag",
    "get_airframe",
    "grade_touchdown_fpm",
    "isa_atmosphere",
    "list_airframes",
    "ne_to_rwy",
    "normalize_quat",
    "quat_to_euler_deg",
    "quat_to_rot_b2n",
    "render_hud_vdi",
    "rwy_to_ne",
    "terrain_elevation_m",
    "world_summary",
]
