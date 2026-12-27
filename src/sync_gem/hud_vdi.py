"""3D camera frustum clipping, perspective projection, and vector HUD onto 15-bit integer VDI.

Renders the Monterey / Pacific Grove 3D world (world_monterey.py) and full
primary flight display HUD strictly into kildall_core.vdi_ndc.VdiDisplayList
using 15-bit integer Normalized Device Coordinates (0..32767 ONLY).

Returns (vdi_ops, vdi_sha384, display_mode_tag) where display_mode_tag is read
back directly from the finalized integer V_GTEXT mode-annunciator opcode so
kernel_evb.py can cryptographically verify I5 (Display-Control Equivalence).
"""

from __future__ import annotations

import math
from typing import Any, Sequence

from kildall_core.vdi_ndc import (
    COLOR_ACCENT,
    COLOR_ALERT,
    COLOR_CYAN,
    COLOR_MUTED,
    COLOR_PRIMARY,
    COLOR_WARN,
    NDC_MAX,
    OP_V_GTEXT,
    STYLE_DASH,
    STYLE_SOLID,
    VdiDisplayList,
    clamp_ndc,
)
from sync_gem.airframes import AirframeSpec
from sync_gem.plant_6dof import quat_to_rot_b2n
from sync_gem.world_monterey import (
    STATIC_WORLD_SEGMENTS,
    VOR_BEACONS,
    WorldSegment,
    build_papi_segments,
)

# Viewport and projection constants (15-bit integer NDC: 0..32767)
NDC_CENTER = 16384
VIEW_XMIN = 2600
VIEW_YMIN = 2200
VIEW_XMAX = 30167
VIEW_YMAX = 29000

HUD_XMIN = 6200
HUD_YMIN = 5200
HUD_XMAX = 26567
HUD_YMAX = 26200

CAM_NEAR_M = 2.5
CAM_FAR_M = 16500.0
# Horizontal FOV ~ 68 deg -> focal = 16384 / tan(34 deg)
FOCAL_NDC = 24290.0
PIXELS_PER_DEG_PITCH = 420.0

MODE_PREFIX = "SYNCGEM "


def format_mode_tag(active_mode: str, preempted: bool, active_guards: Sequence[str]) -> str:
    """Build canonical mode-annunciator tag shared by controller and HUD."""
    guards = ",".join(sorted(set(active_guards))) if active_guards else "NONE"
    return f"LAW={active_mode}|PREEMPT={1 if preempted else 0}|GUARD={guards}"


def extract_display_mode_tag(ops: Sequence[dict[str, Any]]) -> str:
    """Read back the rendered mode tag directly from the finalized VDI opcode stream."""
    for op in ops:
        if op.get("op") == OP_V_GTEXT:
            txt = str(op.get("txt", ""))
            if txt.startswith(MODE_PREFIX):
                return txt[len(MODE_PREFIX):]
    return "MISSING_MODE_ANNUNCIATOR"


def _project_and_clip_segment_3d(
    seg: WorldSegment,
    cam_n: float,
    cam_e: float,
    cam_d: float,
    r00: float, r01: float, r02: float,
    r10: float, r11: float, r12: float,
    r20: float, r21: float, r22: float,
) -> tuple[tuple[float, float], tuple[float, float]] | None:
    """Transform 3D world segment to camera space, clip at near plane, and project to NDC."""
    dn0 = seg.n0 - cam_n
    de0 = seg.e0 - cam_e
    dd0 = -seg.alt0 - cam_d

    dn1 = seg.n1 - cam_n
    de1 = seg.e1 - cam_e
    dd1 = -seg.alt1 - cam_d

    # Quick far-plane bounding reject (Manhattan distance check)
    if (abs(dn0) + abs(de0) > CAM_FAR_M * 1.45) and (abs(dn1) + abs(de1) > CAM_FAR_M * 1.45):
        return None

    # Camera space via R_b2n^T:
    #   cz = forward (+x_b), cx = right (+y_b), cy = up (-z_b)
    cz0 = r00 * dn0 + r10 * de0 + r20 * dd0
    cz1 = r00 * dn1 + r10 * de1 + r20 * dd1

    if cz0 < CAM_NEAR_M and cz1 < CAM_NEAR_M:
        return None
    if cz0 > CAM_FAR_M and cz1 > CAM_FAR_M:
        return None

    cx0 = r01 * dn0 + r11 * de0 + r21 * dd0
    cy0 = -(r02 * dn0 + r12 * de0 + r22 * dd0)
    cx1 = r01 * dn1 + r11 * de1 + r21 * dd1
    cy1 = -(r02 * dn1 + r12 * de1 + r22 * dd1)

    # Exact 3D near-plane frustum clipping
    if cz0 < CAM_NEAR_M:
        t = (CAM_NEAR_M - cz0) / (cz1 - cz0)
        cx0 = cx0 + t * (cx1 - cx0)
        cy0 = cy0 + t * (cy1 - cy0)
        cz0 = CAM_NEAR_M
    elif cz1 < CAM_NEAR_M:
        t = (CAM_NEAR_M - cz1) / (cz0 - cz1)
        cx1 = cx1 + t * (cx0 - cx1)
        cy1 = cy1 + t * (cy0 - cy1)
        cz1 = CAM_NEAR_M

    # Perspective projection into 15-bit NDC space
    inv0 = FOCAL_NDC / cz0
    inv1 = FOCAL_NDC / cz1
    sx0 = NDC_CENTER + cx0 * inv0
    sy0 = NDC_CENTER + cy0 * inv0
    sx1 = NDC_CENTER + cx1 * inv1
    sy1 = NDC_CENTER + cy1 * inv1
    return (sx0, sy0), (sx1, sy1)


def _rot_hud_pt(
    dx: float,
    dy: float,
    cos_r: float,
    sin_r: float,
    cx: float = float(NDC_CENTER),
    cy: float = float(NDC_CENTER),
) -> tuple[float, float]:
    """Rotate a HUD-local offset (dx, dy) counter-clockwise by aircraft roll angle."""
    # Positive roll = right wing down -> horizon tilts counter-clockwise in pilot view
    rx = dx * cos_r - dy * sin_r
    ry = dx * sin_r + dy * cos_r
    return cx + rx, cy + ry


def render_hud_vdi(
    telemetry: dict[str, Any],
    airframe: AirframeSpec,
    active_mode: str,
    preempted: bool,
    active_guards: Sequence[str],
    faults: dict[str, Any],
    invariants_ok: dict[str, bool],
    throttle_cmd: float,
    display_mode_override: str | None = None,
) -> tuple[list[dict[str, Any]], str, str]:
    """Compile 3D Monterey world + vector HUD into a 15-bit integer VDI display list.

    Returns:
        (vdi_ops, vdi_sha384, display_mode_tag)
    """
    dl = VdiDisplayList(device_id="vdi01:syncgem", clear=True)

    # 1. 3D world projection with near-plane clipping & 2D viewport Cohen-Sutherland clip
    dl.vs_clip(True, VIEW_XMIN, VIEW_YMIN, VIEW_XMAX, VIEW_YMAX)

    cam_n = float(telemetry["north_m"])
    cam_e = float(telemetry["east_m"])
    cam_d = -float(telemetry["alt_m"])
    qw, qx, qy, qz = telemetry["quaternion"]
    rot = quat_to_rot_b2n(qw, qx, qy, qz)
    r00, r01, r02 = rot[0]
    r10, r11, r12 = rot[1]
    r20, r21, r22 = rot[2]

    for seg in STATIC_WORLD_SEGMENTS:
        proj = _project_and_clip_segment_3d(
            seg, cam_n, cam_e, cam_d, r00, r01, r02, r10, r11, r12, r20, r21, r22
        )
        if proj is not None:
            dl.v_pline((proj[0], proj[1]), color=seg.color, style=seg.style, clip_to_rect=True)

    # Dynamic PAPI light markers colored by live glide-slope angle
    gs_deg = float(telemetry["ils"]["glideslope_deg"])
    for seg in build_papi_segments(gs_deg):
        proj = _project_and_clip_segment_3d(
            seg, cam_n, cam_e, cam_d, r00, r01, r02, r10, r11, r12, r20, r21, r22
        )
        if proj is not None:
            dl.v_pline((proj[0], proj[1]), color=seg.color, style=seg.style, clip_to_rect=True)

    # Project VOR beacon callsign labels when in front of aircraft
    for vor in VOR_BEACONS:
        dn = vor.north_m - cam_n
        de = vor.east_m - cam_e
        dd = -(vor.alt_m + 115.0) - cam_d
        cz = r00 * dn + r10 * de + r20 * dd
        if CAM_NEAR_M < cz < CAM_FAR_M:
            cx = r01 * dn + r11 * de + r21 * dd
            cy = -(r02 * dn + r12 * de + r22 * dd)
            sx = NDC_CENTER + (cx * FOCAL_NDC) / cz
            sy = NDC_CENTER + (cy * FOCAL_NDC) / cz
            if VIEW_XMIN + 400 <= sx <= VIEW_XMAX - 400 and VIEW_YMIN + 400 <= sy <= VIEW_YMAX - 400:
                dl.v_gtext(sx, sy, vor.ident, color=COLOR_WARN, scale=1, align=1)

    # 2. Central Attitude Director: Horizon line + Pitch Ladder clipped to HUD window
    dl.vs_clip(True, HUD_XMIN, HUD_YMIN, HUD_XMAX, HUD_YMAX)

    pitch_deg = float(telemetry["pitch_deg"])
    roll_deg = float(telemetry["roll_deg"])
    hdg_deg = float(telemetry["hdg_deg"])
    aoa_deg = float(telemetry["aoa_deg"])
    beta_deg = float(telemetry["beta_deg"])
    ias_kt = float(telemetry["ias_kt"])
    alt_ft = float(telemetry["alt_ft"])
    alt_agl_m = float(telemetry["alt_agl_m"])
    vs_fpm = float(telemetry["vs_fpm"])
    g_load = float(telemetry["g_load"])
    mach = float(telemetry["mach"])
    thr_act = float(telemetry["throttle_actual"])

    roll_rad = math.radians(roll_deg)
    cos_r = math.cos(roll_rad)
    sin_r = math.sin(roll_rad)

    # Artificial horizon line (pitch = 0 deg)
    y_hor = -pitch_deg * PIXELS_PER_DEG_PITCH
    h_left = _rot_hud_pt(-9800.0, y_hor, cos_r, sin_r)
    h_right = _rot_hud_pt(9800.0, y_hor, cos_r, sin_r)
    dl.v_pline((h_left, h_right), color=COLOR_PRIMARY, style=STYLE_SOLID, clip_to_rect=True)

    # Pitch ladder rungs (-30..+30 deg in 10-deg steps)
    for rung_deg in (-30, -20, -10, 10, 20, 30):
        dy = (rung_deg - pitch_deg) * PIXELS_PER_DEG_PITCH
        if abs(dy) > 12500.0:
            continue
        style = STYLE_SOLID if rung_deg > 0 else STYLE_DASH
        tick_dir = -320.0 if rung_deg > 0 else 320.0
        # Left rung + end tick
        p_l_out = _rot_hud_pt(-3200.0, dy, cos_r, sin_r)
        p_l_in = _rot_hud_pt(-1100.0, dy, cos_r, sin_r)
        p_l_tk = _rot_hud_pt(-3200.0, dy + tick_dir, cos_r, sin_r)
        dl.v_pline((p_l_tk, p_l_out, p_l_in), color=COLOR_PRIMARY, style=style, clip_to_rect=True)
        # Right rung + end tick
        p_r_in = _rot_hud_pt(1100.0, dy, cos_r, sin_r)
        p_r_out = _rot_hud_pt(3200.0, dy, cos_r, sin_r)
        p_r_tk = _rot_hud_pt(3200.0, dy + tick_dir, cos_r, sin_r)
        dl.v_pline((p_r_in, p_r_out, p_r_tk), color=COLOR_PRIMARY, style=style, clip_to_rect=True)

    # Disable inner clip for outer HUD instrumentation
    dl.vs_clip(False, 0, 0, NDC_MAX, NDC_MAX)

    # 3. Roll bank arc (v_arc) & pointer
    bank_radius = 9600
    dl.v_arc(NDC_CENTER, NDC_CENTER, bank_radius, 600, 1200, color=COLOR_PRIMARY)
    clamped_roll = max(-60.0, min(60.0, roll_deg))
    ptr_ang = math.radians(90.0 + clamped_roll)
    px = NDC_CENTER + bank_radius * math.cos(ptr_ang)
    py = NDC_CENTER + bank_radius * math.sin(ptr_ang)
    px_in = NDC_CENTER + (bank_radius - 650) * math.cos(ptr_ang)
    py_in = NDC_CENTER + (bank_radius - 650) * math.sin(ptr_ang)
    dl.v_pline(((px, py), (px_in, py_in)), color=COLOR_ACCENT)

    # 4. Fixed boresight waterline reticle
    dl.v_pline(
        (
            (NDC_CENTER - 900, NDC_CENTER),
            (NDC_CENTER - 300, NDC_CENTER),
            (NDC_CENTER, NDC_CENTER - 260),
            (NDC_CENTER + 300, NDC_CENTER),
            (NDC_CENTER + 900, NDC_CENTER),
        ),
        color=COLOR_ACCENT,
    )

    # 5. Flight-Path Marker (FPM / velocity vector) via v_circle + wings
    fpm_x = clamp_ndc(NDC_CENTER - beta_deg * PIXELS_PER_DEG_PITCH)
    fpm_y = clamp_ndc(NDC_CENTER - aoa_deg * PIXELS_PER_DEG_PITCH)
    fpm_x = max(HUD_XMIN + 800, min(HUD_XMAX - 800, fpm_x))
    fpm_y = max(HUD_YMIN + 800, min(HUD_YMAX - 800, fpm_y))
    fpm_color = COLOR_ALERT if aoa_deg >= airframe.alpha_max_deg - 1.5 else COLOR_PRIMARY
    dl.v_circle(fpm_x, fpm_y, 480, color=fpm_color)
    dl.v_pline(((fpm_x - 1100, fpm_y), (fpm_x - 480, fpm_y)), color=fpm_color)
    dl.v_pline(((fpm_x + 480, fpm_y), (fpm_x + 1100, fpm_y)), color=fpm_color)
    dl.v_pline(((fpm_x, fpm_y + 480), (fpm_x, fpm_y + 920)), color=fpm_color)

    # 6. AoA Bracket & Limit Indicator (left of FPM channel)
    aoa_x = 5800
    aoa_y_bot = 11500
    aoa_y_top = 21200
    dl.v_pline(((aoa_x, aoa_y_bot), (aoa_x, aoa_y_top)), color=COLOR_MUTED)
    dl.v_pline(((aoa_x - 350, aoa_y_top), (aoa_x + 350, aoa_y_top)), color=COLOR_ALERT)
    aoa_frac = max(0.0, min(1.2, aoa_deg / max(airframe.alpha_max_deg, 1.0)))
    aoa_ptr_y = int(round(aoa_y_bot + min(1.0, aoa_frac) * (aoa_y_top - aoa_y_bot)))
    dl.v_pline(
        ((aoa_x - 500, aoa_ptr_y), (aoa_x, aoa_ptr_y), (aoa_x - 320, aoa_ptr_y + 260)),
        color=COLOR_ALERT if aoa_frac >= 0.88 else COLOR_PRIMARY,
    )
    dl.v_gtext(4900, 10400, f"AOA {aoa_deg:+.1f}", color=COLOR_ALERT if aoa_frac >= 0.9 else COLOR_PRIMARY)
    dl.v_gtext(4900, 9200, f"G {g_load:+.2f}", color=COLOR_WARN if abs(g_load) > airframe.g_pos_max * 0.8 else COLOR_PRIMARY)

    # 7. Left Airspeed Tape (IAS kt + V_ne marker)
    ias_x = 3800
    dl.v_pline(((ias_x, 9800), (ias_x, 24800)), color=COLOR_PRIMARY)
    base_ias = int(ias_kt // 20) * 20
    for kt_mark in range(max(0, base_ias - 60), base_ias + 81, 20):
        ty = int(round(17300 + (kt_mark - ias_kt) * 95.0))
        if 10000 <= ty <= 24600:
            dl.v_pline(((ias_x - 450, ty), (ias_x, ty)), color=COLOR_PRIMARY)
            dl.v_gtext(ias_x - 650, ty, f"{kt_mark:03d}", color=COLOR_MUTED, align=2)
    # V_ne overspeed redline tick
    vne_y = int(round(17300 + (airframe.v_ne_kt - ias_kt) * 95.0))
    if 10000 <= vne_y <= 24600:
        dl.v_pline(((ias_x - 600, vne_y), (ias_x + 300, vne_y)), color=COLOR_ALERT)
    ias_col = COLOR_ALERT if ias_kt >= airframe.v_ne_kt - 5.0 else COLOR_ACCENT
    dl.v_pline(((600, 16600), (3600, 16600), (3600, 18000), (600, 18000), (600, 16600)), color=ias_col)
    dl.v_gtext(2100, 17300, f"{ias_kt:05.1f}KT", color=ias_col, align=1)
    dl.v_gtext(800, 25300, f"M {mach:.2f}", color=COLOR_CYAN)

    # 8. Right Altitude Tape (ALT ft + AGL m)
    alt_x = 28900
    dl.v_pline(((alt_x, 9800), (alt_x, 24800)), color=COLOR_PRIMARY)
    base_alt = int(alt_ft // 500) * 500
    for ft_mark in range(max(0, base_alt - 1500), base_alt + 2001, 500):
        ty = int(round(17300 + (ft_mark - alt_ft) * 4.5))
        if 10000 <= ty <= 24600:
            dl.v_pline(((alt_x, ty), (alt_x + 450, ty)), color=COLOR_PRIMARY)
            dl.v_gtext(alt_x + 650, ty, f"{ft_mark}", color=COLOR_MUTED, align=0)
    dl.v_pline(((29100, 16600), (32200, 16600), (32200, 18000), (29100, 18000), (29100, 16600)), color=COLOR_ACCENT)
    dl.v_gtext(30650, 17300, f"{int(round(alt_ft)):05d}FT", color=COLOR_ACCENT, align=1)
    dl.v_gtext(28800, 25300, f"AGL {int(round(alt_agl_m))}M", color=COLOR_CYAN)

    # 9. Top Heading Tape
    hdg_y = 29600
    dl.v_pline(((8800, hdg_y), (23967, hdg_y)), color=COLOR_PRIMARY)
    base_hdg = int(hdg_deg // 10) * 10
    for offset in range(-40, 50, 10):
        mark_hdg = (base_hdg + offset) % 360
        delta = ((mark_hdg - hdg_deg + 540.0) % 360.0) - 180.0
        tx = int(round(NDC_CENTER + delta * 175.0))
        if 9000 <= tx <= 23767:
            dl.v_pline(((tx, hdg_y), (tx, hdg_y + 420)), color=COLOR_PRIMARY)
            if mark_hdg % 30 == 0:
                lbl = {0: "N", 90: "E", 180: "S", 270: "W"}.get(mark_hdg, f"{mark_hdg // 10:02d}")
                dl.v_gtext(tx, hdg_y + 720, lbl, color=COLOR_PRIMARY, align=1)
    dl.v_pline(((NDC_CENTER - 320, hdg_y - 420), (NDC_CENTER, hdg_y), (NDC_CENTER + 320, hdg_y - 420)), color=COLOR_ACCENT)
    dl.v_gtext(NDC_CENTER, 31450, f"HDG {int(round(hdg_deg)) % 360:03d}", color=COLOR_ACCENT, align=1)

    # 10. VSI & Throttle v_bar indicators
    # VSI bar (far right, centered at y=17300, +-3000 fpm)
    vsi_frac = max(-1.0, min(1.0, vs_fpm / 3000.0))
    vsi_y1 = int(round(17300 + vsi_frac * 5500.0))
    vsi_col = COLOR_WARN if vs_fpm < -1200.0 else COLOR_CYAN
    dl.v_bar(32350, min(17300, vsi_y1), 32720, max(17300, vsi_y1), color=vsi_col)
    dl.v_gtext(32100, 8800, f"VS {int(round(vs_fpm)):+d}", color=vsi_col, align=2)

    # Throttle bar (bottom-left)
    thr_bot = 3200
    thr_top = 8600
    thr_h = int(round(thr_bot + max(0.0, min(1.0, thr_act)) * (thr_top - thr_bot)))
    dl.v_pline(((1000, thr_bot), (1900, thr_bot), (1900, thr_top), (1000, thr_top), (1000, thr_bot)), color=COLOR_MUTED)
    dl.v_bar(1080, thr_bot, 1820, max(thr_bot + 120, thr_h), color=COLOR_ACCENT)
    cmd_y = int(round(thr_bot + max(0.0, min(1.0, throttle_cmd)) * (thr_top - thr_bot)))
    dl.v_pline(((850, cmd_y), (2050, cmd_y)), color=COLOR_WARN)
    dl.v_gtext(1450, 2400, f"THR {int(round(thr_act * 100)):02d}%", color=COLOR_PRIMARY, align=1)

    # 11. ILS Localizer & Glide-Slope Deviation Scales
    loc_dots = float(telemetry["ils"]["loc_dots"])
    gs_dots = float(telemetry["ils"]["gs_dots"])
    loc_x = int(round(NDC_CENTER - loc_dots * 1200.0))
    dl.v_pline(((NDC_CENTER - 3000, 3900), (NDC_CENTER + 3000, 3900)), color=COLOR_MUTED)
    dl.v_pmarker(((loc_x, 3900),), marker_type=2, color=COLOR_CYAN)
    gs_y = int(round(17300 - gs_dots * 1400.0))
    dl.v_pline(((27600, 13800), (27600, 20800)), color=COLOR_MUTED)
    dl.v_pmarker(((27600, gs_y),), marker_type=2, color=COLOR_CYAN)

    # 12. Mode & Fault Annunciators (I5 cryptographic read-back source)
    mode_tag = (
        display_mode_override
        if display_mode_override is not None
        else format_mode_tag(active_mode, preempted, active_guards)
    )
    mode_color = COLOR_ALERT if preempted else (COLOR_WARN if active_guards else COLOR_PRIMARY)
    dl.v_gtext(800, 31700, f"{MODE_PREFIX}{mode_tag}", color=mode_color, scale=1, align=0)

    # Secondary telemetry & invariant status strip along bottom
    inv_str = " ".join(f"{k}:{'OK' if ok else 'FAIL'}" for k, ok in sorted(invariants_ok.items()))
    inv_color = COLOR_PRIMARY if all(invariants_ok.values()) else COLOR_ALERT
    dl.v_gtext(16384, 1100, f"{airframe.id} | {inv_str} | SIM ONLY", color=inv_color, scale=1, align=1)

    if faults.get("imu_bus_drop"):
        dl.v_gtext(16384, 27600, f"FAULT: IMU BUS STALE ({faults.get('bus_age_ticks', 0)}T)", color=COLOR_ALERT, align=1)
    elif active_guards:
        dl.v_gtext(16384, 27600, f"ENVELOPE GUARD: {','.join(active_guards)}", color=COLOR_WARN, align=1)

    ops = dl.finalize()
    vdi_sha384 = dl.sha384()
    readback_tag = extract_display_mode_tag(ops)
    return ops, vdi_sha384, readback_tag
