"""3D Monterey / Pacific Grove coastal runway and navigation world geometry.

Coordinate convention:
  - Origin (north=0.0, east=0.0, alt=0.0) sits at RWY 28 threshold center.
  - RWY 28 extends 2400 m along true heading 280 deg (width 45 m).
  - Positive North (+N), Positive East (+E), Positive Altitude (+alt, so NED z_d = -alt).

Geometry includes:
  - RWY 28/10 perimeter, threshold stripes, centerline dashes, aiming bars
  - 4 PAPI visual markers on the left side of RWY 28
  - 6 3D octagonal ILS glide-slope approach hoops along the 3-deg approach path
  - 3 VOR beacons (MRY, PGR, BIG) with 3D wireframe pylons and radial/DME helpers
  - Monterey Bay coastal shoreline, reference grid, and Santa Lucia ridge peaks
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

from kildall_core.vdi_ndc import (
    COLOR_ACCENT,
    COLOR_ALERT,
    COLOR_CYAN,
    COLOR_MUTED,
    COLOR_PRIMARY,
    COLOR_WARN,
    STYLE_DASH,
    STYLE_DOT,
    STYLE_SOLID,
)

RWY_HEADING_DEG = 280.0
RWY_HEADING_RAD = math.radians(RWY_HEADING_DEG)
RWY_LENGTH_M = 2400.0
RWY_WIDTH_M = 45.0
RWY_HALF_WIDTH_M = RWY_WIDTH_M * 0.5
ILS_GLIDESLOPE_DEG = 3.0
ILS_GLIDESLOPE_RAD = math.radians(ILS_GLIDESLOPE_DEG)
ILS_TCH_M = 15.0

# Unit vectors in (North, East) plane for RWY 28
RWY_DIR_N = math.cos(RWY_HEADING_RAD)
RWY_DIR_E = math.sin(RWY_HEADING_RAD)
RWY_RIGHT_N = -RWY_DIR_E
RWY_RIGHT_E = RWY_DIR_N


@dataclass(frozen=True)
class WorldSegment:
    """Single 3D line segment in (north_m, east_m, alt_m) world space."""

    n0: float
    e0: float
    alt0: float
    n1: float
    e1: float
    alt1: float
    color: int = COLOR_PRIMARY
    style: int = STYLE_SOLID
    layer: str = "world"


@dataclass(frozen=True)
class VorBeacon:
    """Navigation VOR/DME beacon in the Monterey coastal region."""

    ident: str
    name: str
    freq_mhz: float
    north_m: float
    east_m: float
    alt_m: float


@dataclass(frozen=True)
class RidgePeak:
    """Santa Lucia / Monterey coastal ridge peak for terrain visualization."""

    name: str
    north_m: float
    east_m: float
    alt_m: float
    radius_m: float


@dataclass(frozen=True)
class IlsHoop:
    """3D octagonal approach hoop positioned along the 3-degree RWY 28 ILS."""

    index: int
    dist_before_threshold_m: float
    north_m: float
    east_m: float
    alt_m: float
    radius_m: float


def rwy_to_ne(along_m: float, right_m: float) -> tuple[float, float]:
    """Convert runway-local (along RWY 28, right of centerline) to (north_m, east_m)."""
    return (
        along_m * RWY_DIR_N + right_m * RWY_RIGHT_N,
        along_m * RWY_DIR_E + right_m * RWY_RIGHT_E,
    )


def ne_to_rwy(north_m: float, east_m: float) -> tuple[float, float]:
    """Convert (north_m, east_m) to runway-local (along_m, right_m)."""
    along = north_m * RWY_DIR_N + east_m * RWY_DIR_E
    right = north_m * RWY_RIGHT_N + east_m * RWY_RIGHT_E
    return along, right


VOR_BEACONS: tuple[VorBeacon, ...] = (
    VorBeacon("MRY", "Monterey Regional", 114.0, 380.0, -1120.0, 12.0),
    VorBeacon("PGR", "Pacific Grove Point", 116.4, 2450.0, -5100.0, 28.0),
    VorBeacon("BIG", "Santa Lucia Ridge", 117.2, -5600.0, -2300.0, 490.0),
)

RIDGE_PEAKS: tuple[RidgePeak, ...] = (
    RidgePeak("Toro Peak", -3200.0, 2600.0, 420.0, 1400.0),
    RidgePeak("Carmel Ridge", -4400.0, -1400.0, 520.0, 1600.0),
    RidgePeak("Santa Lucia N", -6100.0, -3100.0, 740.0, 2100.0),
    RidgePeak("Gabilan Spur", -2800.0, 6200.0, 560.0, 1800.0),
    RidgePeak("Garland Crest", -5400.0, 1800.0, 640.0, 1900.0),
)

# 6 3D ILS glide-slope approach hoops ahead of RWY 28 threshold
ILS_HOOPS: tuple[IlsHoop, ...] = tuple(
    IlsHoop(
        index=idx + 1,
        dist_before_threshold_m=dist,
        north_m=rwy_to_ne(-dist, 0.0)[0],
        east_m=rwy_to_ne(-dist, 0.0)[1],
        alt_m=ILS_TCH_M + dist * math.tan(ILS_GLIDESLOPE_RAD),
        radius_m=42.0 + idx * 4.0,
    )
    for idx, dist in enumerate((600.0, 1200.0, 1800.0, 2400.0, 3000.0, 3600.0))
)

# 4 PAPI light unit positions on the left side of RWY 28 at s = 300 m
PAPI_POSITIONS: tuple[tuple[float, float, float], ...] = tuple(
    (rwy_to_ne(300.0, -32.0 - i * 8.0)[0], rwy_to_ne(300.0, -32.0 - i * 8.0)[1], 1.5)
    for i in range(4)
)
PAPI_THRESHOLDS_DEG: tuple[float, float, float, float] = (2.5, 2.83, 3.17, 3.5)


def terrain_elevation_m(north_m: float, east_m: float) -> float:
    """Return smooth non-negative terrain elevation; flat 0.0 m across airport and bay."""
    along, right = ne_to_rwy(north_m, east_m)
    if -400.0 <= along <= RWY_LENGTH_M + 400.0 and abs(right) <= 450.0:
        return 0.0
    elev = 0.0
    for peak in RIDGE_PEAKS:
        dn = north_m - peak.north_m
        de = east_m - peak.east_m
        r2 = dn * dn + de * de
        sigma2 = (peak.radius_m * 0.65) ** 2
        if r2 < (peak.radius_m * 2.2) ** 2:
            elev = max(elev, peak.alt_m * math.exp(-r2 / (2.0 * sigma2)))
    return elev


def compute_ils_guidance(north_m: float, east_m: float, alt_m: float) -> dict[str, Any]:
    """Compute RWY 28 ILS localizer, glide-slope deviations, and PAPI indications."""
    along, right = ne_to_rwy(north_m, east_m)
    # Distance to runway threshold (positive when on approach east of threshold)
    dist_to_thresh = -along
    eff_dist = max(dist_to_thresh, 50.0)

    # Localizer angle: positive right means aircraft is right of centerline -> fly left
    loc_deg = math.degrees(math.atan2(right, max(abs(dist_to_thresh) + 2400.0, 400.0)))
    loc_dots = max(-2.5, min(2.5, loc_deg / 1.0))

    # Glide-slope angle from aiming point (s = 300 m)
    dist_to_aim = max(300.0 - along, 50.0)
    gs_angle_deg = math.degrees(math.atan2(max(alt_m, 0.0), dist_to_aim))
    gs_err_deg = gs_angle_deg - ILS_GLIDESLOPE_DEG
    gs_dots = max(-2.5, min(2.5, gs_err_deg / 0.35))

    # PAPI: 'W' (white = above threshold), 'R' (red = below threshold)
    papi_lights = ["W" if gs_angle_deg >= thr else "R" for thr in PAPI_THRESHOLDS_DEG]

    on_runway_footprint = (0.0 <= along <= RWY_LENGTH_M) and (abs(right) <= RWY_HALF_WIDTH_M + 3.0)

    return {
        "along_m": round(along, 2),
        "cross_track_m": round(right, 2),
        "dist_to_threshold_m": round(dist_to_thresh, 2),
        "glideslope_deg": round(gs_angle_deg, 2),
        "loc_dots": round(loc_dots, 3),
        "gs_dots": round(gs_dots, 3),
        "papi": "".join(papi_lights),
        "on_runway_footprint": on_runway_footprint,
    }


def compute_vor_readings(north_m: float, east_m: float) -> list[dict[str, Any]]:
    """Compute magnetic/true bearings and DME nautical-mile distances to MRY/PGR/BIG."""
    readings: list[dict[str, Any]] = []
    for vor in VOR_BEACONS:
        dn = vor.north_m - north_m
        de = vor.east_m - east_m
        dist_m = math.hypot(dn, de)
        bearing_deg = (math.degrees(math.atan2(de, dn)) + 360.0) % 360.0
        readings.append(
            {
                "ident": vor.ident,
                "freq_mhz": vor.freq_mhz,
                "bearing_deg": round(bearing_deg, 1),
                "dme_nm": round(dist_m / 1852.0, 2),
            }
        )
    return readings


def _build_static_world_segments() -> tuple[WorldSegment, ...]:
    segs: list[WorldSegment] = []

    def add_rwy_seg(a0: float, r0: float, a1: float, r1: float, color: int, style: int = STYLE_SOLID, layer: str = "runway") -> None:
        n0, e0 = rwy_to_ne(a0, r0)
        n1, e1 = rwy_to_ne(a1, r1)
        segs.append(WorldSegment(n0, e0, 0.0, n1, e1, 0.0, color=color, style=style, layer=layer))

    # 1. Runway 28/10 perimeter (2400 m x 45 m)
    hw = RWY_HALF_WIDTH_M
    add_rwy_seg(0.0, -hw, RWY_LENGTH_M, -hw, COLOR_PRIMARY)
    add_rwy_seg(0.0, hw, RWY_LENGTH_M, hw, COLOR_PRIMARY)
    add_rwy_seg(0.0, -hw, 0.0, hw, COLOR_ACCENT)
    add_rwy_seg(RWY_LENGTH_M, -hw, RWY_LENGTH_M, hw, COLOR_ACCENT)

    # 2. Threshold stripes ("piano keys") at both RWY 28 and RWY 10 ends
    for lateral in (-16.0, -10.0, -4.0, 4.0, 10.0, 16.0):
        add_rwy_seg(18.0, lateral, 60.0, lateral, COLOR_PRIMARY, layer="threshold")
        add_rwy_seg(RWY_LENGTH_M - 60.0, lateral, RWY_LENGTH_M - 18.0, lateral, COLOR_PRIMARY, layer="threshold")

    # Aiming point bars at 300 m and 2100 m
    for aim_s in (300.0, 2100.0):
        add_rwy_seg(aim_s - 25.0, -13.0, aim_s + 25.0, -13.0, COLOR_ACCENT, layer="threshold")
        add_rwy_seg(aim_s - 25.0, 13.0, aim_s + 25.0, 13.0, COLOR_ACCENT, layer="threshold")

    # 3. Centerline dashes (28 dashes spaced cleanly down 2400 m runway)
    s = 90.0
    while s < RWY_LENGTH_M - 110.0:
        add_rwy_seg(s, 0.0, min(s + 36.0, RWY_LENGTH_M - 90.0), 0.0, COLOR_ACCENT, layer="centerline")
        s += 80.0

    # 4. 6 3D octagonal ILS glide-slope approach hoops
    for hoop in ILS_HOOPS:
        pts: list[tuple[float, float, float]] = []
        for k in range(8):
            ang = (2.0 * math.pi * k) / 8.0
            lat = hoop.radius_m * math.cos(ang)
            vert = hoop.radius_m * math.sin(ang)
            pn, pe = rwy_to_ne(-hoop.dist_before_threshold_m, lat)
            pts.append((pn, pe, hoop.alt_m + vert))
        for k in range(8):
            p0 = pts[k]
            p1 = pts[(k + 1) % 8]
            segs.append(
                WorldSegment(
                    p0[0], p0[1], p0[2],
                    p1[0], p1[1], p1[2],
                    color=COLOR_CYAN,
                    style=STYLE_SOLID,
                    layer="ils_hoop",
                )
            )

    # 5. 3 VOR beacons (MRY, PGR, BIG) as 3D wireframe pyramids + mast
    for vor in VOR_BEACONS:
        base_r = 65.0
        mast_h = 95.0
        corners = [
            (vor.north_m + base_r, vor.east_m, vor.alt_m),
            (vor.north_m, vor.east_m + base_r, vor.alt_m),
            (vor.north_m - base_r, vor.east_m, vor.alt_m),
            (vor.north_m, vor.east_m - base_r, vor.alt_m),
        ]
        apex = (vor.north_m, vor.east_m, vor.alt_m + mast_h)
        for i in range(4):
            c0 = corners[i]
            c1 = corners[(i + 1) % 4]
            segs.append(WorldSegment(c0[0], c0[1], c0[2], c1[0], c1[1], c1[2], color=COLOR_WARN, layer="vor"))
            segs.append(WorldSegment(c0[0], c0[1], c0[2], apex[0], apex[1], apex[2], color=COLOR_WARN, layer="vor"))

    # 6. Monterey Bay coastline polyline & coastal grid
    coast_pts: tuple[tuple[float, float], ...] = (
        (-4500.0, -6800.0),
        (-1800.0, -5900.0),
        (900.0, -5600.0),
        (2600.0, -5200.0),
        (2900.0, -3400.0),
        (2200.0, -1600.0),
        (3100.0, 900.0),
        (5200.0, 3200.0),
        (7800.0, 4800.0),
    )
    for i in range(len(coast_pts) - 1):
        p0, p1 = coast_pts[i], coast_pts[i + 1]
        segs.append(WorldSegment(p0[0], p0[1], 0.0, p1[0], p1[1], 0.0, color=COLOR_CYAN, style=STYLE_SOLID, layer="coast"))

    # Sparse coastal reference grid over Monterey Bay (north/east 2000 m spacing)
    for n_line in (-4000.0, -2000.0, 2000.0, 4000.0, 6000.0):
        segs.append(WorldSegment(n_line, -6000.0, 0.0, n_line, 6000.0, 0.0, color=COLOR_MUTED, style=STYLE_DOT, layer="grid"))
    for e_line in (-6000.0, -4000.0, -2000.0, 2000.0, 4000.0, 6000.0):
        segs.append(WorldSegment(-4000.0, e_line, 0.0, 6000.0, e_line, 0.0, color=COLOR_MUTED, style=STYLE_DOT, layer="grid"))

    # 7. Santa Lucia mountain ridge peaks (wireframe ridge pyramids + connecting spine)
    for peak in RIDGE_PEAKS:
        r = peak.radius_m * 0.65
        base = [
            (peak.north_m + r, peak.east_m, 0.0),
            (peak.north_m, peak.east_m + r, 0.0),
            (peak.north_m - r, peak.east_m, 0.0),
            (peak.north_m, peak.east_m - r, 0.0),
        ]
        top = (peak.north_m, peak.east_m, peak.alt_m)
        for i in range(4):
            b0 = base[i]
            b1 = base[(i + 1) % 4]
            segs.append(WorldSegment(b0[0], b0[1], b0[2], b1[0], b1[1], b1[2], color=COLOR_MUTED, style=STYLE_DASH, layer="ridge"))
            segs.append(WorldSegment(b0[0], b0[1], b0[2], top[0], top[1], top[2], color=COLOR_MUTED, style=STYLE_SOLID, layer="ridge"))

    # Ridge spine linking peaks
    for i in range(len(RIDGE_PEAKS) - 1):
        p0, p1 = RIDGE_PEAKS[i], RIDGE_PEAKS[i + 1]
        segs.append(WorldSegment(p0.north_m, p0.east_m, p0.alt_m, p1.north_m, p1.east_m, p1.alt_m, color=COLOR_MUTED, layer="ridge"))

    return tuple(segs)


STATIC_WORLD_SEGMENTS: tuple[WorldSegment, ...] = _build_static_world_segments()


def build_papi_segments(gs_angle_deg: float) -> list[WorldSegment]:
    """Generate dynamic PAPI marker segments colored by current glide-slope angle."""
    out: list[WorldSegment] = []
    for (pn, pe, palt), thr in zip(PAPI_POSITIONS, PAPI_THRESHOLDS_DEG):
        color = COLOR_PRIMARY if gs_angle_deg >= thr else COLOR_ALERT
        # Compact 5 m cross marker per PAPI unit
        out.append(WorldSegment(pn - 2.5, pe, palt, pn + 2.5, pe, palt, color=color, layer="papi"))
        out.append(WorldSegment(pn, pe - 2.5, palt, pn, pe + 2.5, palt, color=color, layer="papi"))
    return out


def world_summary() -> dict[str, Any]:
    """Return metadata summarizing the Monterey 3D world geometry."""
    return {
        "region": "Monterey / Pacific Grove Coastal Airspace",
        "runway": "RWY 28/10",
        "runway_length_m": RWY_LENGTH_M,
        "runway_width_m": RWY_WIDTH_M,
        "runway_heading_deg": RWY_HEADING_DEG,
        "ils_hoops": len(ILS_HOOPS),
        "papi_units": len(PAPI_POSITIONS),
        "vor_beacons": [v.ident for v in VOR_BEACONS],
        "ridge_peaks": [p.name for p in RIDGE_PEAKS],
        "static_segments": len(STATIC_WORLD_SEGMENTS),
    }
