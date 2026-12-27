"""Deterministic monochrome Halbwachs-style 15-bit integer VDI plot compiler & SVG exporter.

Visual design adheres to Halbwachs (1993) technical book diagram discipline:
  - Strict monochrome palette: #111111 ink on #FFFFFF paper, 1.0pt lines
  - Zero gradients, zero drop shadows, zero <ellipse> tags
  - Integer Normalized Device Coordinates (0..32767 NDC, bottom-left origin)
  - Supports deterministic "bar" and "line" scientific plots from B-tree records
"""

from __future__ import annotations

import copy
import math
from typing import Any, Sequence
from xml.sax.saxutils import escape as xml_escape

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.fdr_btree import AccessManagerBTree
from kildall_core.vdi_ndc import (
    COLOR_ACCENT,
    COLOR_BG,
    COLOR_INK,
    COLOR_MUTED,
    COLOR_PRIMARY,
    GDP_ARC,
    GDP_BAR,
    GDP_CIRCLE,
    NDC_MAX,
    OP_V_CLRWK,
    OP_V_FILLAREA,
    OP_V_GDP,
    OP_V_GTEXT,
    OP_V_PLINE,
    OP_V_PMARKER,
    OP_VS_CLIP,
    STYLE_DASH,
    STYLE_DOT,
    STYLE_SOLID,
    VdiDisplayList,
    clamp_ndc,
)

from .format import (
    FORMAT_VERSION,
    PlotRecipe,
    ProofReceipts,
    VdiProofBundle,
    build_data_btree,
    canonical_json_bytes,
    compute_bundle_hash,
    hash_btree_data,
    sha384_hex,
)

# Symmetric integer NDC layout frame (bottom-left origin, 0..32767)
PLOT_X0 = 5200
PLOT_X1 = 30400
PLOT_Y0 = 5600
PLOT_Y1 = 27200
PLOT_W = PLOT_X1 - PLOT_X0
PLOT_H = PLOT_Y1 - PLOT_Y0

# Halbwachs monochrome palette map (pure #111111 ink on #FFFFFF, grayscale hairlines)
_MONOCHROME_STROKE: dict[int, str] = {
    COLOR_BG: "#FFFFFF",
    COLOR_PRIMARY: "#111111",
    COLOR_ACCENT: "#111111",
    COLOR_MUTED: "#B8B8B8",
    COLOR_INK: "#111111",
}

_MONOCHROME_FILL: dict[int, str] = {
    COLOR_BG: "#FFFFFF",
    COLOR_PRIMARY: "#111111",
    COLOR_ACCENT: "#E6E6E6",
    COLOR_MUTED: "#F2F2F2",
    COLOR_INK: "#D8D8D8",
}


def _fmt_num(val: float) -> str:
    if abs(val) < 1e-12:
        return "0"
    if abs(val - round(val)) < 1e-9 and abs(val) < 1e7:
        return str(int(round(val)))
    text = f"{val:.3f}".rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def _extract_y_bounds(values: Sequence[float], recipe: PlotRecipe) -> tuple[float, float]:
    vmin = min(values)
    vmax = max(values)
    if recipe.y_min is not None:
        y_lo = float(recipe.y_min)
    elif recipe.plot_type == "bar":
        y_lo = min(0.0, vmin)
    else:
        span = vmax - vmin
        y_lo = vmin - (0.10 * span if span > 0.0 else 1.0)
        if vmin >= 0.0 and y_lo < 0.0:
            y_lo = 0.0

    if recipe.y_max is not None:
        y_hi = float(recipe.y_max)
    else:
        span = vmax - y_lo
        if span <= 0.0:
            y_hi = y_lo + 1.0
        elif recipe.plot_type == "bar":
            y_hi = y_lo + span * 1.15
        else:
            y_hi = vmax + 0.12 * (vmax - vmin if vmax > vmin else 1.0)

    if y_hi <= y_lo:
        y_hi = y_lo + 1.0
    return y_lo, y_hi


def _map_y_ndc(val: float, y_lo: float, y_hi: float) -> int:
    frac = (val - y_lo) / (y_hi - y_lo)
    return clamp_ndc(PLOT_Y0 + round(frac * PLOT_H))


def compile_plot_vdi(
    records: Sequence[dict[str, Any]] | Sequence[tuple[Any, dict[str, Any]]],
    recipe: PlotRecipe,
) -> tuple[VdiDisplayList, AccessManagerBTree[Any, dict[str, Any]]]:
    """Compile tabular records + PlotRecipe into a 15-bit integer VdiDisplayList."""
    btree = build_data_btree(
        records,
        key_field=recipe.key_field,
        min_degree=recipe.min_degree,
    )
    ordered_items = btree.items()
    if not ordered_items:
        raise ValueError("cannot compile plot with zero records")

    rows = [row for _, row in ordered_items]
    y_vals: list[float] = []
    x_raw: list[Any] = []
    for idx, row in enumerate(rows):
        if recipe.x_field not in row or recipe.y_field not in row:
            raise KeyError(
                f"row {idx} missing required fields {recipe.x_field!r} or {recipe.y_field!r}"
            )
        y_num = float(row[recipe.y_field])
        if not math.isfinite(y_num):
            raise ValueError(f"non-finite y value at row {idx}: {y_num!r}")
        y_vals.append(y_num)
        x_raw.append(row[recipe.x_field])

    y_lo, y_hi = _extract_y_bounds(y_vals, recipe)

    dl = VdiDisplayList(device_id=recipe.device_id, clear=True)

    # Outer symmetric border & axis box (Halbwachs monochrome box frame)
    dl.v_pline(
        [
            (PLOT_X0, PLOT_Y0),
            (PLOT_X1, PLOT_Y0),
            (PLOT_X1, PLOT_Y1),
            (PLOT_X0, PLOT_Y1),
            (PLOT_X0, PLOT_Y0),
        ],
        color=COLOR_INK,
        style=STYLE_SOLID,
    )

    # Title, optional series label, and axis labels
    dl.v_gtext(16384, 30600, recipe.title, color=COLOR_INK, scale=2, align=1)
    if recipe.series_label:
        dl.v_gtext(16384, 28900, recipe.series_label, color=COLOR_PRIMARY, scale=1, align=1)
    dl.v_gtext((PLOT_X0 + PLOT_X1) // 2, 1600, recipe.x_label, color=COLOR_INK, scale=1, align=1)
    dl.v_gtext(PLOT_X0, PLOT_Y1 + 1100, recipe.y_label, color=COLOR_INK, scale=1, align=0)

    # Y-axis ticks, labels, and optional subtle dotted gridlines
    tick_count = recipe.y_ticks
    for t_idx in range(tick_count):
        frac = t_idx / float(tick_count - 1)
        y_val = y_lo + frac * (y_hi - y_lo)
        ty = clamp_ndc(PLOT_Y0 + round(frac * PLOT_H))
        dl.v_pline([(PLOT_X0 - 380, ty), (PLOT_X0, ty)], color=COLOR_INK, style=STYLE_SOLID)
        if recipe.show_grid and 0 < t_idx < tick_count - 1:
            dl.v_pline([(PLOT_X0, ty), (PLOT_X1, ty)], color=COLOR_MUTED, style=STYLE_DOT)
        dl.v_gtext(PLOT_X0 - 560, ty - 220, _fmt_num(y_val), color=COLOR_INK, scale=1, align=2)

    n = len(rows)
    dl.vs_clip(True, PLOT_X0, PLOT_Y0, PLOT_X1, PLOT_Y1)

    if recipe.plot_type == "bar":
        baseline_val = 0.0 if (y_lo <= 0.0 <= y_hi) else y_lo
        baseline_y = _map_y_ndc(baseline_val, y_lo, y_hi)
        if y_lo < 0.0 < y_hi:
            dl.v_pline([(PLOT_X0, baseline_y), (PLOT_X1, baseline_y)], color=COLOR_INK, style=STYLE_DASH)

        slot_w = PLOT_W // n
        bar_w = max(400, int(slot_w * 0.56))
        for idx, (xv, yv) in enumerate(zip(x_raw, y_vals)):
            cx = PLOT_X0 + (slot_w * idx) + (slot_w // 2)
            bx0 = clamp_ndc(cx - (bar_w // 2))
            bx1 = clamp_ndc(cx + (bar_w // 2))
            by = _map_y_ndc(yv, y_lo, y_hi)
            y_bot, y_top = (baseline_y, by) if by >= baseline_y else (by, baseline_y)
            # Filled monochrome bar (V_GDP BAR) + crisp #111111 polyline outline
            dl.v_bar(bx0, y_bot, bx1, y_top, color=COLOR_ACCENT, style=STYLE_SOLID)
            dl.v_pline(
                [(bx0, y_bot), (bx0, y_top), (bx1, y_top), (bx1, y_bot), (bx0, y_bot)],
                color=COLOR_INK,
                style=STYLE_SOLID,
            )

        dl.vs_clip(False)
        for idx, (xv, yv) in enumerate(zip(x_raw, y_vals)):
            cx = PLOT_X0 + (slot_w * idx) + (slot_w // 2)
            by = _map_y_ndc(yv, y_lo, y_hi)
            dl.v_pline([(cx, PLOT_Y0), (cx, PLOT_Y0 - 340)], color=COLOR_INK, style=STYLE_SOLID)
            dl.v_gtext(cx, PLOT_Y0 - 1400, str(xv), color=COLOR_INK, scale=1, align=1)
            if recipe.show_values:
                label_y = min(PLOT_Y1 - 450, by + 550)
                dl.v_gtext(cx, label_y, _fmt_num(yv), color=COLOR_INK, scale=1, align=1)
    else:
        # "line" plot
        x_is_numeric = all(
            isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))
            for v in x_raw
        )
        pad_x = 1200
        inner_x0 = PLOT_X0 + pad_x
        inner_x1 = PLOT_X1 - pad_x
        inner_w = inner_x1 - inner_x0

        xs_ndc: list[int] = []
        if x_is_numeric and n > 1:
            x_nums = [float(v) for v in x_raw]
            x_lo = min(x_nums)
            x_hi = max(x_nums)
            if x_hi > x_lo:
                for xn in x_nums:
                    xs_ndc.append(clamp_ndc(inner_x0 + round(((xn - x_lo) / (x_hi - x_lo)) * inner_w)))
            else:
                for idx in range(n):
                    xs_ndc.append(clamp_ndc(inner_x0 + round((idx / float(n - 1)) * inner_w)))
        elif n == 1:
            xs_ndc.append((PLOT_X0 + PLOT_X1) // 2)
        else:
            for idx in range(n):
                xs_ndc.append(clamp_ndc(inner_x0 + round((idx / float(n - 1)) * inner_w)))

        pts = [(px, _map_y_ndc(yv, y_lo, y_hi)) for px, yv in zip(xs_ndc, y_vals)]
        if len(pts) >= 2:
            dl.v_pline(pts, color=COLOR_INK, style=STYLE_SOLID)
        dl.v_pmarker(pts, marker_type=2, color=COLOR_INK)
        dl.vs_clip(False)

        # X ticks & labels (stride automatically if dense so labels stay legible)
        label_stride = max(1, (n + 7) // 8)
        for idx, (px, py) in enumerate(pts):
            if idx % label_stride == 0 or idx == n - 1:
                dl.v_pline([(px, PLOT_Y0), (px, PLOT_Y0 - 340)], color=COLOR_INK, style=STYLE_SOLID)
                label = _fmt_num(float(x_raw[idx])) if x_is_numeric else str(x_raw[idx])
                dl.v_gtext(px, PLOT_Y0 - 1400, label, color=COLOR_INK, scale=1, align=1)
                if recipe.show_values and n <= 12:
                    label_y = min(PLOT_Y1 - 450, py + 650)
                    dl.v_gtext(px, label_y, _fmt_num(y_vals[idx]), color=COLOR_INK, scale=1, align=1)

    dl.v_updwk()
    return dl, btree


def build_vdi_proof(
    records: Sequence[dict[str, Any]] | Sequence[tuple[Any, dict[str, Any]]],
    recipe: PlotRecipe,
    metadata: dict[str, Any] | None = None,
) -> VdiProofBundle:
    """Compile records and recipe into a sealed SHA-384 .vdi-proof container."""
    dl, btree = compile_plot_vdi(records, recipe)
    ops = dl.finalize()
    ordered_records = tuple({"key": k, "row": copy.deepcopy(v)} for k, v in btree.items())

    data_hash = hash_btree_data(btree)
    recipe_hash = recipe.sha384()
    vdi_hash = sha384_hex(canonical_json_bytes(ops))
    bundle_hash = compute_bundle_hash(
        format_version=FORMAT_VERSION,
        data_hash=data_hash,
        recipe_hash=recipe_hash,
        vdi_hash=vdi_hash,
        record_count=len(ordered_records),
        op_count=len(ops),
    )

    first_pair = btree.frskey()
    last_pair = btree.laskey()
    btree_meta = {
        "min_degree": btree.t,
        "nokeys": btree.nokeys(),
        "first_key": first_pair[0] if first_pair is not None else None,
        "last_key": last_pair[0] if last_pair is not None else None,
    }
    meta = {
        "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
    }
    if metadata:
        meta.update(copy.deepcopy(metadata))

    return VdiProofBundle(
        format_version=FORMAT_VERSION,
        records=ordered_records,
        btree_meta=btree_meta,
        recipe=recipe,
        vdi_ops=tuple(ops),
        receipts=ProofReceipts(
            data_hash=data_hash,
            recipe_hash=recipe_hash,
            vdi_hash=vdi_hash,
            bundle_hash=bundle_hash,
        ),
        metadata=meta,
    )


def render_vdi_to_svg(
    source: VdiProofBundle | Sequence[dict[str, Any]],
    width: int = 800,
    height: int = 520,
    title: str = "GEM-Proof VDI Scientific Figure",
) -> str:
    """Render a 15-bit integer VDI display list into clean-room Halbwachs monochrome SVG.

    Strict invariants:
      - #111111 ink on #FFFFFF background, 1.0pt lines, zero gradients/shadows
      - ZERO <ellipse> tags anywhere in the output
      - ZERO U+2014 em dashes
    """
    ops = source.vdi_ops if isinstance(source, VdiProofBundle) else list(source)
    fig_title = source.recipe.title if isinstance(source, VdiProofBundle) else title
    safe_title = xml_escape(str(fig_title).replace("\u2014", "-"))

    def sx(nx: int) -> float:
        return round((float(nx) / float(NDC_MAX)) * float(width), 2)

    def sy(ny: int) -> float:
        return round(float(height) - (float(ny) / float(NDC_MAX)) * float(height), 2)

    def dash_attr(style: int) -> str:
        if style == STYLE_DASH:
            return ' stroke-dasharray="6,4"'
        if style == STYLE_DOT:
            return ' stroke-dasharray="2,4"'
        return ""

    lines: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-label="{safe_title}">',
        f"  <title>{safe_title}</title>",
        f'  <rect x="0" y="0" width="{width}" height="{height}" fill="#FFFFFF"/>',
    ]

    for raw in ops:
        op = int(raw["op"])
        sub = int(raw.get("sub", 0))
        color = int(raw.get("c", COLOR_INK))
        style = int(raw.get("st", STYLE_SOLID))
        pts = raw.get("pts", [])
        intin = raw.get("in", [])
        text = str(raw.get("txt", "")).replace("\u2014", "-")

        stroke = _MONOCHROME_STROKE.get(color, "#111111")
        fill = _MONOCHROME_FILL.get(color, "#E6E6E6")

        if op == OP_V_CLRWK:
            continue
        elif op == OP_VS_CLIP:
            continue
        elif op == OP_V_PLINE and len(pts) >= 4:
            if len(pts) == 4:
                x1, y1, x2, y2 = sx(pts[0]), sy(pts[1]), sx(pts[2]), sy(pts[3])
                sw = "0.8" if color == COLOR_MUTED else "1.0"
                lines.append(
                    f'  <line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
                    f'stroke="{stroke}" stroke-width="{sw}"{dash_attr(style)}/>'
                )
            else:
                coord_str = " ".join(
                    f"{sx(pts[i])},{sy(pts[i + 1])}" for i in range(0, len(pts), 2)
                )
                sw = "0.8" if color == COLOR_MUTED else "1.1"
                lines.append(
                    f'  <polyline points="{coord_str}" fill="none" '
                    f'stroke="{stroke}" stroke-width="{sw}" '
                    f'stroke-linejoin="miter"{dash_attr(style)}/>'
                )
        elif op == OP_V_FILLAREA and len(pts) >= 6:
            coord_str = " ".join(
                f"{sx(pts[i])},{sy(pts[i + 1])}" for i in range(0, len(pts), 2)
            )
            lines.append(
                f'  <polygon points="{coord_str}" fill="{fill}" '
                f'stroke="{stroke}" stroke-width="1.0"/>'
            )
        elif op == OP_V_GDP and sub == GDP_BAR and len(pts) == 4:
            x0, y0, x1, y1 = sx(pts[0]), sy(pts[1]), sx(pts[2]), sy(pts[3])
            rx = min(x0, x1)
            ry = min(y0, y1)
            rw = round(abs(x1 - x0), 2)
            rh = round(abs(y1 - y0), 2)
            lines.append(
                f'  <rect x="{rx}" y="{ry}" width="{rw}" height="{rh}" '
                f'fill="{fill}" stroke="{stroke}" stroke-width="1.0"/>'
            )
        elif op == OP_V_GDP and sub == GDP_CIRCLE and len(pts) == 2 and len(intin) >= 1:
            cx, cy = sx(pts[0]), sy(pts[1])
            r_px = round((float(intin[0]) / float(NDC_MAX)) * float(min(width, height)), 2)
            lines.append(
                f'  <circle cx="{cx}" cy="{cy}" r="{r_px}" fill="none" '
                f'stroke="{stroke}" stroke-width="1.0"/>'
            )
        elif op == OP_V_GDP and sub == GDP_ARC and len(pts) == 2 and len(intin) >= 3:
            # Render arc cleanly via SVG <path> (never <ellipse>)
            cx, cy = sx(pts[0]), sy(pts[1])
            r_px = round((float(intin[0]) / float(NDC_MAX)) * float(min(width, height)), 2)
            a0 = math.radians(intin[1] / 10.0)
            a1 = math.radians(intin[2] / 10.0)
            x_start = round(cx + r_px * math.cos(a0), 2)
            y_start = round(cy - r_px * math.sin(a0), 2)
            x_end = round(cx + r_px * math.cos(a1), 2)
            y_end = round(cy - r_px * math.sin(a1), 2)
            large_arc = 1 if abs(intin[2] - intin[1]) > 1800 else 0
            lines.append(
                f'  <path d="M {x_start} {y_start} A {r_px} {r_px} 0 {large_arc} 0 {x_end} {y_end}" '
                f'fill="none" stroke="{stroke}" stroke-width="1.0"/>'
            )
        elif op == OP_V_PMARKER and len(pts) >= 2:
            # Crisp monochrome square markers (Halbwachs book style, zero <ellipse>)
            half = 3.0
            for i in range(0, len(pts), 2):
                mx, my = sx(pts[i]), sy(pts[i + 1])
                lines.append(
                    f'  <rect x="{round(mx - half, 2)}" y="{round(my - half, 2)}" '
                    f'width="{half * 2}" height="{half * 2}" '
                    f'fill="#FFFFFF" stroke="{stroke}" stroke-width="1.1"/>'
                )
        elif op == OP_V_GTEXT and len(pts) == 2:
            tx, ty = sx(pts[0]), sy(pts[1])
            scale = int(intin[0]) if len(intin) >= 1 else 1
            align = int(intin[1]) if len(intin) >= 2 else 0
            anchor = "start" if align == 0 else ("middle" if align == 1 else "end")
            if scale >= 2:
                font_family = "Georgia, 'Times New Roman', serif"
                font_size = 16
                font_weight = "700"
            else:
                font_family = "'DejaVu Sans Mono', ui-monospace, monospace"
                font_size = 11
                font_weight = "400"
            escaped = xml_escape(text)
            lines.append(
                f'  <text x="{tx}" y="{ty}" text-anchor="{anchor}" '
                f'font-family="{font_family}" font-size="{font_size}" '
                f'font-weight="{font_weight}" fill="#111111">{escaped}</text>'
            )

    lines.append("</svg>")
    return "\n".join(lines)


def build_sample_bar_proof() -> VdiProofBundle:
    """Build a canonical verified bar-chart .vdi-proof bundle for demos and UI."""
    records = [
        {"pillar": "GEM-Zero", "score": 100.0},
        {"pillar": "DRI-Bench", "score": 96.4},
        {"pillar": "SyncGEM", "score": 99.1},
        {"pillar": "HexNet", "score": 100.0},
        {"pillar": "GEM-Proof", "score": 100.0},
    ]
    recipe = PlotRecipe(
        plot_type="bar",
        title="Five-Pillar Verification Pass Rate (%)",
        x_label="Pillar Module",
        y_label="Verified Rate (%)",
        x_field="pillar",
        y_field="score",
        y_min=0.0,
        y_max=110.0,
        figure_id="fig-kildall-bar-01",
    )
    return build_vdi_proof(records, recipe)


def build_sample_line_proof() -> VdiProofBundle:
    """Build a canonical verified line-chart .vdi-proof bundle for demos and UI."""
    records = [
        {"tick": 1, "dk": 0.002},
        {"tick": 2, "dk": 0.003},
        {"tick": 3, "dk": 0.241},
        {"tick": 4, "dk": 0.002},
        {"tick": 5, "dk": 0.001},
    ]
    recipe = PlotRecipe(
        plot_type="line",
        title="Theorem 15 Kloster-Jensen Disagreement D_K Over Ticks",
        x_label="Synchronous Tick",
        y_label="D_K (Shannon nats)",
        x_field="tick",
        y_field="dk",
        y_min=0.0,
        y_max=0.30,
        figure_id="fig-kildall-line-01",
    )
    return build_vdi_proof(records, recipe)
