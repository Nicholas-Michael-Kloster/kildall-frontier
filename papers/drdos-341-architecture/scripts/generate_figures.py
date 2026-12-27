#!/usr/bin/env python3
"""Generate four monochrome Halbwachs (1993) book-style vector figures for the DR-DOS 3.41 monograph.

Style contract (halbwachs-mode):
  - Pure monochrome: #111111 ink on #FFFFFF canvas, 0.9-1.1pt strokes, zero gradients/shadows
  - Typography: DejaVu Serif for titles, node IDs, and (a)/(b) sublabels; DejaVu Sans Mono for signals
  - Zero overlapping labels, zero clipped text, zero exclamation marks in prose labels
"""

from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyArrowPatch, FancyBboxPatch, Rectangle

FIG_DIR = Path(__file__).resolve().parents[1] / "paper" / "figures"

INK = "#111111"
BG = "#FFFFFF"
LIGHT_FILL = "#F5F5F5"
LW = 1.0

plt.rcParams.update({
    "figure.facecolor": BG,
    "axes.facecolor": BG,
    "savefig.facecolor": BG,
    "font.family": "serif",
    "font.serif": ["DejaVu Serif"],
    "mathtext.fontset": "dejavuserif",
    "axes.edgecolor": INK,
    "axes.linewidth": LW,
})


def save_fig(fig: plt.Figure, stem: str) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG_DIR / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.10)
    fig.savefig(FIG_DIR / f"{stem}.png", dpi=300, bbox_inches="tight", pad_inches=0.10)
    plt.close(fig)


def draw_box(ax: plt.Axes, x: float, y: float, w: float, h: float, title: str, sub: str = "",
             dashed: bool = False, rounded: bool = False, fill: str = BG,
             title_fs: float = 8.8, sub_fs: float = 6.9) -> None:
    ls = "--" if dashed else "-"
    if rounded:
        patch = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.06",
                               facecolor=fill, edgecolor=INK, linewidth=LW, linestyle=ls)
    else:
        patch = Rectangle((x, y), w, h, facecolor=fill, edgecolor=INK, linewidth=LW, linestyle=ls)
    ax.add_patch(patch)
    if sub:
        ax.text(x + w / 2, y + h * 0.65, title, ha="center", va="center", fontsize=title_fs, fontweight="bold", color=INK)
        ax.text(x + w / 2, y + h * 0.30, sub, ha="center", va="center", fontsize=sub_fs, family="monospace", color=INK)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=title_fs, fontweight="bold", color=INK)


def draw_arrow(ax: plt.Axes, p0: tuple[float, float], p1: tuple[float, float],
               label: str = "", rad: float = 0.0, lshift: tuple[float, float] = (0.0, 0.08),
               label_fs: float = 7.2) -> None:
    arr = FancyArrowPatch(
        p0, p1,
        arrowstyle="-|>,head_length=5,head_width=2.8",
        connectionstyle=f"arc3,rad={rad}",
        color=INK,
        linewidth=LW,
        shrinkA=0,
        shrinkB=0,
    )
    ax.add_patch(arr)
    if label:
        mx = 0.5 * (p0[0] + p1[0]) + lshift[0]
        my = 0.5 * (p0[1] + p1[1]) + lshift[1]
        ax.text(mx, my, label, ha="center", va="center", fontsize=label_fs, family="monospace", color=INK,
                bbox=dict(boxstyle="square,pad=0.10", facecolor=BG, edgecolor="none"))


def fig1_bilateral_architecture() -> None:
    fig, ax = plt.subplots(figsize=(9.2, 4.0))
    ax.set_xlim(0, 12.0)
    ax.set_ylim(0, 4.8)
    ax.axis("off")

    ax.text(6.0, 4.56, "Bilateral Layered Architecture of DR-DOS 3.41", ha="center", va="center",
            fontsize=11.0, fontweight="bold", color=INK)

    # Left hardware/firmware track
    draw_box(ax, 0.20, 2.75, 2.95, 1.20, "EMM386 / EMMXMA", "INT 67h | V86 / Real")
    draw_box(ax, 0.20, 0.85, 2.95, 1.20, "DRBIOS & ROMINIT", "BDOSLDR | CONFIG.BIO")

    # Center dual-kernel wrapper (dashed Halbwachs boundary)
    ax.add_patch(Rectangle((4.25, 0.65), 3.50, 3.55, facecolor=BG, edgecolor=INK, linewidth=LW, linestyle="--"))
    ax.text(6.0, 4.00, "DRBDOS Dual-Kernel Core", ha="center", va="center", fontsize=9.0, style="italic", color=INK)
    draw_box(ax, 4.50, 2.55, 3.00, 1.15, "PCMODE Layer", "INT 21h/2Fh | DSEG@31h", fill=LIGHT_FILL)
    draw_box(ax, 4.50, 0.85, 3.00, 1.15, "FDOS / BDOS Core", "BDOS #113 | DEBLOCK | DRNET", fill=LIGHT_FILL)

    # Right userland track
    draw_box(ax, 8.85, 2.75, 2.95, 1.20, "COMMAND.COM", "COM.C | BATCH | DOSIF")
    draw_box(ax, 8.85, 0.85, 2.95, 1.20, "APPSLIB & Utilities", "PASSWORD | FDISK | XDIR")

    # Symmetric arrows with ample whitespace for labels
    draw_arrow(ax, (3.15, 3.35), (4.50, 3.18), "EMS_MAP?", lshift=(-0.05, 0.22))
    draw_arrow(ax, (3.15, 1.45), (4.50, 1.45), "REQHDR", lshift=(0.0, 0.20))
    draw_arrow(ax, (6.00, 2.55), (6.00, 2.00), "", lshift=(0, 0))
    draw_arrow(ax, (6.00, 2.00), (6.00, 2.55), "BDOS_113", lshift=(0.68, 0.0))
    draw_arrow(ax, (8.85, 3.35), (7.50, 3.18), "INT_21h?", lshift=(0.05, 0.22))
    draw_arrow(ax, (8.85, 1.45), (7.50, 2.85), "ACL_IO?", lshift=(0.08, -0.22))

    # Bottom footer cartouche sized cleanly around text
    ax.add_patch(Rectangle((0.65, 0.08), 10.70, 0.38, facecolor=BG, edgecolor=INK, linewidth=0.85))
    ax.text(6.0, 0.27, "Shared Invariants: H_alloc + H_free = OPEN_MAX  |  zero dirty eviction  |  DR0 @ 0xFFFF0",
            ha="center", va="center", fontsize=7.4, family="monospace", color=INK)

    save_fig(fig, "fig1_bilateral_architecture")


def fig2_pcmode_assert_c() -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.0, 3.4))
    for ax in (ax1, ax2):
        ax.set_xlim(0, 6.0)
        ax.set_ylim(0, 3.8)
        ax.axis("off")

    # Panel (a): P || Q || B inside dashed wrapper P'
    ax1.add_patch(Rectangle((0.30, 0.72), 5.05, 2.65, facecolor=BG, edgecolor=INK, linewidth=LW, linestyle="--"))
    ax1.text(0.48, 3.18, "P'", ha="left", va="center", fontsize=10.0, fontweight="bold", color=INK)
    draw_box(ax1, 0.65, 2.05, 1.65, 0.85, "P: PCMODE", "INT21 -> #113")
    draw_box(ax1, 0.65, 0.92, 1.65, 0.85, "Q: FDOS", "locks / I/O")
    draw_box(ax1, 3.55, 1.50, 1.55, 0.90, "B: Observer", "never(leak)", fill=LIGHT_FILL)

    draw_arrow(ax1, (2.30, 2.48), (3.55, 2.10), "open/exit", lshift=(0.04, 0.22))
    draw_arrow(ax1, (2.30, 1.35), (3.55, 1.78), "lock_ok", lshift=(0.06, -0.22))
    draw_arrow(ax1, (1.48, 2.05), (1.48, 1.77), "", lshift=(0, 0))
    draw_arrow(ax1, (5.10, 1.95), (5.82, 1.95), "OK", lshift=(0.0, 0.20))
    ax1.text(2.85, 0.28, "(a) Concrete composition: P || Q || B", ha="center", va="center", fontsize=9.5, color=INK)

    # Panel (b): P || assert C || B modular substitution
    ax2.add_patch(Rectangle((0.30, 0.72), 5.05, 2.65, facecolor=BG, edgecolor=INK, linewidth=LW, linestyle="--"))
    ax2.text(0.48, 3.18, "P'_mod", ha="left", va="center", fontsize=10.0, fontweight="bold", color=INK)
    draw_box(ax2, 0.65, 2.05, 1.65, 0.85, "P: PCMODE", "INT21 -> #113")
    draw_box(ax2, 0.65, 0.92, 1.65, 0.85, "assert C", "pre(InDOS)=0", fill=LIGHT_FILL)
    draw_box(ax2, 3.55, 1.50, 1.55, 0.90, "B: Observer", "never(leak)", fill=LIGHT_FILL)

    draw_arrow(ax2, (2.30, 2.48), (3.55, 2.10), "h_a+h_f=M", lshift=(0.04, 0.22))
    draw_arrow(ax2, (2.30, 1.35), (3.55, 1.78), "C_holds", lshift=(0.06, -0.22))
    draw_arrow(ax2, (1.48, 2.05), (1.48, 1.77), "", lshift=(0, 0))
    draw_arrow(ax2, (5.10, 1.95), (5.82, 1.95), "OK", lshift=(0.0, 0.20))
    ax2.text(2.85, 0.28, "(b) Modular substitution: P || assert C || B", ha="center", va="center", fontsize=9.5, color=INK)

    fig.tight_layout(w_pad=0.8)
    save_fig(fig, "fig2_pcmode_assert_c")


def fig3_emm386_automaton() -> None:
    fig, ax = plt.subplots(figsize=(9.6, 4.3))
    ax.set_xlim(0, 12.2)
    ax.set_ylim(0, 5.2)
    ax.axis("off")

    ax.text(6.1, 4.92, "Reduced Automaton for Dynamic EMM386 Real / V86 Mode Control",
            ha="center", va="center", fontsize=11.0, fontweight="bold", color=INK)

    r = 0.88
    states = [
        (2.15, 2.35, "S0", "REAL_MODE", "PE=0, VM=0"),
        (6.10, 2.35, "S1", "V86_PAGED", "PE=1, PG=1, VM=1"),
        (10.65, 2.35, "S2", "SAFE_HALT", "WATCHING abort"),
    ]
    for cx, cy, sid, sname, sub in states:
        ax.add_patch(Circle((cx, cy), r, facecolor=BG, edgecolor=INK, linewidth=LW))
        ax.text(cx, cy + 0.22, sid, ha="center", va="center", fontsize=9.2, fontweight="bold", color=INK)
        ax.text(cx, cy - 0.14, sname, ha="center", va="center", fontsize=7.6, fontweight="bold", color=INK)
        ax.text(cx, 0.42, sub, ha="center", va="center", fontsize=7.6, family="monospace", color=INK)

    # Initial entry arrow into S0
    draw_arrow(ax, (0.35, 2.35), (1.27, 2.35), "BOOT?", lshift=(-0.05, 0.24))

    # Paired curved arcs between S0 and S1
    draw_arrow(ax, (2.88, 2.86), (5.37, 2.86), "MAP_PAGE? / ENTER_V86", rad=-0.24, lshift=(0.0, 0.56))
    draw_arrow(ax, (5.37, 1.84), (2.88, 1.84), "UNMAP_ALL | DR0_FFFF0? / RESET_REAL", rad=-0.24, lshift=(0.0, -0.60))

    # Self-loop teardrop on top of S1 for sensitive V86 traps
    self_arc = FancyArrowPatch(
        (5.78, 3.18), (6.42, 3.18),
        arrowstyle="-|>,head_length=5,head_width=2.8",
        connectionstyle="arc3,rad=-1.55",
        color=INK,
        linewidth=LW,
    )
    ax.add_patch(self_arc)
    ax.text(6.10, 4.30, "CLI | STI? / EMULATE_VIF", ha="center", va="center", fontsize=7.6, family="monospace", color=INK)

    # Transition S1 -> S2 on illegal privileged opcode (wide horizontal gap)
    draw_arrow(ax, (6.98, 2.35), (9.77, 2.35), "MOV_CR0 | LGDT? / PREEMPT", rad=0.0, lshift=(0.0, 0.30))

    save_fig(fig, "fig3_emm386_automaton")


def fig4_acl_deblock_lattice() -> None:
    fig, ax = plt.subplots(figsize=(9.6, 4.3))
    ax.set_xlim(0, 12.0)
    ax.set_ylim(0, 5.0)
    ax.axis("off")

    ax.text(6.0, 4.74, "Parallel Scope: v1 Ambient PD-Chain Flaw vs. v2 Attenuated Capability Lattice",
            ha="center", va="center", fontsize=10.6, fontweight="bold", color=INK)

    # Rounded outer box with vertical dashed divider (Halbwachs Fig 3.2)
    ax.add_patch(FancyBboxPatch((0.22, 0.80), 11.56, 3.60, boxstyle="round,pad=0.02,rounding_size=0.08",
                                facecolor=BG, edgecolor=INK, linewidth=LW))
    ax.plot([6.0, 6.0], [0.80, 4.40], color=INK, linewidth=LW, linestyle="--")

    # Left panel: v1 Ambient PD chain (confused deputy)
    ax.text(3.10, 4.14, "(a) v1: Ambient PD-Chain Inheritance", ha="center", va="center", fontsize=9.2, fontweight="bold", color=INK)
    draw_box(ax, 0.55, 2.95, 1.95, 0.84, "Parent PD", "pw='TOPSEC'")
    draw_box(ax, 3.65, 2.95, 1.95, 0.84, "Child PD", "pw=NULL")
    draw_box(ax, 1.75, 1.12, 2.75, 0.90, "Protected File", "DELETE granted (flaw)", fill=LIGHT_FILL)
    draw_arrow(ax, (3.65, 3.37), (2.50, 3.37), "parent*", lshift=(0.0, 0.24))
    draw_arrow(ax, (4.62, 2.95), (3.50, 2.02), "ambient_pw?", lshift=(0.55, 0.0))
    ax.text(1.45, 2.45, "Privilege surplus: +2", ha="center", va="center", fontsize=7.4, family="monospace", color=INK)

    # Right panel: v2 Attenuated HMAC-SHA384 capability lattice
    ax.text(8.90, 4.14, "(b) v2: Attenuated Capability Lattice", ha="center", va="center", fontsize=9.2, fontweight="bold", color=INK)
    draw_box(ax, 6.35, 2.95, 2.05, 0.84, "Parent Cap", "C:\\SEC\\ | DEL")
    draw_box(ax, 9.50, 2.95, 2.05, 0.84, "Child Cap", "LEDGER | READ")
    draw_box(ax, 7.55, 1.12, 2.85, 0.90, "HMAC Verifier", "READ allow / DEL deny", fill=LIGHT_FILL)
    draw_arrow(ax, (8.40, 3.37), (9.50, 3.37), "l_c <= l_p", lshift=(0.0, 0.24))
    draw_arrow(ax, (10.52, 2.95), (9.35, 2.02), "token_mac?", lshift=(0.55, 0.0))
    ax.text(7.35, 2.45, "Privilege surplus: 0", ha="center", va="center", fontsize=7.4, family="monospace", color=INK)

    # Bottom local-signal cartouche (Halbwachs Fig 3.4)
    ax.add_patch(Rectangle((0.55, 0.14), 10.90, 0.42, facecolor=BG, edgecolor=INK, linewidth=0.85))
    ax.text(6.0, 0.35, "Local Scope Signals: secret_key_k, revoked_nonces, deblock_dirty_barrier, pre(flush_ack)",
            ha="center", va="center", fontsize=7.6, family="monospace", color=INK)

    save_fig(fig, "fig4_acl_deblock_lattice")


def main() -> None:
    fig1_bilateral_architecture()
    fig2_pcmode_assert_c()
    fig3_emm386_automaton()
    fig4_acl_deblock_lattice()
    print(f"REGENERATED 4 POLISHED HALBWACHS FIGURES in {FIG_DIR}")


if __name__ == "__main__":
    main()
