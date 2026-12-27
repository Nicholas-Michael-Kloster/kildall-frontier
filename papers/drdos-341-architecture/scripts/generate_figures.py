#!/usr/bin/env python3
"""Generate four monochrome Halbwachs (1993) book-style vector figures for the DR-DOS 3.41 monograph.

Style contract (halbwachs-mode):
  - Pure monochrome: #111111 ink on #FFFFFF canvas, 0.9-1.1pt strokes, zero gradients/shadows
  - Typography: DejaVu Serif for titles, node IDs, and (a)/(b) sublabels; DejaVu Sans Mono for signals
  - Four canonical Halbwachs archetypes:
      Fig 1: Bilateral Architecture (Book Fig 11.1) - BIOS/EMM386 & Shell/Utils converging on FDOS/PCMODE
      Fig 2: Modular Assert-C Substitution (Book Fig 9.1 / 9.3) - (a) PCMODE||FDOS||B vs (b) PCMODE||assert C||B
      Fig 3: Reduced Symmetric Automaton (Book Fig 6.3 / 10.3) - EMM386 dynamic Real <-> V86 <-> SafeHalt
      Fig 4: Parallel & Local Scope (Book Fig 3.2 / 3.4) - v1 Ambient PD-chain vs v2 Attenuated HMAC Lattice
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
    fig.savefig(FIG_DIR / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.08)
    fig.savefig(FIG_DIR / f"{stem}.png", dpi=300, bbox_inches="tight", pad_inches=0.08)
    plt.close(fig)


def draw_box(ax: plt.Axes, x: float, y: float, w: float, h: float, title: str, sub: str = "",
             dashed: bool = False, rounded: bool = False, fill: str = BG) -> None:
    ls = "--" if dashed else "-"
    if rounded:
        patch = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.06",
                               facecolor=fill, edgecolor=INK, linewidth=LW, linestyle=ls)
    else:
        patch = Rectangle((x, y), w, h, facecolor=fill, edgecolor=INK, linewidth=LW, linestyle=ls)
    ax.add_patch(patch)
    if sub:
        ax.text(x + w / 2, y + h * 0.64, title, ha="center", va="center", fontsize=9.5, fontweight="bold", color=INK)
        ax.text(x + w / 2, y + h * 0.30, sub, ha="center", va="center", fontsize=7.5, family="monospace", color=INK)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=9.5, fontweight="bold", color=INK)


def draw_arrow(ax: plt.Axes, p0: tuple[float, float], p1: tuple[float, float],
               label: str = "", rad: float = 0.0, lshift: tuple[float, float] = (0.0, 0.08)) -> None:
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
        ax.text(mx, my, label, ha="center", va="center", fontsize=7.5, family="monospace", color=INK,
                bbox=dict(boxstyle="square,pad=0.12", facecolor=BG, edgecolor="none"))


def fig1_bilateral_architecture() -> None:
    fig, ax = plt.subplots(figsize=(7.6, 3.3))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.4)
    ax.axis("off")

    ax.text(5.0, 4.18, "Bilateral Layered Architecture of DR-DOS 3.41", ha="center", va="center",
            fontsize=10.5, fontweight="bold", color=INK)

    # Left hardware/firmware track
    draw_box(ax, 0.25, 2.55, 2.55, 1.15, "EMM386 / EMMXMA", "INT 67h | V86/Real")
    draw_box(ax, 0.25, 0.70, 2.55, 1.25, "DRBIOS & ROMINIT", "BDOSLDR | CONFIG.BIO")

    # Center dual-kernel wrapper (dashed Halbwachs boundary)
    ax.add_patch(Rectangle((3.45, 0.50), 3.10, 3.35, facecolor=BG, edgecolor=INK, linewidth=LW, linestyle="--"))
    ax.text(5.0, 3.65, "DRBDOS Dual-Kernel Core", ha="center", va="center", fontsize=9.0, style="italic", color=INK)
    draw_box(ax, 3.70, 2.25, 2.60, 1.10, "PCMODE Layer", "INT 21h / 2Fh | DSEG@31h", fill=LIGHT_FILL)
    draw_box(ax, 3.70, 0.75, 2.60, 1.10, "FDOS / BDOS Core", "BDOS #113 | DEBLOCK | DRNET", fill=LIGHT_FILL)

    # Right userland track
    draw_box(ax, 7.20, 2.55, 2.55, 1.15, "COMMAND.COM", "COM.C | BATCH | DOSIF")
    draw_box(ax, 7.20, 0.70, 2.55, 1.25, "APPSLIB & Utils", "PASSWORD | FDISK | XDIR")

    # Symmetric arrows converging on center
    draw_arrow(ax, (2.80, 3.12), (3.70, 2.85), "EMS_MAP?", lshift=(0.0, 0.20))
    draw_arrow(ax, (2.80, 1.32), (3.70, 1.32), "REQHDR!", lshift=(0.0, 0.18))
    draw_arrow(ax, (5.00, 2.25), (5.00, 1.85), "", lshift=(0, 0))
    draw_arrow(ax, (5.00, 1.85), (5.00, 2.25), "BDOS113", lshift=(0.68, 0.0))
    draw_arrow(ax, (7.20, 3.12), (6.30, 2.85), "INT21?", lshift=(0.0, 0.20))
    draw_arrow(ax, (7.20, 1.32), (6.30, 2.55), "ACL/IO?", lshift=(0.24, -0.18))

    # Bottom footer cartouche
    ax.add_patch(Rectangle((2.20, 0.06), 5.60, 0.32, facecolor=BG, edgecolor=INK, linewidth=0.8))
    ax.text(5.0, 0.22, "Shared Invariants: H_alloc + H_free = OPEN_MAX | zero dirty evict | DR0@FFFF0",
            ha="center", va="center", fontsize=7.0, family="monospace", color=INK)

    save_fig(fig, "fig1_bilateral_architecture")


def fig2_pcmode_assert_c() -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.8, 3.1))
    for ax in (ax1, ax2):
        ax.set_xlim(0, 5.2)
        ax.set_ylim(0, 3.6)
        ax.axis("off")

    # Panel (a): P || Q || B inside dashed wrapper P'
    ax1.add_patch(Rectangle((0.35, 0.65), 4.50, 2.45, facecolor=BG, edgecolor=INK, linewidth=LW, linestyle="--"))
    ax1.text(0.52, 2.93, "P'", ha="left", va="center", fontsize=10.0, fontweight="bold", color=INK)
    draw_box(ax1, 0.70, 1.95, 1.50, 0.80, "P: PCMODE", "INT21 -> #113")
    draw_box(ax1, 0.70, 0.85, 1.50, 0.80, "Q: FDOS", "locks / I/O")
    draw_box(ax1, 3.05, 1.40, 1.45, 0.85, "B: Observer", "never(leak)", fill=LIGHT_FILL)

    draw_arrow(ax1, (2.20, 2.35), (3.05, 1.98), "open/exit", lshift=(0.0, 0.16))
    draw_arrow(ax1, (2.20, 1.25), (3.05, 1.68), "lock_ok", lshift=(0.0, -0.18))
    draw_arrow(ax1, (1.45, 1.95), (1.45, 1.65), "", lshift=(0, 0))
    draw_arrow(ax1, (4.50, 1.82), (5.05, 1.82), "OK", lshift=(0.0, 0.16))
    ax1.text(2.60, 0.25, "(a) Concrete composition: P || Q || B", ha="center", va="center", fontsize=9.5, color=INK)

    # Panel (b): P || assert C || B modular substitution
    ax2.add_patch(Rectangle((0.35, 0.65), 4.50, 2.45, facecolor=BG, edgecolor=INK, linewidth=LW, linestyle="--"))
    ax2.text(0.52, 2.93, "P'_mod", ha="left", va="center", fontsize=10.0, fontweight="bold", color=INK)
    draw_box(ax2, 0.70, 1.95, 1.50, 0.80, "P: PCMODE", "INT21 -> #113")
    draw_box(ax2, 0.70, 0.85, 1.50, 0.80, "assert C", "pre(InDOS)=0", fill=LIGHT_FILL)
    draw_box(ax2, 3.05, 1.40, 1.45, 0.85, "B: Observer", "never(leak)", fill=LIGHT_FILL)

    draw_arrow(ax2, (2.20, 2.35), (3.05, 1.98), "h_a+h_f=M", lshift=(0.0, 0.18))
    draw_arrow(ax2, (2.20, 1.25), (3.05, 1.68), "C_holds", lshift=(0.0, -0.18))
    draw_arrow(ax2, (1.45, 1.95), (1.45, 1.65), "", lshift=(0, 0))
    draw_arrow(ax2, (4.50, 1.82), (5.05, 1.82), "OK", lshift=(0.0, 0.16))
    ax2.text(2.60, 0.25, "(b) Modular substitution: P || assert C || B", ha="center", va="center", fontsize=9.5, color=INK)

    fig.tight_layout(w_pad=1.0)
    save_fig(fig, "fig2_pcmode_assert_c")


def fig3_emm386_automaton() -> None:
    fig, ax = plt.subplots(figsize=(7.6, 3.4))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.5)
    ax.axis("off")

    ax.text(5.0, 4.28, "Reduced Automaton for Dynamic EMM386 Real / V86 Mode Control",
            ha="center", va="center", fontsize=10.5, fontweight="bold", color=INK)

    # Three states on a symmetric horizontal triad (circles)
    states = [
        (2.0, 2.05, "S0\nREAL_MODE", "PE=0, VM=0"),
        (5.2, 2.05, "S1\nV86_PAGED", "PE=1, PG=1, VM=1"),
        (8.4, 2.05, "S2\nSAFE_HALT", "WATCHING abort"),
    ]
    r = 0.72
    for cx, cy, label, sub in states:
        ax.add_patch(Circle((cx, cy), r, facecolor=BG, edgecolor=INK, linewidth=LW))
        ax.text(cx, cy + 0.08, label, ha="center", va="center", fontsize=8.5, fontweight="bold", color=INK)
        ax.text(cx, cy - 0.96, sub, ha="center", va="center", fontsize=7.5, family="monospace", color=INK)

    # Initial entry arrow into S0
    draw_arrow(ax, (0.55, 2.05), (1.28, 2.05), "BOOT?", lshift=(-0.05, 0.22))

    # Paired curved arcs between S0 and S1 (rad +/- 0.28)
    draw_arrow(ax, (2.62, 2.45), (4.58, 2.45), "MAP_PAGE? / ENTER_V86!", rad=-0.26, lshift=(0.0, 0.44))
    draw_arrow(ax, (4.58, 1.65), (2.62, 1.65), "UNMAP_ALL|DR0_FFFF0? / RESET_REAL!", rad=-0.26, lshift=(0.0, -0.48))

    # Self-loop teardrop on top of S1 for sensitive V86 traps
    self_arc = FancyArrowPatch(
        (4.92, 2.74), (5.48, 2.74),
        arrowstyle="-|>,head_length=5,head_width=2.8",
        connectionstyle="arc3,rad=-1.55",
        color=INK,
        linewidth=LW,
    )
    ax.add_patch(self_arc)
    ax.text(5.20, 3.68, "CLI|STI? / EMULATE_VIF!", ha="center", va="center", fontsize=7.5, family="monospace", color=INK)

    # Transition S1 -> S2 on illegal privileged opcode
    draw_arrow(ax, (5.92, 2.05), (7.68, 2.05), "MOV_CR0|LGDT? / PREEMPT!", rad=0.0, lshift=(0.0, 0.28))

    save_fig(fig, "fig3_emm386_automaton")


def fig4_acl_deblock_lattice() -> None:
    fig, ax = plt.subplots(figsize=(7.6, 3.6))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.6)
    ax.axis("off")

    ax.text(5.0, 4.38, "Parallel Scope: v1 Ambient PD-Chain Flaw vs. v2 Attenuated Capability Lattice",
            ha="center", va="center", fontsize=10.0, fontweight="bold", color=INK)

    # Rounded outer box with vertical dashed divider (Halbwachs Fig 3.2)
    ax.add_patch(FancyBboxPatch((0.25, 0.72), 9.50, 3.35, boxstyle="round,pad=0.02,rounding_size=0.08",
                                facecolor=BG, edgecolor=INK, linewidth=LW))
    ax.plot([5.0, 5.0], [0.72, 4.07], color=INK, linewidth=LW, linestyle="--")

    # Left panel: v1 Ambient PD chain (confused deputy)
    ax.text(2.62, 3.82, "(a) v1: Ambient PD-Chain Inheritance", ha="center", va="center", fontsize=9.0, fontweight="bold", color=INK)
    draw_box(ax, 0.65, 2.70, 1.75, 0.78, "Parent PD", "pw='TOPSEC'")
    draw_box(ax, 2.90, 2.70, 1.75, 0.78, "Child PD", "pw=NULL")
    draw_box(ax, 1.45, 1.05, 2.35, 0.85, "Protected File", "DELETE granted!", fill=LIGHT_FILL)
    draw_arrow(ax, (2.90, 3.09), (2.40, 3.09), "parent*", lshift=(0.0, 0.20))
    draw_arrow(ax, (3.78, 2.70), (2.95, 1.90), "ambient_pw?", lshift=(0.45, -0.02))
    ax.text(1.30, 2.25, "Flaw: surplus +2", ha="center", va="center", fontsize=7.5, family="monospace", color=INK)

    # Right panel: v2 Attenuated HMAC-SHA384 capability lattice
    ax.text(7.38, 3.82, "(b) v2: Attenuated Capability Lattice", ha="center", va="center", fontsize=9.0, fontweight="bold", color=INK)
    draw_box(ax, 5.35, 2.70, 1.85, 0.78, "Parent Cap", "C:\\SEC\\ | DEL")
    draw_box(ax, 7.60, 2.70, 1.85, 0.78, "Child Cap", "LEDGER | READ")
    draw_box(ax, 6.15, 1.05, 2.50, 0.85, "HMAC Verifier", "READ ok / DEL deny", fill=LIGHT_FILL)
    draw_arrow(ax, (7.20, 3.09), (7.60, 3.09), "l_c<=l_p", lshift=(0.0, 0.22))
    draw_arrow(ax, (8.52, 2.70), (7.80, 1.90), "token_mac?", lshift=(0.48, -0.02))
    ax.text(6.15, 2.25, "Surplus = 0", ha="center", va="center", fontsize=7.5, family="monospace", color=INK)

    # Bottom local-signal cartouche (Halbwachs Fig 3.4)
    ax.add_patch(Rectangle((1.20, 0.14), 7.60, 0.40, facecolor=BG, edgecolor=INK, linewidth=0.85))
    ax.text(5.0, 0.34, "Local Scope Signals: secret_key_k, revoked_nonces, deblock_dirty_barrier, pre(flush_ack)",
            ha="center", va="center", fontsize=7.3, family="monospace", color=INK)

    save_fig(fig, "fig4_acl_deblock_lattice")


def main() -> None:
    fig1_bilateral_architecture()
    fig2_pcmode_assert_c()
    fig3_emm386_automaton()
    fig4_acl_deblock_lattice()
    print(f"GENERATED 4 HALBWACHS FIGURES in {FIG_DIR}")


if __name__ == "__main__":
    main()
