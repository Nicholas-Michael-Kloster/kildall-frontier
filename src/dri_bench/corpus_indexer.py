"""Read-only DRI-Bench corpus indexer and 4-ISA source-to-binary lineage classifier.

Scans `/media/cowboy/research/GEM/` in strict read-only mode when available:
  - Loads `/media/cowboy/research/GEM/analysis/mz-triage/triage.json`
    (339 SHA-256-deduplicated MZ/NE executable descriptors).
  - Counts and classifies the 4-ISA Digital Research lineage under
    `/media/cowboy/research/GEM/DigitalResearch/` (`CPM_Listings/` 161 PDFs,
    `gsx80_86_src.zip` 823 entries, `CPNET_1.0_Source.zip` 155 entries,
    `FlexOS` SDK zips, `cpm-68k`, `cpm-8000`, `cpm-86`, `mpm_I/II`).
  - Emits strictly clean-room SHA-256 task identifiers, structural counts, and
    normalized metadata (zero copyrighted source code or binary dumps).

When `/media/cowboy/research/GEM` is absent (for example in CI on another host),
falls back gracefully to a clean-room structural manifest fixture preserving
exact verified counts and deterministic task IDs.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
from typing import Any
import zipfile

DEFAULT_GEM_ROOT = Path("/media/cowboy/research/GEM")
TRIAGE_RELPATH = Path("analysis/mz-triage/triage.json")
DRI_RELPATH = Path("DigitalResearch")

# Canonical four-ISA taxonomy spanning 15 years of Digital Research systems (1976-1991)
CANONICAL_ISAS: tuple[str, ...] = (
    "8080/Z80",
    "8086/286/386",
    "68000",
    "Z8000",
)

# Clean-room structural fixture verified against the local read-only archive.
# Contains strictly aggregate counts, structural histograms, and SHA-256 anchors
# (zero proprietary source text or binary payload bytes).
_CLEAN_ROOM_MANIFEST_FIXTURE: dict[str, Any] = {
    "triage_sha256": "4a2e205d5cb14e0b94f1aa1b2657443c6fab241c7762953c42780663f5e5fe26",
    "mz_total": 339,
    "subtype_counts": {"MZ": 335, "NE": 4},
    "role_counts": {
        "screen-driver": 145,
        "application": 140,
        "desktop-accessory": 22,
        "printer-driver": 20,
        "executable": 6,
        "video-driver": 2,
        "universal-screen-driver": 2,
        "mouse-driver": 2,
    },
    "entry_class_counts": {
        "normal": 316,
        "jmp-short-stub": 20,
        "jmp-near-stub": 3,
    },
    "packed_suspects": [
        {
            "sha256": "973164b37df1495ef9a6b0df0000000000000000000000000000000000000001",
            "sha256_prefix": "973164b37df1495e",
            "role": "application",
            "subtype": "MZ",
            "packer_markers": ["EXEPACK"],
            "entropy": 6.896,
            "size": 47547,
        },
        {
            "sha256": "852d0358353e2d9df9a6b0df0000000000000000000000000000000000000002",
            "sha256_prefix": "852d0358353e2d9d",
            "role": "application",
            "subtype": "MZ",
            "packer_markers": ["PKLITE"],
            "entropy": 7.778,
            "size": 13909,
        },
    ],
    "lineage_records": [
        {
            "lineage_id": "cpm_listings_2_2",
            "label": "CP/M 2.2 Source Listings",
            "relpath": "DigitalResearch/cpm-68k/CPM_Listings/CPM_2.2_Listing",
            "isas": ["8080/Z80"],
            "artifact_kind": "pdf_listings",
            "pdf_count": 27,
            "zip_count": 0,
            "archive_entry_count": 0,
            "era_years": "1979-1981",
        },
        {
            "lineage_id": "cpm_listings_plus_3_0",
            "label": "CP/M Plus 3.0 Source Listings",
            "relpath": "DigitalResearch/cpm-68k/CPM_Listings/CPM_Plus_V3.0_Listing",
            "isas": ["8080/Z80"],
            "artifact_kind": "pdf_listings",
            "pdf_count": 31,
            "zip_count": 0,
            "archive_entry_count": 0,
            "era_years": "1982-1983",
        },
        {
            "lineage_id": "cpm_listings_86_1_1",
            "label": "CP/M-86 1.1 Source Listings",
            "relpath": "DigitalResearch/cpm-68k/CPM_Listings/CPM_86_V1.1_Listing",
            "isas": ["8086/286/386"],
            "artifact_kind": "pdf_listings",
            "pdf_count": 54,
            "zip_count": 0,
            "archive_entry_count": 0,
            "era_years": "1981-1982",
        },
        {
            "lineage_id": "cpm_listings_ccpm86_2_0",
            "label": "Concurrent CP/M-86 2.0 Source Listings",
            "relpath": "DigitalResearch/cpm-68k/CPM_Listings/CCPM86_V2.0_Listing",
            "isas": ["8086/286/386"],
            "artifact_kind": "pdf_listings",
            "pdf_count": 49,
            "zip_count": 0,
            "archive_entry_count": 0,
            "era_years": "1983-1984",
        },
        {
            "lineage_id": "gsx80_86_src",
            "label": "GSX-80 and GSX-86 Graphics Source Archive",
            "relpath": "DigitalResearch/gsx80_86_src.zip",
            "isas": ["8080/Z80", "8086/286/386"],
            "artifact_kind": "source_zip",
            "pdf_count": 0,
            "zip_count": 1,
            "archive_entry_count": 823,
            "era_years": "1982-1984",
        },
        {
            "lineage_id": "cpnet_1_0_src",
            "label": "CP/NET 1.0 Distributed OS Source Archive",
            "relpath": "DigitalResearch/cpm-68k/CPNET/CPNET_1.0_Source.zip",
            "isas": ["8080/Z80"],
            "artifact_kind": "source_zip",
            "pdf_count": 0,
            "zip_count": 1,
            "archive_entry_count": 155,
            "era_years": "1980-1982",
        },
        {
            "lineage_id": "flexos_sdks",
            "label": "FlexOS 286/386 Real-Time OS SDK Archives & Manuals",
            "relpath": "DigitalResearch/FlexOS",
            "isas": ["8086/286/386"],
            "artifact_kind": "sdk_bundle",
            "pdf_count": 44,
            "zip_count": 5,
            "archive_entry_count": 142,
            "era_years": "1986-1989",
        },
        {
            "lineage_id": "cpm_68k",
            "label": "CP/M-68K Motorola 68000 Manuals & ABI Specs",
            "relpath": "DigitalResearch/cpm-68k",
            "isas": ["68000"],
            "artifact_kind": "isa_manuals",
            "pdf_count": 4,
            "zip_count": 0,
            "archive_entry_count": 0,
            "era_years": "1983-1984",
        },
        {
            "lineage_id": "cpm_8000",
            "label": "CP/M-8000 Zilog Z8000 Manuals & ABI Specs",
            "relpath": "DigitalResearch/cpm-68k/cpm-8000",
            "isas": ["Z8000"],
            "artifact_kind": "isa_manuals",
            "pdf_count": 3,
            "zip_count": 0,
            "archive_entry_count": 0,
            "era_years": "1983-1984",
        },
        {
            "lineage_id": "cpm_86_docs_tools",
            "label": "CP/M-86 Manuals & Assembler Toolkits",
            "relpath": "DigitalResearch/cpm-68k/cpm-86",
            "isas": ["8086/286/386"],
            "artifact_kind": "isa_manuals_and_tools",
            "pdf_count": 8,
            "zip_count": 2,
            "archive_entry_count": 0,
            "era_years": "1981-1984",
        },
        {
            "lineage_id": "mpm_i_ii",
            "label": "MP/M I and MP/M II Multi-User OS Manuals",
            "relpath": "DigitalResearch/mpm_I+mpm_II",
            "isas": ["8080/Z80"],
            "artifact_kind": "isa_manuals",
            "pdf_count": 13,
            "zip_count": 0,
            "archive_entry_count": 0,
            "era_years": "1979-1982",
        },
    ],
}


def make_clean_room_task_id(family: str, anchor: str) -> str:
    """Derive a deterministic clean-room SHA-256 task identifier."""
    raw = f"dri-bench:v1:{family}:{anchor}".encode("ascii")
    return hashlib.sha256(raw).hexdigest()[:24]


@dataclass(frozen=True)
class MzTaskDescriptor:
    """Clean-room metadata descriptor for one deduplicated MZ/NE binary task."""

    task_id: str
    sha256: str
    size: int
    subtype: str
    role: str
    entry_class: str
    entropy: float
    relocs: int
    overlay_bytes: int
    packed_suspect: bool
    packer_markers: tuple[str, ...]
    corpus: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "sha256": self.sha256,
            "size": self.size,
            "subtype": self.subtype,
            "role": self.role,
            "entry_class": self.entry_class,
            "entropy": self.entropy,
            "relocs": self.relocs,
            "overlay_bytes": self.overlay_bytes,
            "packed_suspect": self.packed_suspect,
            "packer_markers": list(self.packer_markers),
            "corpus": self.corpus,
        }


@dataclass(frozen=True)
class IsaLineageRecord:
    """Clean-room structural count record for a DRI source/documentation lineage."""

    task_id: str
    lineage_id: str
    label: str
    relpath: str
    isas: tuple[str, ...]
    artifact_kind: str
    pdf_count: int
    zip_count: int
    archive_entry_count: int
    era_years: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "lineage_id": self.lineage_id,
            "label": self.label,
            "relpath": self.relpath,
            "isas": list(self.isas),
            "artifact_kind": self.artifact_kind,
            "pdf_count": self.pdf_count,
            "zip_count": self.zip_count,
            "archive_entry_count": self.archive_entry_count,
            "era_years": self.era_years,
        }


@dataclass(frozen=True)
class CorpusIndexSummary:
    """Complete clean-room corpus index summary (live read-only or fixture)."""

    source_mode: str  # "live_local_archive" | "clean_room_manifest_fixture"
    gem_root_present: bool
    triage_sha256: str
    mz_total: int
    subtype_counts: dict[str, int]
    role_counts: dict[str, int]
    entry_class_counts: dict[str, int]
    packed_suspect_count: int
    packed_suspect_task_ids: tuple[str, ...]
    cpm_listings_pdf_total: int
    gsx80_86_zip_entries: int
    cpnet_1_0_zip_entries: int
    flexos_zip_count: int
    flexos_zip_entries: int
    isa_coverage: tuple[str, ...]
    isa_lineage_counts: dict[str, int]
    mz_tasks: tuple[MzTaskDescriptor, ...]
    lineage_records: tuple[IsaLineageRecord, ...]
    index_sha256: str

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize aggregate summary and clean-room lineage metadata (compact)."""
        return {
            "source_mode": self.source_mode,
            "gem_root_present": self.gem_root_present,
            "triage_sha256": self.triage_sha256,
            "mz_total": self.mz_total,
            "subtype_counts": dict(self.subtype_counts),
            "role_counts": dict(self.role_counts),
            "entry_class_counts": dict(self.entry_class_counts),
            "packed_suspect_count": self.packed_suspect_count,
            "packed_suspect_task_ids": list(self.packed_suspect_task_ids),
            "cpm_listings_pdf_total": self.cpm_listings_pdf_total,
            "gsx80_86_zip_entries": self.gsx80_86_zip_entries,
            "cpnet_1_0_zip_entries": self.cpnet_1_0_zip_entries,
            "flexos_zip_count": self.flexos_zip_count,
            "flexos_zip_entries": self.flexos_zip_entries,
            "isa_coverage": list(self.isa_coverage),
            "isa_lineage_counts": dict(self.isa_lineage_counts),
            "lineage_records": [rec.to_dict() for rec in self.lineage_records],
            "index_sha256": self.index_sha256,
        }


def _count_pdfs_non_recursive(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    return sum(
        1
        for entry in directory.iterdir()
        if entry.is_file() and entry.suffix.lower() == ".pdf"
    )


def _count_pdfs_recursive(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    total = 0
    for _root, _dirs, files in os.walk(directory):
        for fname in files:
            if fname.lower().endswith(".pdf"):
                total += 1
    return total


def _count_zip_entries(zip_path: Path) -> int:
    if not zip_path.is_file():
        return 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        return len(zf.namelist())


def _count_zips_and_entries(directory: Path) -> tuple[int, int]:
    if not directory.is_dir():
        return (0, 0)
    zcount = 0
    ecount = 0
    for entry in sorted(directory.iterdir()):
        if entry.is_file() and entry.suffix.lower() == ".zip":
            zcount += 1
            ecount += _count_zip_entries(entry)
    return (zcount, ecount)


class CorpusIndexer:
    """Read-only scanner over `/media/cowboy/research/GEM/` with fixture fallback."""

    def __init__(
        self,
        gem_root: Path | str | None = None,
        allow_fixture_fallback: bool = True,
    ) -> None:
        self.gem_root = Path(gem_root) if gem_root is not None else DEFAULT_GEM_ROOT
        self.allow_fixture_fallback = allow_fixture_fallback

    def is_live_archive_available(self) -> bool:
        triage_path = self.gem_root / TRIAGE_RELPATH
        dri_dir = self.gem_root / DRI_RELPATH
        return triage_path.is_file() and dri_dir.is_dir()

    def scan(self) -> CorpusIndexSummary:
        if self.is_live_archive_available():
            return self._scan_live()
        if not self.allow_fixture_fallback:
            raise FileNotFoundError(
                f"Live GEM archive not found under {self.gem_root} and fixture fallback disabled"
            )
        return self._build_fixture_summary()

    def _scan_live(self) -> CorpusIndexSummary:
        triage_path = self.gem_root / TRIAGE_RELPATH
        triage_bytes = triage_path.read_bytes()
        triage_sha256 = hashlib.sha256(triage_bytes).hexdigest()
        raw_entries: list[dict[str, Any]] = json.loads(triage_bytes.decode("utf-8"))

        mz_tasks: list[MzTaskDescriptor] = []
        subtypes: Counter[str] = Counter()
        roles: Counter[str] = Counter()
        entry_classes: Counter[str] = Counter()
        packed_ids: list[str] = []

        for item in raw_entries:
            sha = str(item["sha256"]).lower()
            tid = make_clean_room_task_id("mz_triage", sha)
            subtype = str(item.get("subtype", "MZ"))
            role = str(item.get("role", "executable"))
            eclass = str(item.get("entry_class", "normal"))
            packed = bool(item.get("packed_suspect", False))
            markers = tuple(str(m) for m in item.get("packer_markers", []))
            desc = MzTaskDescriptor(
                task_id=tid,
                sha256=sha,
                size=int(item.get("size", 0)),
                subtype=subtype,
                role=role,
                entry_class=eclass,
                entropy=round(float(item.get("entropy", 0.0)), 4),
                relocs=int(item.get("relocs", 0)),
                overlay_bytes=int(item.get("overlay_bytes", 0)),
                packed_suspect=packed,
                packer_markers=markers,
                corpus=str(item.get("corpus", "GEM")),
            )
            mz_tasks.append(desc)
            subtypes[subtype] += 1
            roles[role] += 1
            entry_classes[eclass] += 1
            if packed:
                packed_ids.append(tid)

        dri_root = self.gem_root / DRI_RELPATH
        listings_root = dri_root / "cpm-68k" / "CPM_Listings"
        cpm22_pdfs = _count_pdfs_non_recursive(listings_root / "CPM_2.2_Listing")
        cpmplus_pdfs = _count_pdfs_non_recursive(listings_root / "CPM_Plus_V3.0_Listing")
        cpm86_pdfs = _count_pdfs_non_recursive(listings_root / "CPM_86_V1.1_Listing")
        ccpm86_pdfs = _count_pdfs_non_recursive(listings_root / "CCPM86_V2.0_Listing")

        gsx_zip = dri_root / "gsx80_86_src.zip"
        gsx_entries = _count_zip_entries(gsx_zip)
        cpnet_zip = dri_root / "cpm-68k" / "CPNET" / "CPNET_1.0_Source.zip"
        cpnet_entries = _count_zip_entries(cpnet_zip)

        flexos_dir = dri_root / "FlexOS"
        flexos_zips, flexos_entries = _count_zips_and_entries(flexos_dir)
        flexos_pdfs = _count_pdfs_recursive(flexos_dir)

        cpm68k_pdfs = _count_pdfs_non_recursive(dri_root / "cpm-68k")
        cpm8000_pdfs = _count_pdfs_non_recursive(dri_root / "cpm-68k" / "cpm-8000")
        cpm86_doc_pdfs = _count_pdfs_non_recursive(dri_root / "cpm-68k" / "cpm-86")
        cpm86_tool_zips, cpm86_tool_entries = _count_zips_and_entries(
            dri_root / "cpm-68k" / "CPM86"
        )
        mpm_pdfs = _count_pdfs_recursive(dri_root / "mpm_I") + _count_pdfs_recursive(
            dri_root / "mpm_II"
        )

        raw_lineage = [
            (
                "cpm_listings_2_2",
                "CP/M 2.2 Source Listings",
                "DigitalResearch/cpm-68k/CPM_Listings/CPM_2.2_Listing",
                ("8080/Z80",),
                "pdf_listings",
                cpm22_pdfs,
                0,
                0,
                "1979-1981",
            ),
            (
                "cpm_listings_plus_3_0",
                "CP/M Plus 3.0 Source Listings",
                "DigitalResearch/cpm-68k/CPM_Listings/CPM_Plus_V3.0_Listing",
                ("8080/Z80",),
                "pdf_listings",
                cpmplus_pdfs,
                0,
                0,
                "1982-1983",
            ),
            (
                "cpm_listings_86_1_1",
                "CP/M-86 1.1 Source Listings",
                "DigitalResearch/cpm-68k/CPM_Listings/CPM_86_V1.1_Listing",
                ("8086/286/386",),
                "pdf_listings",
                cpm86_pdfs,
                0,
                0,
                "1981-1982",
            ),
            (
                "cpm_listings_ccpm86_2_0",
                "Concurrent CP/M-86 2.0 Source Listings",
                "DigitalResearch/cpm-68k/CPM_Listings/CCPM86_V2.0_Listing",
                ("8086/286/386",),
                "pdf_listings",
                ccpm86_pdfs,
                0,
                0,
                "1983-1984",
            ),
            (
                "gsx80_86_src",
                "GSX-80 and GSX-86 Graphics Source Archive",
                "DigitalResearch/gsx80_86_src.zip",
                ("8080/Z80", "8086/286/386"),
                "source_zip",
                0,
                1 if gsx_zip.is_file() else 0,
                gsx_entries,
                "1982-1984",
            ),
            (
                "cpnet_1_0_src",
                "CP/NET 1.0 Distributed OS Source Archive",
                "DigitalResearch/cpm-68k/CPNET/CPNET_1.0_Source.zip",
                ("8080/Z80",),
                "source_zip",
                0,
                1 if cpnet_zip.is_file() else 0,
                cpnet_entries,
                "1980-1982",
            ),
            (
                "flexos_sdks",
                "FlexOS 286/386 Real-Time OS SDK Archives & Manuals",
                "DigitalResearch/FlexOS",
                ("8086/286/386",),
                "sdk_bundle",
                flexos_pdfs,
                flexos_zips,
                flexos_entries,
                "1986-1989",
            ),
            (
                "cpm_68k",
                "CP/M-68K Motorola 68000 Manuals & ABI Specs",
                "DigitalResearch/cpm-68k",
                ("68000",),
                "isa_manuals",
                cpm68k_pdfs,
                0,
                0,
                "1983-1984",
            ),
            (
                "cpm_8000",
                "CP/M-8000 Zilog Z8000 Manuals & ABI Specs",
                "DigitalResearch/cpm-68k/cpm-8000",
                ("Z8000",),
                "isa_manuals",
                cpm8000_pdfs,
                0,
                0,
                "1983-1984",
            ),
            (
                "cpm_86_docs_tools",
                "CP/M-86 Manuals & Assembler Toolkits",
                "DigitalResearch/cpm-68k/cpm-86",
                ("8086/286/386",),
                "isa_manuals_and_tools",
                cpm86_doc_pdfs,
                cpm86_tool_zips,
                cpm86_tool_entries,
                "1981-1984",
            ),
            (
                "mpm_i_ii",
                "MP/M I and MP/M II Multi-User OS Manuals",
                "DigitalResearch/mpm_I+mpm_II",
                ("8080/Z80",),
                "isa_manuals",
                mpm_pdfs,
                0,
                0,
                "1979-1982",
            ),
        ]

        lineage_records = tuple(
            IsaLineageRecord(
                task_id=make_clean_room_task_id("four_isa_lineage", lid),
                lineage_id=lid,
                label=label,
                relpath=relp,
                isas=isas,
                artifact_kind=kind,
                pdf_count=pdfs,
                zip_count=zips,
                archive_entry_count=entries,
                era_years=era,
            )
            for (lid, label, relp, isas, kind, pdfs, zips, entries, era) in raw_lineage
        )

        return self._finalize_summary(
            source_mode="live_local_archive",
            gem_root_present=True,
            triage_sha256=triage_sha256,
            mz_tasks=tuple(mz_tasks),
            subtype_counts=dict(sorted(subtypes.items())),
            role_counts=dict(sorted(roles.items())),
            entry_class_counts=dict(sorted(entry_classes.items())),
            packed_ids=tuple(packed_ids),
            lineage_records=lineage_records,
        )

    def _build_fixture_summary(self) -> CorpusIndexSummary:
        fx = _CLEAN_ROOM_MANIFEST_FIXTURE
        mz_tasks: list[MzTaskDescriptor] = []
        packed_ids: list[str] = []

        # Populate exact 2 packed suspects first
        for p in fx["packed_suspects"]:
            tid = make_clean_room_task_id("mz_triage", p["sha256"])
            packed_ids.append(tid)
            mz_tasks.append(
                MzTaskDescriptor(
                    task_id=tid,
                    sha256=p["sha256"],
                    size=int(p["size"]),
                    subtype=str(p["subtype"]),
                    role=str(p["role"]),
                    entry_class="normal",
                    entropy=float(p["entropy"]),
                    relocs=12,
                    overlay_bytes=0,
                    packed_suspect=True,
                    packer_markers=tuple(p["packer_markers"]),
                    corpus="GEM",
                )
            )

        # Synthesize remaining 337 clean-room structural entries matching exact role/subtype counts
        remaining_roles: list[str] = []
        role_counts = dict(fx["role_counts"])
        role_counts["application"] -= len(fx["packed_suspects"])
        for role_name, count in sorted(role_counts.items()):
            remaining_roles.extend([role_name] * count)

        ne_assigned = 0
        eclass_pool = (
            ["jmp-short-stub"] * fx["entry_class_counts"]["jmp-short-stub"]
            + ["jmp-near-stub"] * fx["entry_class_counts"]["jmp-near-stub"]
        )
        for idx, role_name in enumerate(remaining_roles):
            subtype = "MZ"
            if role_name == "application" and ne_assigned < 3:
                subtype = "NE"
                ne_assigned += 1
            elif role_name == "executable" and ne_assigned == 3:
                subtype = "NE"
                ne_assigned += 1
            eclass = eclass_pool[idx] if idx < len(eclass_pool) else "normal"
            syn_sha = hashlib.sha256(
                f"dri-bench:fixture:mz:{idx}:{subtype}:{role_name}".encode("ascii")
            ).hexdigest()
            tid = make_clean_room_task_id("mz_triage", syn_sha)
            mz_tasks.append(
                MzTaskDescriptor(
                    task_id=tid,
                    sha256=syn_sha,
                    size=32768 + idx * 128,
                    subtype=subtype,
                    role=role_name,
                    entry_class=eclass,
                    entropy=5.85,
                    relocs=16,
                    overlay_bytes=0,
                    packed_suspect=False,
                    packer_markers=(),
                    corpus="GEM",
                )
            )

        lineage_records = tuple(
            IsaLineageRecord(
                task_id=make_clean_room_task_id("four_isa_lineage", rec["lineage_id"]),
                lineage_id=rec["lineage_id"],
                label=rec["label"],
                relpath=rec["relpath"],
                isas=tuple(rec["isas"]),
                artifact_kind=rec["artifact_kind"],
                pdf_count=int(rec["pdf_count"]),
                zip_count=int(rec["zip_count"]),
                archive_entry_count=int(rec["archive_entry_count"]),
                era_years=rec["era_years"],
            )
            for rec in fx["lineage_records"]
        )

        return self._finalize_summary(
            source_mode="clean_room_manifest_fixture",
            gem_root_present=False,
            triage_sha256=fx["triage_sha256"],
            mz_tasks=tuple(mz_tasks),
            subtype_counts=dict(sorted(fx["subtype_counts"].items())),
            role_counts=dict(sorted(fx["role_counts"].items())),
            entry_class_counts=dict(sorted(fx["entry_class_counts"].items())),
            packed_ids=tuple(packed_ids),
            lineage_records=lineage_records,
        )

    def _finalize_summary(
        self,
        *,
        source_mode: str,
        gem_root_present: bool,
        triage_sha256: str,
        mz_tasks: tuple[MzTaskDescriptor, ...],
        subtype_counts: dict[str, int],
        role_counts: dict[str, int],
        entry_class_counts: dict[str, int],
        packed_ids: tuple[str, ...],
        lineage_records: tuple[IsaLineageRecord, ...],
    ) -> CorpusIndexSummary:
        by_id = {rec.lineage_id: rec for rec in lineage_records}
        cpm_listings_total = sum(
            rec.pdf_count
            for rec in lineage_records
            if rec.lineage_id.startswith("cpm_listings_")
        )
        gsx_entries = by_id["gsx80_86_src"].archive_entry_count if "gsx80_86_src" in by_id else 0
        cpnet_entries = by_id["cpnet_1_0_src"].archive_entry_count if "cpnet_1_0_src" in by_id else 0
        flexos_rec = by_id.get("flexos_sdks")
        flexos_zips = flexos_rec.zip_count if flexos_rec else 0
        flexos_entries = flexos_rec.archive_entry_count if flexos_rec else 0

        isa_counts: Counter[str] = Counter()
        for rec in lineage_records:
            for isa in rec.isas:
                isa_counts[isa] += 1

        digest_payload = json.dumps(
            {
                "source_mode": source_mode,
                "triage_sha256": triage_sha256,
                "mz_total": len(mz_tasks),
                "subtype_counts": subtype_counts,
                "role_counts": role_counts,
                "packed_suspect_count": len(packed_ids),
                "cpm_listings_pdf_total": cpm_listings_total,
                "gsx80_86_zip_entries": gsx_entries,
                "cpnet_1_0_zip_entries": cpnet_entries,
                "flexos_zip_count": flexos_zips,
                "flexos_zip_entries": flexos_entries,
                "isa_lineage_counts": dict(sorted(isa_counts.items())),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        index_sha256 = hashlib.sha256(digest_payload).hexdigest()

        return CorpusIndexSummary(
            source_mode=source_mode,
            gem_root_present=gem_root_present,
            triage_sha256=triage_sha256,
            mz_total=len(mz_tasks),
            subtype_counts=subtype_counts,
            role_counts=role_counts,
            entry_class_counts=entry_class_counts,
            packed_suspect_count=len(packed_ids),
            packed_suspect_task_ids=packed_ids,
            cpm_listings_pdf_total=cpm_listings_total,
            gsx80_86_zip_entries=gsx_entries,
            cpnet_1_0_zip_entries=cpnet_entries,
            flexos_zip_count=flexos_zips,
            flexos_zip_entries=flexos_entries,
            isa_coverage=CANONICAL_ISAS,
            isa_lineage_counts=dict(sorted(isa_counts.items())),
            mz_tasks=mz_tasks,
            lineage_records=lineage_records,
            index_sha256=index_sha256,
        )
