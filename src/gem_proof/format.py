"""Self-verifying .vdi-proof scientific figure container format.

Bundles four cryptographically linked components:
  1. AccessManagerBTree indexed tabular data (deterministic ascending key order)
  2. Deterministic PlotRecipe specification ("bar" or "line")
  3. 15-bit integer VDI display-list opcodes (0..32767 NDC, zero floats)
  4. SHA-384 receipts: data_hash, recipe_hash, vdi_hash, bundle_hash
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any, Sequence

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.fdr_btree import AccessManagerBTree

FORMAT_VERSION = "vdi-proof/1.0"
SUPPORTED_PLOT_TYPES = frozenset({"bar", "line"})


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj to canonical compact ASCII JSON bytes for deterministic hashing."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii")


def sha384_hex(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-384 digest."""
    return hashlib.sha384(data).hexdigest()


def _sanitize_text(text: str) -> str:
    return str(text).replace("\u2014", "-")


@dataclass(frozen=True)
class PlotRecipe:
    """Deterministic monochrome scientific plot specification."""

    plot_type: str
    title: str
    x_label: str
    y_label: str
    x_field: str
    y_field: str
    key_field: str | None = None
    series_label: str = ""
    y_min: float | None = None
    y_max: float | None = None
    y_ticks: int = 5
    show_grid: bool = True
    show_values: bool = True
    device_id: str = "vdi-proof:mono"
    figure_id: str = "fig-01"
    min_degree: int = 4

    def __post_init__(self) -> None:
        if self.plot_type not in SUPPORTED_PLOT_TYPES:
            raise ValueError(
                f"unsupported plot_type {self.plot_type!r}; expected one of {sorted(SUPPORTED_PLOT_TYPES)}"
            )
        if not self.x_field or not self.y_field:
            raise ValueError("x_field and y_field must be non-empty")
        if self.y_ticks < 2 or self.y_ticks > 12:
            raise ValueError("y_ticks must be in [2, 12]")
        if self.min_degree < 2:
            raise ValueError("min_degree must be >= 2")
        if self.y_min is not None and self.y_max is not None and self.y_max <= self.y_min:
            raise ValueError("y_max must be strictly greater than y_min")

    def to_dict(self) -> dict[str, Any]:
        return {
            "plot_type": self.plot_type,
            "title": _sanitize_text(self.title),
            "x_label": _sanitize_text(self.x_label),
            "y_label": _sanitize_text(self.y_label),
            "x_field": self.x_field,
            "y_field": self.y_field,
            "key_field": self.key_field,
            "series_label": _sanitize_text(self.series_label),
            "y_min": self.y_min,
            "y_max": self.y_max,
            "y_ticks": int(self.y_ticks),
            "show_grid": bool(self.show_grid),
            "show_values": bool(self.show_values),
            "device_id": _sanitize_text(self.device_id),
            "figure_id": _sanitize_text(self.figure_id),
            "min_degree": int(self.min_degree),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "PlotRecipe":
        return cls(
            plot_type=str(raw["plot_type"]),
            title=str(raw["title"]),
            x_label=str(raw["x_label"]),
            y_label=str(raw["y_label"]),
            x_field=str(raw["x_field"]),
            y_field=str(raw["y_field"]),
            key_field=raw.get("key_field"),
            series_label=str(raw.get("series_label", "")),
            y_min=None if raw.get("y_min") is None else float(raw["y_min"]),
            y_max=None if raw.get("y_max") is None else float(raw["y_max"]),
            y_ticks=int(raw.get("y_ticks", 5)),
            show_grid=bool(raw.get("show_grid", True)),
            show_values=bool(raw.get("show_values", True)),
            device_id=str(raw.get("device_id", "vdi-proof:mono")),
            figure_id=str(raw.get("figure_id", "fig-01")),
            min_degree=int(raw.get("min_degree", 4)),
        )

    def canonical_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    def sha384(self) -> str:
        return sha384_hex(self.canonical_bytes())


@dataclass(frozen=True)
class ProofReceipts:
    """Four-stage SHA-384 receipt chain for a .vdi-proof figure container."""

    data_hash: str
    recipe_hash: str
    vdi_hash: str
    bundle_hash: str

    def to_dict(self) -> dict[str, str]:
        return {
            "data_hash": self.data_hash,
            "recipe_hash": self.recipe_hash,
            "vdi_hash": self.vdi_hash,
            "bundle_hash": self.bundle_hash,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ProofReceipts":
        return cls(
            data_hash=str(raw["data_hash"]),
            recipe_hash=str(raw["recipe_hash"]),
            vdi_hash=str(raw["vdi_hash"]),
            bundle_hash=str(raw["bundle_hash"]),
        )


def build_data_btree(
    records: Sequence[dict[str, Any]] | Sequence[tuple[Any, dict[str, Any]]],
    key_field: str | None = None,
    min_degree: int = 4,
) -> AccessManagerBTree[Any, dict[str, Any]]:
    """Index tabular scientific records inside a clean-room AccessManagerBTree."""
    if not records:
        raise ValueError("records cannot be empty")
    btree: AccessManagerBTree[Any, dict[str, Any]] = AccessManagerBTree(min_degree=min_degree)
    for idx, item in enumerate(records):
        if isinstance(item, dict) and "key" in item and "row" in item and isinstance(item["row"], dict):
            key = item["key"]
            row = copy.deepcopy(item["row"])
        elif isinstance(item, tuple) and len(item) == 2 and isinstance(item[1], dict):
            key = item[0]
            row = copy.deepcopy(item[1])
        elif isinstance(item, dict):
            row = copy.deepcopy(item)
            key = row[key_field] if key_field is not None else idx
        else:
            raise TypeError(f"unsupported record format at index {idx}: {type(item).__name__}")
        btree.addkey(key, row)
    return btree


def hash_btree_data(btree: AccessManagerBTree[Any, dict[str, Any]]) -> str:
    """Compute SHA-384 over B-tree records in exact ascending Access Manager key order."""
    ordered = [{"key": key, "row": row} for key, row in btree.items()]
    return sha384_hex(canonical_json_bytes(ordered))


def compute_bundle_hash(
    format_version: str,
    data_hash: str,
    recipe_hash: str,
    vdi_hash: str,
    record_count: int,
    op_count: int,
) -> str:
    """Bind container format version, counts, and all three component SHA-384 digests."""
    envelope = {
        "format_version": format_version,
        "data_hash": data_hash,
        "recipe_hash": recipe_hash,
        "vdi_hash": vdi_hash,
        "record_count": int(record_count),
        "op_count": int(op_count),
    }
    return sha384_hex(canonical_json_bytes(envelope))


@dataclass(frozen=True)
class VdiProofBundle:
    """Self-verifying .vdi-proof scientific figure bundle."""

    format_version: str
    records: tuple[dict[str, Any], ...]  # Canonical [{"key": k, "row": {...}}, ...]
    btree_meta: dict[str, Any]
    recipe: PlotRecipe
    vdi_ops: tuple[dict[str, Any], ...]
    receipts: ProofReceipts
    metadata: dict[str, Any] = field(default_factory=lambda: {
        "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
    })

    def build_btree(self) -> AccessManagerBTree[Any, dict[str, Any]]:
        """Reconstruct the AccessManagerBTree data index from stored keyed records."""
        return build_data_btree(
            self.records,
            key_field=None,
            min_degree=int(self.btree_meta.get("min_degree", self.recipe.min_degree)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": self.format_version,
            "btree_meta": copy.deepcopy(self.btree_meta),
            "records": copy.deepcopy(list(self.records)),
            "recipe": self.recipe.to_dict(),
            "vdi_ops": copy.deepcopy(list(self.vdi_ops)),
            "receipts": self.receipts.to_dict(),
            "metadata": copy.deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "VdiProofBundle":
        return cls(
            format_version=str(raw.get("format_version", FORMAT_VERSION)),
            records=tuple(copy.deepcopy(raw["records"])),
            btree_meta=copy.deepcopy(dict(raw.get("btree_meta", {}))),
            recipe=PlotRecipe.from_dict(raw["recipe"]),
            vdi_ops=tuple(copy.deepcopy(raw["vdi_ops"])),
            receipts=ProofReceipts.from_dict(raw["receipts"]),
            metadata=copy.deepcopy(
                dict(
                    raw.get(
                        "metadata",
                        {"constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS)},
                    )
                )
            ),
        )

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, ensure_ascii=True)

    @classmethod
    def from_json(cls, text: str) -> "VdiProofBundle":
        return cls.from_dict(json.loads(text))

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.write_text(self.to_json(indent=2) + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: str | Path) -> "VdiProofBundle":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))
