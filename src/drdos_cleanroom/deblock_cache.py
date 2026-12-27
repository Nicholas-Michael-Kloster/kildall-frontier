"""Clean-room sector deblocking engine (DEBLOCK) + B-Tree directory cache (FASTOPEN).

Translates fixed logical records (default 128 B CP/M-style records) onto physical
disk sectors (default 512 B) through a bounded write-back LRU cache paired with an
AccessManagerBTree directory-to-cluster index.

Formal Halbwachs invariants checked on every operation:
  - I_no_dirty_evict: never evict a dirty sector without flushing to backing store
  - I_buffer_bound:   cached_sectors <= capacity and dirty_sectors <= capacity
  - I_sector_unique:  each physical sector appears in at most one cache slot
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass

from kildall_core.fdr_btree import AccessManagerBTree
from kildall_core.halbwachs import VerificationWrapper


@dataclass
class _SectorSlot:
    lba: int
    data: bytearray
    dirty: bool = False


class DeblockingCache:
    """Clean-room sector deblocking write-back cache with B-Tree FASTOPEN index."""

    def __init__(
        self,
        total_sectors: int = 1440,
        sector_size: int = 512,
        record_size: int = 128,
        cache_capacity: int = 16,
    ) -> None:
        if sector_size <= 0 or record_size <= 0 or sector_size % record_size != 0:
            raise ValueError("sector_size must be a positive multiple of record_size")
        if cache_capacity < 1 or total_sectors < 1:
            raise ValueError("cache_capacity and total_sectors must be >= 1")
        self.total_sectors = total_sectors
        self.sector_size = sector_size
        self.record_size = record_size
        self.records_per_sector = sector_size // record_size
        self.cache_capacity = cache_capacity

        self._backing: list[bytearray] = [bytearray(sector_size) for _ in range(total_sectors)]
        self._cache: OrderedDict[int, _SectorSlot] = OrderedDict()
        self._fastopen: AccessManagerBTree[str, int] = AccessManagerBTree(min_degree=4)
        self._tick = 0
        self.stats = {
            "cache_hits": 0,
            "cache_misses": 0,
            "flushes": 0,
            "evictions": 0,
            "fastopen_hits": 0,
            "fastopen_misses": 0,
        }
        self.wrapper = VerificationWrapper(("I_no_dirty_evict", "I_buffer_bound", "I_sector_unique"))

    @property
    def cached_count(self) -> int:
        return len(self._cache)

    @property
    def dirty_count(self) -> int:
        return sum(1 for slot in self._cache.values() if slot.dirty)

    def _check_invariants(self, dirty_evict_violation: bool = False) -> None:
        buf_bad = len(self._cache) > self.cache_capacity or self.dirty_count > self.cache_capacity
        unique_bad = len({slot.lba for slot in self._cache.values()}) != len(self._cache)
        self.wrapper.check(
            self._tick,
            {
                "I_no_dirty_evict": dirty_evict_violation,
                "I_buffer_bound": buf_bad,
                "I_sector_unique": unique_bad,
            },
        )
        self._tick += 1

    def _load_sector(self, lba: int) -> _SectorSlot:
        if lba < 0 or lba >= self.total_sectors:
            raise IndexError(f"Sector LBA out of bounds: {lba}")
        if lba in self._cache:
            self.stats["cache_hits"] += 1
            self._cache.move_to_end(lba)
            return self._cache[lba]

        self.stats["cache_misses"] += 1
        if len(self._cache) >= self.cache_capacity:
            ev_lba, ev_slot = self._cache.popitem(last=False)
            self.stats["evictions"] += 1
            if ev_slot.dirty:
                # Mandatory write-back flush barrier before eviction
                self._backing[ev_lba][:] = ev_slot.data
                ev_slot.dirty = False
                self.stats["flushes"] += 1
            if ev_slot.dirty:
                self._check_invariants(dirty_evict_violation=True)
                raise RuntimeError("Dirty eviction barrier violated")

        slot = _SectorSlot(lba=lba, data=bytearray(self._backing[lba]), dirty=False)
        self._cache[lba] = slot
        self._check_invariants()
        return slot

    def record_to_physical(self, record_index: int) -> tuple[int, int]:
        """Exact bijection between logical record index and (lba, byte_offset)."""
        if record_index < 0:
            raise ValueError("record_index must be >= 0")
        lba = record_index // self.records_per_sector
        offset = (record_index % self.records_per_sector) * self.record_size
        if lba >= self.total_sectors:
            raise IndexError(f"Logical record {record_index} maps past end of media (LBA {lba})")
        return lba, offset

    def write_record(self, record_index: int, payload: bytes) -> tuple[int, int]:
        if len(payload) != self.record_size:
            raise ValueError(f"Record payload must be exactly {self.record_size} bytes")
        lba, off = self.record_to_physical(record_index)
        slot = self._load_sector(lba)
        slot.data[off : off + self.record_size] = payload
        slot.dirty = True
        self._check_invariants()
        return lba, off

    def read_record(self, record_index: int) -> bytes:
        lba, off = self.record_to_physical(record_index)
        slot = self._load_sector(lba)
        self._check_invariants()
        return bytes(slot.data[off : off + self.record_size])

    def flush_all(self) -> int:
        """Flush all dirty cached sectors to backing storage."""
        flushed = 0
        for lba, slot in self._cache.items():
            if slot.dirty:
                self._backing[lba][:] = slot.data
                slot.dirty = False
                flushed += 1
                self.stats["flushes"] += 1
        self._check_invariants()
        return flushed

    def read_backing_sector(self, lba: int) -> bytes:
        """Direct inspection of persisted backing media (verifies flush coherency)."""
        if lba < 0 or lba >= self.total_sectors:
            raise IndexError(f"Sector LBA out of bounds: {lba}")
        return bytes(self._backing[lba])

    # FASTOPEN B-Tree directory cache operations
    def fastopen_register(self, path: str, start_cluster: int) -> bool:
        if start_cluster < 2:
            raise ValueError("FAT data clusters start at 2")
        return self._fastopen.addkey(path.upper(), start_cluster)

    def fastopen_lookup(self, path: str) -> int | None:
        val = self._fastopen.getkey(path.upper())
        if val is not None:
            self.stats["fastopen_hits"] += 1
        else:
            self.stats["fastopen_misses"] += 1
        return val

    def fastopen_invalidate(self, path: str) -> bool:
        return self._fastopen.delkey(path.upper())

    def fastopen_count(self) -> int:
        return self._fastopen.nokeys()
