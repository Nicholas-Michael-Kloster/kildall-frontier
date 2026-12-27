"""Clean-room dual-kernel syscall bridge (PCMODE -> BDOS #113) with Halbwachs verification.

Models a finite-resource compatibility layer that translates DOS-style handle,
process-lifecycle, and byte-range lock requests onto an abstract BDOS backend.

Formal invariants enforced at every tick via VerificationWrapper:
  - I_handle_conservation: allocated_handles + free_handles == open_max
  - I_lock_conservation:   active_locks <= lock_max and every lock belongs to a live PID
  - I_reentrancy_safe:     PreDelay latches InDOS state to reject illegal re-entrant calls
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from kildall_core.fdr_btree import Sha384FlightDataRecorder
from kildall_core.halbwachs import PreDelay, VerificationWrapper, WatchingGuard


@dataclass(frozen=True)
class BdosRequest:
    """Abstract BDOS #113 parameter block emitted by the compatibility shim."""

    subfunction: str
    pid: int
    params: dict[str, Any]


@dataclass
class OpenHandle:
    handle_id: int
    pid: int
    path: str
    mode: str
    offset: int = 0


@dataclass(frozen=True)
class ByteRangeLock:
    lock_id: int
    pid: int
    handle_id: int
    path: str
    start: int
    length: int

    def overlaps(self, other: "ByteRangeLock") -> bool:
        if self.path != other.path:
            return False
        end_a = self.start + self.length
        end_b = other.start + other.length
        return self.start < end_b and other.start < end_a


@dataclass
class ProcessDescriptor:
    pid: int
    parent_pid: int | None
    psp_segment: int
    handles: set[int] = field(default_factory=set)
    locks: set[int] = field(default_factory=set)
    alive: bool = True


class PcModeKernel:
    """Deterministic clean-room compatibility shim over an abstract BDOS core."""

    def __init__(self, open_max: int = 255, lock_max: int = 255) -> None:
        if open_max < 1 or lock_max < 1:
            raise ValueError("open_max and lock_max must be >= 1")
        self.open_max = open_max
        self.lock_max = lock_max
        self._tick = 0
        self._next_pid = 1
        self._next_lock_id = 1
        self._free_handles: list[int] = list(range(open_max - 1, -1, -1))
        self._handles: dict[int, OpenHandle] = {}
        self._locks: dict[int, ByteRangeLock] = {}
        self._procs: dict[int, ProcessDescriptor] = {}
        self._storage: dict[str, bytearray] = {}
        self._bdos_log: list[BdosRequest] = []
        self._indos_pre: PreDelay[int] = PreDelay(0)
        self._indos_depth: int = 0
        self.guard = WatchingGuard("pcmode_guard", "NORMAL", "SAFE_FAULT")
        self.wrapper = VerificationWrapper(
            ("I_handle_conservation", "I_lock_conservation", "I_no_dangling_lock"),
            guard=self.guard,
        )
        self.fdr = Sha384FlightDataRecorder("fdr::pcmode:")

    @property
    def allocated_handle_count(self) -> int:
        return len(self._handles)

    @property
    def free_handle_count(self) -> int:
        return len(self._free_handles)

    @property
    def active_lock_count(self) -> int:
        return len(self._locks)

    @property
    def bdos_log(self) -> tuple[BdosRequest, ...]:
        return tuple(self._bdos_log)

    def _verify_tick(self, event: str, payload: dict[str, Any], abort_cond: bool = False, abort_reason: str = "") -> None:
        handle_bad = (len(self._handles) + len(self._free_handles)) != self.open_max
        lock_cap_bad = len(self._locks) > self.lock_max
        dangling_lock = any(
            (lk.pid not in self._procs) or (not self._procs[lk.pid].alive) or (lk.handle_id not in self._handles)
            for lk in self._locks.values()
        )
        self.wrapper.check(
            self._tick,
            {
                "I_handle_conservation": handle_bad,
                "I_lock_conservation": lock_cap_bad,
                "I_no_dangling_lock": dangling_lock,
            },
            abort_cond=abort_cond,
            abort_reason=abort_reason,
        )
        self.fdr.record(event, {"tick": self._tick, **payload})
        self._tick += 1

    def _emit_bdos(self, subfunction: str, pid: int, **params: Any) -> BdosRequest:
        req = BdosRequest(subfunction=subfunction, pid=pid, params=params)
        self._bdos_log.append(req)
        return req

    def begin_indos_section(self) -> int:
        """Advance PreDelay latch for InDOS re-entrancy tracking."""
        prev = self._indos_pre.step(self._indos_depth)
        self._indos_depth += 1
        return prev

    def end_indos_section(self) -> None:
        self._indos_depth = max(0, self._indos_depth - 1)
        self._indos_pre.step(self._indos_depth)

    def spawn_process(self, parent_pid: int | None = None, psp_segment: int = 0x1000) -> int:
        if parent_pid is not None and (parent_pid not in self._procs or not self._procs[parent_pid].alive):
            raise ValueError(f"invalid or terminated parent_pid: {parent_pid}")
        pid = self._next_pid
        self._next_pid += 1
        self._procs[pid] = ProcessDescriptor(pid=pid, parent_pid=parent_pid, psp_segment=psp_segment)
        self._emit_bdos("BDOS_P_EXEC", pid, parent_pid=parent_pid, psp=psp_segment)
        self._verify_tick("SPAWN", {"pid": pid, "parent_pid": parent_pid})
        return pid

    def open_file(self, pid: int, path: str, mode: str = "rw", create: bool = True) -> int:
        if self._indos_depth > 0:
            self._verify_tick("REENTRANT_REJECT", {"pid": pid, "path": path}, abort_cond=True, abort_reason="indos_reentrant_open")
            raise RuntimeError("Re-entrant file open rejected while InDOS flag is active")
        proc = self._require_live_proc(pid)
        if not self._free_handles:
            self._verify_tick("OPEN_EXHAUSTED", {"pid": pid, "path": path})
            raise OSError("Handle table exhausted (OPEN_MAX reached)")
        norm = path.upper()
        if norm not in self._storage:
            if not create:
                raise FileNotFoundError(norm)
            self._storage[norm] = bytearray()
        hid = self._free_handles.pop()
        self._handles[hid] = OpenHandle(handle_id=hid, pid=pid, path=norm, mode=mode)
        proc.handles.add(hid)
        self._emit_bdos("BDOS_F_OPEN", pid, handle=hid, path=norm, mode=mode)
        self._verify_tick("OPEN", {"pid": pid, "handle": hid, "path": norm})
        return hid

    def write_file(self, pid: int, handle_id: int, data: bytes) -> int:
        oh = self._require_handle(pid, handle_id)
        if "w" not in oh.mode:
            raise PermissionError("Handle not opened for write")
        # Enforce byte-range lock exclusion from other PIDs
        probe = ByteRangeLock(-1, pid, handle_id, oh.path, oh.offset, len(data))
        for lk in self._locks.values():
            if lk.pid != pid and lk.overlaps(probe):
                raise PermissionError(f"Write conflicts with lock {lk.lock_id} held by PID {lk.pid}")
        buf = self._storage[oh.path]
        end = oh.offset + len(data)
        if end > len(buf):
            buf.extend(b"\x00" * (end - len(buf)))
        buf[oh.offset : end] = data
        oh.offset = end
        self._emit_bdos("BDOS_F_WRITE", pid, handle=handle_id, count=len(data))
        self._verify_tick("WRITE", {"pid": pid, "handle": handle_id, "bytes": len(data)})
        return len(data)

    def read_file(self, pid: int, handle_id: int, count: int, offset: int | None = None) -> bytes:
        oh = self._require_handle(pid, handle_id)
        if offset is not None:
            oh.offset = max(0, offset)
        buf = self._storage[oh.path]
        chunk = bytes(buf[oh.offset : oh.offset + count])
        oh.offset += len(chunk)
        self._emit_bdos("BDOS_F_READ", pid, handle=handle_id, count=len(chunk))
        self._verify_tick("READ", {"pid": pid, "handle": handle_id, "bytes": len(chunk)})
        return chunk

    def lock_range(self, pid: int, handle_id: int, start: int, length: int) -> int:
        if start < 0 or length <= 0:
            raise ValueError("lock range requires start >= 0 and length > 0")
        oh = self._require_handle(pid, handle_id)
        if len(self._locks) >= self.lock_max:
            raise OSError("Lock table exhausted (LOCK_MAX reached)")
        candidate = ByteRangeLock(self._next_lock_id, pid, handle_id, oh.path, start, length)
        for existing in self._locks.values():
            if existing.overlaps(candidate):
                raise PermissionError(f"Lock conflict with lock {existing.lock_id} (PID {existing.pid})")
        self._next_lock_id += 1
        self._locks[candidate.lock_id] = candidate
        self._procs[pid].locks.add(candidate.lock_id)
        self._emit_bdos("BDOS_F_LOCK", pid, lock_id=candidate.lock_id, handle=handle_id, start=start, length=length)
        self._verify_tick("LOCK", {"pid": pid, "lock_id": candidate.lock_id})
        return candidate.lock_id

    def unlock_range(self, pid: int, lock_id: int) -> None:
        proc = self._require_live_proc(pid)
        lk = self._locks.get(lock_id)
        if lk is None or lk.pid != pid:
            raise KeyError(f"Lock {lock_id} not owned by PID {pid}")
        del self._locks[lock_id]
        proc.locks.discard(lock_id)
        self._emit_bdos("BDOS_F_UNLOCK", pid, lock_id=lock_id)
        self._verify_tick("UNLOCK", {"pid": pid, "lock_id": lock_id})

    def close_file(self, pid: int, handle_id: int) -> None:
        proc = self._require_live_proc(pid)
        self._require_handle(pid, handle_id)
        # Release any locks associated with this handle first (no dangling locks)
        to_release = [lid for lid, lk in self._locks.items() if lk.handle_id == handle_id]
        for lid in to_release:
            del self._locks[lid]
            proc.locks.discard(lid)
        del self._handles[handle_id]
        proc.handles.discard(handle_id)
        self._free_handles.append(handle_id)
        self._emit_bdos("BDOS_F_CLOSE", pid, handle=handle_id, auto_unlocked=len(to_release))
        self._verify_tick("CLOSE", {"pid": pid, "handle": handle_id})

    def exit_process(self, pid: int) -> dict[str, int]:
        """Terminate process and atomically reclaim all owned locks and handles."""
        proc = self._require_live_proc(pid)
        reclaimed_locks = len(proc.locks)
        for lid in list(proc.locks):
            self._locks.pop(lid, None)
        proc.locks.clear()

        reclaimed_handles = len(proc.handles)
        for hid in list(proc.handles):
            if hid in self._handles:
                del self._handles[hid]
                self._free_handles.append(hid)
        proc.handles.clear()
        proc.alive = False

        self._emit_bdos("BDOS_P_TERM", pid, reclaimed_handles=reclaimed_handles, reclaimed_locks=reclaimed_locks)
        self._verify_tick("EXIT", {"pid": pid, "reclaimed_handles": reclaimed_handles, "reclaimed_locks": reclaimed_locks})
        return {"reclaimed_handles": reclaimed_handles, "reclaimed_locks": reclaimed_locks}

    def _require_live_proc(self, pid: int) -> ProcessDescriptor:
        proc = self._procs.get(pid)
        if proc is None or not proc.alive:
            raise ValueError(f"PID {pid} is not active")
        return proc

    def _require_handle(self, pid: int, handle_id: int) -> OpenHandle:
        self._require_live_proc(pid)
        oh = self._handles.get(handle_id)
        if oh is None or oh.pid != pid:
            raise KeyError(f"Handle {handle_id} not owned by PID {pid}")
        return oh
