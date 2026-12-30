"""Clean-room FlexNet V1.3 NET: SVC & sm:/pi: locality firewall for HexNet-DRI.

Implements behavioral specifications of Digital Research FlexNet V1.3 (1987-1988)
and FlexOS Pipe / Shared-Memory Resource Manager locality rules cleanly on top of:
  - hexnet_dri.protocol (CPNetFrame, SecureChannel, FlexNetCapabilityTable)
  - kildall_core.halbwachs (NeverObserver, WatchingGuard, PreDelay, SinceObserver)

Key clean-room invariants enforced:
  - Write-once LOCLNAME (E_LNAMESET on any second write attempt)
  - Well-known FlexNet sockets: DRIRQSTR, DRISRVR, DRINAMES
  - Bounded NOIP (Number of Operations In Progress) memory pool (128 B/op, E_NO_OIP)
  - Uniform NET: SVCs: CONNECT (0xC1), AWAIT_CONNECT (0xC2), DG_SEND (0xC6),
    DG_RECEIVE (0x87), DISCONNECT (0xC3), CANCEL (0xC4), continuation reads
    (E_MOREDATA) over authenticated ChaCha20-Poly1305 CP/NET 1.0 frames
  - Halbwachs I5: never(sm_open_granted and mid != 0) enforced by SharedMemoryFirewall
    so remote/advisory nodes (such as llm::peer0 with mid != 0) can NEVER alias
    local x86::fcc0 sm: shared memory, while permitting authenticated pi: remote
    telemetry (including non-destructive A_NODESCT peeks)

Strictly advisory, non-clinical, non-flight-certified clean-room research module.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
import re
from typing import Any

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.halbwachs import NeverObserver, PreDelay, SinceObserver, WatchingGuard

from .protocol import (
    FMT_AEAD_DATA,
    MAX_AEAD_PLAINTEXT,
    AuthenticationError,
    CapabilityError,
    CPNetFrame,
    FlexNetCapabilityTable,
    HexNetProtocolError,
    NodeIdentity,
    NodeRegistry,
    ReplayError,
    SecureChannel,
)

# ---------------------------------------------------------------------------
# FlexNet V1.3 SVC function codes & well-known sockets
# ---------------------------------------------------------------------------

SVC_CONNECT = 0xC1
SVC_AWAIT_CONNECT = 0xC2
SVC_DISCONNECT = 0xC3
SVC_CANCEL = 0xC4
SVC_READ_MORE = 0xC5
SVC_DG_SEND = 0xC6
SVC_PIPE_TELEMETRY = 0xC8
SVC_DG_RECEIVE = 0x87

SOCKET_DRIRQSTR = "DRIRQSTR"
SOCKET_DRISRVR = "DRISRVR"
SOCKET_DRINAMES = "DRINAMES"
WELL_KNOWN_SOCKETS: frozenset[str] = frozenset({
    SOCKET_DRIRQSTR,
    SOCKET_DRISRVR,
    SOCKET_DRINAMES,
})

# Bounded NOIP (Number of Operations In Progress) fixed-pool parameters
NOIP_BYTES_PER_OP = 128
DEFAULT_NOIP_MAX = 32
DEFAULT_MAX_DATAGRAM = 256
SHMEM_DEVICE_TABLE_ID = 0x11
SHMEM_DESCRIPTOR_BYTES = 32

# Clean-room FlexNet / sm: error codes (aligned with dri_abi.yaml v1.1.0 -27..-32)
E_OK = 0
E_SM_REMOTE_DENIED = -27
E_LNAMESET = -28
E_NO_OIP = -29
E_CONFAIL = -30
E_MOREDATA = -31
E_REQTMO = -32
E_CANCELLED = -37
E_NOT_FOUND = -38
E_LOCKED = -39

_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
_SOCKET_RE = re.compile(r"^[A-Z0-9_]{1,16}$")


class FlexNetSvcError(HexNetProtocolError):
    """Structured clean-room FlexNet V1.3 SVC error carrying a canonical code."""

    def __init__(self, code: int, code_name: str, message: str) -> None:
        super().__init__(f"{code_name} ({code}): {message}")
        self.code = code
        self.code_name = code_name
        self.message = message


class LocalNameAlreadySetError(FlexNetSvcError):
    """Raised when LOCLNAME is written more than once (E_LNAMESET)."""

    def __init__(self, existing: str, attempted: str) -> None:
        super().__init__(
            E_LNAMESET,
            "E_LNAMESET",
            f"LOCLNAME already set to {existing!r}; refused overwrite with {attempted!r}",
        )


class NoipExhaustedError(FlexNetSvcError):
    """Raised when the bounded 128 B/op NOIP pool is full (E_NO_OIP)."""

    def __init__(self, active: int, limit: int) -> None:
        super().__init__(
            E_NO_OIP,
            "E_NO_OIP",
            f"NOIP pool exhausted ({active}/{limit} ops, {active * NOIP_BYTES_PER_OP} B cap)",
        )


class SharedMemoryLocalityError(FlexNetSvcError):
    """Raised when a remote process (mid != 0) attempts sm: shared-memory access."""

    def __init__(self, caller_name: str, mid: int, region: str) -> None:
        super().__init__(
            E_SM_REMOTE_DENIED,
            "E_SM_REMOTE_DENIED",
            f"sm: locality violation blocked for {caller_name!r} (mid={mid} != 0) on {region!r}",
        )


# ---------------------------------------------------------------------------
# Network Address Buffer (NAB) & bounded NOIP pool
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NetworkAddressBuffer:
    """Clean-room FlexNet V1.3 Network Address Buffer (NAB)."""

    node_name: str
    mid: int
    socket_name: str = SOCKET_DRISRVR
    node_id: int = 0
    flags: int = 0

    def __post_init__(self) -> None:
        if "\x00" in self.node_name or "\u2014" in self.node_name or not _NAME_RE.match(self.node_name):
            raise ValueError(f"invalid NAB node_name: {self.node_name!r}")
        if "\x00" in self.socket_name or "\u2014" in self.socket_name or not _SOCKET_RE.match(self.socket_name):
            raise ValueError(f"invalid NAB socket_name: {self.socket_name!r}")
        if not isinstance(self.mid, int) or isinstance(self.mid, bool) or not (0 <= self.mid <= 0xFFFF):
            raise ValueError(f"invalid NAB mid: {self.mid!r}")
        if not isinstance(self.node_id, int) or isinstance(self.node_id, bool) or not (0 <= self.node_id <= 0xFE):
            raise ValueError(f"invalid NAB node_id: {self.node_id!r}")

    @property
    def is_well_known(self) -> bool:
        return self.socket_name in WELL_KNOWN_SOCKETS

    @property
    def address_str(self) -> str:
        return f"{self.node_name}@{self.socket_name}#mid={self.mid}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_name": self.node_name,
            "mid": self.mid,
            "socket_name": self.socket_name,
            "node_id": self.node_id,
            "flags": self.flags,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "NetworkAddressBuffer":
        return cls(
            node_name=str(raw["node_name"]),
            mid=int(raw["mid"]),
            socket_name=str(raw.get("socket_name", SOCKET_DRISRVR)),
            node_id=int(raw.get("node_id", 0)),
            flags=int(raw.get("flags", 0)),
        )


@dataclass
class PendingOperation:
    """One 128-byte bounded slot inside the FlexNet NOIP operation pool."""

    op_id: int
    svc_code: int
    local_nab: NetworkAddressBuffer
    remote_nab: NetworkAddressBuffer | None
    state: str = "IN_PROGRESS"  # IN_PROGRESS | COMPLETED | CANCELLED | MOREDATA
    byte_footprint: int = NOIP_BYTES_PER_OP
    remaining_bytes: bytes = b""


class NoipPool:
    """Bounded NOIP memory pool charging exactly 128 bytes per active operation."""

    def __init__(self, noip_max: int = DEFAULT_NOIP_MAX) -> None:
        if not isinstance(noip_max, int) or isinstance(noip_max, bool) or noip_max < 1:
            raise ValueError(f"noip_max must be >= 1, got {noip_max!r}")
        self.noip_max = noip_max
        self._slots: dict[int, PendingOperation] = {}
        self._next_op_id = 1
        self._peak_active = 0
        self._total_allocated = 0
        self._total_rejected = 0
        self._total_cancelled = 0
        self.obs_noip_bound = NeverObserver("I6_never_exceed_noip_max")
        self.prev_active = PreDelay(0)

    @property
    def active_count(self) -> int:
        return len(self._slots)

    @property
    def active_bytes(self) -> int:
        return len(self._slots) * NOIP_BYTES_PER_OP

    @property
    def peak_active(self) -> int:
        return self._peak_active

    @property
    def peak_bytes(self) -> int:
        return self._peak_active * NOIP_BYTES_PER_OP

    @property
    def max_bytes(self) -> int:
        return self.noip_max * NOIP_BYTES_PER_OP

    @property
    def total_rejected(self) -> int:
        return self._total_rejected

    @property
    def total_cancelled(self) -> int:
        return self._total_cancelled

    def allocate(
        self,
        svc_code: int,
        local_nab: NetworkAddressBuffer,
        remote_nab: NetworkAddressBuffer | None = None,
        tick: int = 0,
    ) -> PendingOperation:
        self.prev_active.step(len(self._slots))
        if len(self._slots) >= self.noip_max:
            self._total_rejected += 1
            self.obs_noip_bound.observe(len(self._slots) > self.noip_max, tick)
            raise NoipExhaustedError(len(self._slots), self.noip_max)
        op_id = self._next_op_id
        self._next_op_id += 1
        op = PendingOperation(
            op_id=op_id,
            svc_code=svc_code,
            local_nab=local_nab,
            remote_nab=remote_nab,
        )
        self._slots[op_id] = op
        self._total_allocated += 1
        if len(self._slots) > self._peak_active:
            self._peak_active = len(self._slots)
        self.obs_noip_bound.observe(len(self._slots) > self.noip_max, tick)
        return op

    def get(self, op_id: int) -> PendingOperation | None:
        return self._slots.get(op_id)

    def release(self, op_id: int, state: str = "COMPLETED") -> PendingOperation | None:
        op = self._slots.pop(op_id, None)
        if op is not None:
            op.state = state
            if state == "CANCELLED":
                self._total_cancelled += 1
        return op

    def stats(self) -> dict[str, int | bool]:
        return {
            "noip_max": self.noip_max,
            "bytes_per_op": NOIP_BYTES_PER_OP,
            "max_bytes": self.max_bytes,
            "active_count": self.active_count,
            "active_bytes": self.active_bytes,
            "peak_active": self.peak_active,
            "peak_bytes": self.peak_bytes,
            "total_allocated": self._total_allocated,
            "total_rejected": self._total_rejected,
            "total_cancelled": self._total_cancelled,
            "invariant_ok": self.obs_noip_bound.ok,
        }


# ---------------------------------------------------------------------------
# sm: Shared-Memory Locality Firewall (Halbwachs I5: never(sm_open and mid != 0))
# ---------------------------------------------------------------------------


@dataclass
class ShmemDescriptor:
    """Clean-room 32-byte SHMEM descriptor managed by Pipe RM (table 0x11)."""

    key: int
    name: str
    size: int
    security: int = 0x0FFF  # RWEDMask WORLD|GROUP|OWNER
    user: int = 0
    group: int = 0
    ubuffer: bytearray = field(default_factory=bytearray)
    sbuffer: bytearray = field(default_factory=bytearray)
    semaphore_locked: bool = False
    open_pids: set[int] = field(default_factory=set)
    table_id: int = SHMEM_DEVICE_TABLE_ID
    descriptor_bytes: int = SHMEM_DESCRIPTOR_BYTES

    def __post_init__(self) -> None:
        if not self.ubuffer:
            self.ubuffer = bytearray(self.size)
        if not self.sbuffer:
            self.sbuffer = bytearray(self.size)


class SharedMemoryFirewall:
    """Enforces Halbwachs I5: never(sm_open_granted and mid != 0) on local sm: regions.

    Local processes on the host controller (mid == 0, e.g., x86::fcc0) may create,
    open, read, write, and close sm: shared-memory regions. Any remote or advisory
    node with mid != 0 (such as llm::peer0 with mid == 0x04) is unconditionally
    blocked with E_SM_REMOTE_DENIED (-27) and can never alias local sm: memory.
    """

    def __init__(self, host_node: str = "x86::fcc0", max_regions: int = 16) -> None:
        self.host_node = host_node
        self.max_regions = max(1, int(max_regions))
        self._regions: dict[str, ShmemDescriptor] = {}
        self._next_key = 1
        self._tick = 0
        self.obs_i5_locality = NeverObserver("I5_never_sm_open_remote")
        self.guard = WatchingGuard(
            name="sm_locality_firewall",
            nominal_mode="LOCAL_ONLY_ENFORCED",
            fallback_mode="REMOTE_SM_BLOCK_ALERT",
        )
        self.prev_blocked_count = PreDelay(0)
        self._blocked_attempts: list[dict[str, Any]] = []
        self._local_grants = 0

    @property
    def blocked_attempts(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._blocked_attempts)

    @property
    def local_grants(self) -> int:
        return self._local_grants

    def _enforce_local_mid(self, caller_name: str, mid: int, op: str, region_name: str) -> None:
        self._tick += 1
        self.prev_blocked_count.step(len(self._blocked_attempts))
        if not isinstance(mid, int) or isinstance(mid, bool) or mid != 0:
            self._blocked_attempts.append(
                {
                    "tick": self._tick,
                    "op": op,
                    "caller": caller_name,
                    "mid": mid,
                    "region": region_name,
                    "code": E_SM_REMOTE_DENIED,
                    "code_name": "E_SM_REMOTE_DENIED",
                }
            )
            # sm_open_granted is strictly False when mid != 0 -> I5 never violated
            self.obs_i5_locality.observe(False, self._tick)
            self.guard.step(
                abort_cond=True,
                reason=f"remote_sm_{op}_blocked:{caller_name}:mid={mid}",
            )
            raise SharedMemoryLocalityError(caller_name, mid, region_name)
        self.obs_i5_locality.observe(False, self._tick)

    def create_region(
        self,
        region_name: str,
        size: int,
        caller_name: str,
        mid: int,
        pid: int = 1,
        security: int = 0x0FFF,
    ) -> ShmemDescriptor:
        self._enforce_local_mid(caller_name, mid, "CREATE", region_name)
        if not region_name or "\x00" in region_name or "\u2014" in region_name:
            raise ValueError(f"invalid sm: region name: {region_name!r}")
        if size <= 0 or size > 65536:
            raise ValueError(f"sm: region size must be in 1..65536, got {size}")
        if region_name in self._regions:
            raise FlexNetSvcError(E_CONFAIL, "E_CONFAIL", f"sm: region already exists: {region_name!r}")
        if len(self._regions) >= self.max_regions:
            raise FlexNetSvcError(E_NO_OIP, "E_NO_OIP", f"sm: region table full ({self.max_regions})")
        desc = ShmemDescriptor(
            key=self._next_key,
            name=region_name,
            size=size,
            security=security,
            open_pids={pid},
        )
        self._next_key += 1
        self._regions[region_name] = desc
        self._local_grants += 1
        return desc

    def open_region(
        self,
        region_name: str,
        caller_name: str,
        mid: int,
        pid: int = 1,
    ) -> ShmemDescriptor:
        self._enforce_local_mid(caller_name, mid, "OPEN", region_name)
        desc = self._regions.get(region_name)
        if desc is None:
            raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"sm: region not found: {region_name!r}")
        desc.open_pids.add(pid)
        self._local_grants += 1
        return desc

    def write_region(
        self,
        region_name: str,
        data: bytes,
        caller_name: str,
        mid: int,
        offset: int = 0,
    ) -> int:
        self._enforce_local_mid(caller_name, mid, "WRITE", region_name)
        desc = self._regions.get(region_name)
        if desc is None:
            raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"sm: region not found: {region_name!r}")
        if desc.semaphore_locked:
            raise FlexNetSvcError(E_LOCKED, "E_LOCKED", f"sm: region {region_name!r} semaphore busy")
        if offset < 0 or offset + len(data) > desc.size:
            raise ValueError(f"sm: write out of bounds: offset={offset}, len={len(data)}, size={desc.size}")
        desc.semaphore_locked = True
        try:
            desc.sbuffer[offset : offset + len(data)] = data
            desc.ubuffer[offset : offset + len(data)] = data
        finally:
            desc.semaphore_locked = False
        return len(data)

    def read_region(
        self,
        region_name: str,
        caller_name: str,
        mid: int,
        offset: int = 0,
        length: int | None = None,
    ) -> bytes:
        self._enforce_local_mid(caller_name, mid, "READ", region_name)
        desc = self._regions.get(region_name)
        if desc is None:
            raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"sm: region not found: {region_name!r}")
        end = desc.size if length is None else offset + length
        if offset < 0 or end > desc.size or end < offset:
            raise ValueError(f"sm: read out of bounds: offset={offset}, end={end}, size={desc.size}")
        return bytes(desc.ubuffer[offset:end])

    def close_region(self, region_name: str, caller_name: str, mid: int, pid: int = 1) -> None:
        self._enforce_local_mid(caller_name, mid, "CLOSE", region_name)
        desc = self._regions.get(region_name)
        if desc is None:
            raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"sm: region not found: {region_name!r}")
        desc.open_pids.discard(pid)

    def delete_region(self, region_name: str, caller_name: str, mid: int) -> None:
        self._enforce_local_mid(caller_name, mid, "DELETE", region_name)
        if region_name not in self._regions:
            raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"sm: region not found: {region_name!r}")
        del self._regions[region_name]

    def status(self) -> dict[str, Any]:
        return {
            "host_node": self.host_node,
            "region_count": len(self._regions),
            "local_grants": self._local_grants,
            "remote_blocks": len(self._blocked_attempts),
            "i5_locality_ok": self.obs_i5_locality.ok,
            "guard_mode": self.guard.mode,
            "guard_preempt_count": self.guard.preempt_count,
            "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
        }


# ---------------------------------------------------------------------------
# FlexNet V1.3 NET: SVC Node & Fabric (over HexNet-DRI AEAD CP/NET 1.0)
# ---------------------------------------------------------------------------


@dataclass
class FlexNetConnection:
    """Active virtual circuit established via AWAIT_CONNECT (0xC2) / CONNECT (0xC1)."""

    conn_id: int
    local_nab: NetworkAddressBuffer
    remote_nab: NetworkAddressBuffer
    op_id: int
    connected: bool = True


@dataclass(frozen=True)
class PipeTelemetryPacket:
    """Authenticated pi: remote telemetry packet with non-destructive peek support."""

    seq: int
    sender_name: str
    sender_mid: int
    pipe_uri: str
    payload: dict[str, Any]
    frame_hex: str
    aead_verified: bool


class FlexNetSvcNode:
    """Clean-room FlexNet V1.3 NET: SVC endpoint paired with sm: firewall and pi: pipes."""

    def __init__(
        self,
        identity: NodeIdentity,
        flex_node: str,
        mid: int,
        capabilities: FlexNetCapabilityTable,
        noip_max: int = DEFAULT_NOIP_MAX,
        is_local_host: bool = False,
    ) -> None:
        self.identity = identity
        self.flex_node = flex_node
        self.mid = int(mid)
        self.capabilities = capabilities
        self.noip = NoipPool(noip_max=noip_max)
        self.shmem = SharedMemoryFirewall(host_node=identity.name) if is_local_host else None

        self._loclname: str | None = None
        self._tick = 0
        self.obs_loclname_once = NeverObserver("I6_never_mutate_loclname_twice")
        self.since_loclname_locked = SinceObserver("loclname_locked")
        self.guard = WatchingGuard(
            name=f"flexnet_svc_{flex_node}",
            nominal_mode="NET_READY",
            fallback_mode="NET_GUARD_ALERT",
        )
        self.prev_conn_count = PreDelay(0)

        # Pairwise authenticated AEAD channels keyed by peer node_name
        self._tx_channels: dict[str, SecureChannel] = {}
        self._rx_channels: dict[str, SecureChannel] = {}
        self._directory: dict[str, NetworkAddressBuffer] = {}

        # Active listeners, virtual circuits, datagram inbox, and pi: telemetry buffer
        self._listeners: dict[str, int] = {}  # socket_name -> op_id
        self._connections: dict[int, FlexNetConnection] = {}
        self._next_conn_id = 1
        self._dg_inbox: deque[tuple[NetworkAddressBuffer, bytes, CPNetFrame]] = deque()
        self._partial_reads: dict[int, bytes] = {}
        self._pi_queues: dict[str, deque[PipeTelemetryPacket]] = {}

    @property
    def loclname(self) -> str | None:
        return self._loclname

    def set_local_name(self, name: str) -> str:
        """Write-once FlexNet LOCLNAME setter; refuses any second write with E_LNAMESET."""
        self._tick += 1
        if "\x00" in name or "\u2014" in name or not _NAME_RE.match(name):
            raise ValueError(f"invalid LOCLNAME: {name!r}")
        if self._loclname is not None:
            # Refused mutation keeps I6 invariant intact (never mutated twice)
            self.obs_loclname_once.observe(False, self._tick)
            self.since_loclname_locked.observe(True, False)
            raise LocalNameAlreadySetError(self._loclname, name)
        self._loclname = name
        self.obs_loclname_once.observe(False, self._tick)
        self.since_loclname_locked.observe(True, True)
        return self._loclname

    def register_directory_entry(self, nab: NetworkAddressBuffer) -> None:
        """Register a NETNAMES.DAT / DRINAMES directory record."""
        key = f"{nab.node_name}@{nab.socket_name}"
        self._directory[key] = nab
        self._directory[nab.node_name] = nab

    def resolve_name(self, node_name: str, socket_name: str = SOCKET_DRISRVR) -> NetworkAddressBuffer:
        """Resolve a remote NAB via DRINAMES well-known name table."""
        exact = self._directory.get(f"{node_name}@{socket_name}")
        if exact is not None:
            return exact
        base = self._directory.get(node_name)
        if base is not None:
            return NetworkAddressBuffer(
                node_name=base.node_name,
                mid=base.mid,
                socket_name=socket_name,
                node_id=base.node_id,
                flags=base.flags,
            )
        raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"DRINAMES entry not found: {node_name}@{socket_name}")

    def attach_peer_channels(self, peer_name: str, tx_channel: SecureChannel, rx_channel: SecureChannel) -> None:
        self._tx_channels[peer_name] = tx_channel
        self._rx_channels[peer_name] = rx_channel

    def _seal_svc_frame(self, peer_name: str, svc_code: int, payload_obj: dict[str, Any]) -> tuple[CPNetFrame, int]:
        chan = self._tx_channels.get(peer_name)
        if chan is None:
            raise FlexNetSvcError(E_CONFAIL, "E_CONFAIL", f"no authenticated channel to {peer_name!r}")
        raw = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii")
        if len(raw) > MAX_AEAD_PLAINTEXT:
            raise ValueError(f"FlexNet SVC payload exceeds {MAX_AEAD_PLAINTEXT} B AEAD budget: {len(raw)} B")
        return chan.seal_frame(fnc=svc_code, plaintext=raw, fmt=FMT_AEAD_DATA)

    def _open_svc_frame(self, peer_name: str, frame: CPNetFrame | bytes) -> tuple[dict[str, Any], int, CPNetFrame]:
        chan = self._rx_channels.get(peer_name)
        if chan is None:
            raise FlexNetSvcError(E_CONFAIL, "E_CONFAIL", f"no authenticated RX channel from {peer_name!r}")
        pt, seq, verified = chan.open_frame(frame)
        return json.loads(pt.decode("ascii")), seq, verified

    # -- SVC 0xC2: AWAIT_CONNECT ---------------------------------------------

    def await_connect(self, socket_name: str = SOCKET_DRISRVR) -> PendingOperation:
        """FlexNet SVC 0xC2: allocate a 128 B NOIP slot awaiting an incoming CONNECT."""
        self._tick += 1
        local_name = self._loclname or self.identity.name
        local_nab = NetworkAddressBuffer(
            node_name=local_name,
            mid=self.mid,
            socket_name=socket_name,
            node_id=self.identity.node_id,
        )
        op = self.noip.allocate(SVC_AWAIT_CONNECT, local_nab=local_nab, tick=self._tick)
        self._listeners[socket_name] = op.op_id
        return op

    # -- SVC 0xC1: CONNECT ---------------------------------------------------

    def connect(
        self,
        peer: "FlexNetSvcNode",
        socket_name: str = SOCKET_DRISRVR,
        source_socket: str = SOCKET_DRIRQSTR,
    ) -> tuple[FlexNetConnection, FlexNetConnection, CPNetFrame]:
        """FlexNet SVC 0xC1: establish authenticated virtual circuit with peer's AWAIT_CONNECT."""
        self._tick += 1
        self.prev_conn_count.step(len(self._connections))
        local_name = self._loclname or self.identity.name
        local_nab = NetworkAddressBuffer(
            node_name=local_name,
            mid=self.mid,
            socket_name=source_socket,
            node_id=self.identity.node_id,
        )
        remote_nab = NetworkAddressBuffer(
            node_name=peer.loclname or peer.identity.name,
            mid=peer.mid,
            socket_name=socket_name,
            node_id=peer.identity.node_id,
        )
        client_op = self.noip.allocate(SVC_CONNECT, local_nab=local_nab, remote_nab=remote_nab, tick=self._tick)

        frame, _seq = self._seal_svc_frame(
            peer.identity.name,
            SVC_CONNECT,
            {"svc": SVC_CONNECT, "src": local_nab.to_dict(), "dst_sock": socket_name},
        )
        # Peer authenticates CP/NET AEAD frame and matches pending AWAIT_CONNECT listener
        body, _rseq, verified = peer._open_svc_frame(self.identity.name, frame.to_bytes())
        dst_sock = str(body["dst_sock"])
        listen_op_id = peer._listeners.pop(dst_sock, None)
        if listen_op_id is None:
            self.noip.release(client_op.op_id, state="FAILED")
            raise FlexNetSvcError(E_CONFAIL, "E_CONFAIL", f"peer {peer.identity.name} not listening on {dst_sock}")

        src_nab = NetworkAddressBuffer.from_dict(body["src"])
        peer_local_nab = NetworkAddressBuffer(
            node_name=peer.loclname or peer.identity.name,
            mid=peer.mid,
            socket_name=dst_sock,
            node_id=peer.identity.node_id,
        )
        client_conn = FlexNetConnection(
            conn_id=self._next_conn_id,
            local_nab=local_nab,
            remote_nab=remote_nab,
            op_id=client_op.op_id,
        )
        self._next_conn_id += 1
        self._connections[client_conn.conn_id] = client_conn

        peer_conn = FlexNetConnection(
            conn_id=peer._next_conn_id,
            local_nab=peer_local_nab,
            remote_nab=src_nab,
            op_id=listen_op_id,
        )
        peer._next_conn_id += 1
        peer._connections[peer_conn.conn_id] = peer_conn
        return client_conn, peer_conn, verified

    # -- SVC 0xC3: DISCONNECT ------------------------------------------------

    def disconnect(self, conn_id: int, peer: "FlexNetSvcNode | None" = None, peer_conn_id: int | None = None) -> None:
        """FlexNet SVC 0xC3: tear down virtual circuit and release its 128 B NOIP slot."""
        conn = self._connections.pop(conn_id, None)
        if conn is None:
            raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"connection {conn_id} not found")
        conn.connected = False
        self.noip.release(conn.op_id, state="COMPLETED")
        if peer is not None and peer_conn_id is not None:
            frame, _seq = self._seal_svc_frame(
                peer.identity.name,
                SVC_DISCONNECT,
                {"svc": SVC_DISCONNECT, "conn_id": peer_conn_id},
            )
            peer._open_svc_frame(self.identity.name, frame.to_bytes())
            pconn = peer._connections.pop(peer_conn_id, None)
            if pconn is not None:
                pconn.connected = False
                peer.noip.release(pconn.op_id, state="COMPLETED")

    # -- SVC 0xC4: CANCEL ----------------------------------------------------

    def cancel(self, op_id: int) -> int:
        """FlexNet SVC 0xC4: cancel an in-progress operation and free its 128 B NOIP slot."""
        op = self.noip.release(op_id, state="CANCELLED")
        if op is None:
            raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"NOIP op {op_id} not active")
        for sock, oid in list(self._listeners.items()):
            if oid == op_id:
                del self._listeners[sock]
        self._partial_reads.pop(op_id, None)
        return E_CANCELLED

    # -- SVC 0xC6: DG_SEND & SVC 0x87: DG_RECEIVE ----------------------------

    def dg_send(
        self,
        peer: "FlexNetSvcNode",
        data: bytes,
        dst_socket: str = SOCKET_DRISRVR,
        src_socket: str = SOCKET_DRIRQSTR,
    ) -> CPNetFrame:
        """FlexNet SVC 0xC6: send authenticated datagram inside bounded NOIP slot."""
        self._tick += 1
        if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
            raise ValueError("DG_SEND requires non-empty bytes")
        if len(data) > 128:
            raise ValueError(f"DG_SEND payload {len(data)} B exceeds 128 B single-frame limit")
        local_nab = NetworkAddressBuffer(
            node_name=self._loclname or self.identity.name,
            mid=self.mid,
            socket_name=src_socket,
            node_id=self.identity.node_id,
        )
        remote_nab = NetworkAddressBuffer(
            node_name=peer.loclname or peer.identity.name,
            mid=peer.mid,
            socket_name=dst_socket,
            node_id=peer.identity.node_id,
        )
        op = self.noip.allocate(SVC_DG_SEND, local_nab=local_nab, remote_nab=remote_nab, tick=self._tick)
        try:
            frame, _seq = self._seal_svc_frame(
                peer.identity.name,
                SVC_DG_SEND,
                {"svc": SVC_DG_SEND, "sock": dst_socket, "src_sock": src_socket, "hex": bytes(data).hex()},
            )
            body, _rseq, verified = peer._open_svc_frame(self.identity.name, frame.to_bytes())
            payload_bytes = bytes.fromhex(str(body["hex"]))
            sender_nab = NetworkAddressBuffer(
                node_name=local_nab.node_name,
                mid=local_nab.mid,
                socket_name=str(body["src_sock"]),
                node_id=self.identity.node_id,
            )
            peer._dg_inbox.append((sender_nab, payload_bytes, verified))
            return verified
        finally:
            self.noip.release(op.op_id, state="COMPLETED")

    def dg_receive(self, max_bytes: int = DEFAULT_MAX_DATAGRAM) -> tuple[int, bytes, NetworkAddressBuffer | None, int | None]:
        """FlexNet SVC 0x87: receive next datagram; returns E_MOREDATA if truncated."""
        self._tick += 1
        if max_bytes <= 0:
            raise ValueError("max_bytes must be > 0")
        if not self._dg_inbox:
            return E_REQTMO, b"", None, None
        local_nab = NetworkAddressBuffer(
            node_name=self._loclname or self.identity.name,
            mid=self.mid,
            socket_name=SOCKET_DRISRVR,
            node_id=self.identity.node_id,
        )
        op = self.noip.allocate(SVC_DG_RECEIVE, local_nab=local_nab, tick=self._tick)
        sender_nab, payload, _frame = self._dg_inbox.popleft()
        if len(payload) > max_bytes:
            head = payload[:max_bytes]
            self._partial_reads[op.op_id] = payload[max_bytes:]
            op.state = "MOREDATA"
            op.remaining_bytes = payload[max_bytes:]
            return E_MOREDATA, head, sender_nab, op.op_id
        self.noip.release(op.op_id, state="COMPLETED")
        return E_OK, payload, sender_nab, None

    def read_more(self, op_id: int, max_bytes: int = DEFAULT_MAX_DATAGRAM) -> tuple[int, bytes]:
        """Continuation read after E_MOREDATA; frees NOIP slot when drained."""
        if max_bytes <= 0:
            raise ValueError("max_bytes must be > 0")
        rem = self._partial_reads.get(op_id)
        if rem is None:
            raise FlexNetSvcError(E_NOT_FOUND, "E_NOT_FOUND", f"no E_MOREDATA continuation for op {op_id}")
        if len(rem) > max_bytes:
            chunk = rem[:max_bytes]
            self._partial_reads[op_id] = rem[max_bytes:]
            return E_MOREDATA, chunk
        del self._partial_reads[op_id]
        self.noip.release(op_id, state="COMPLETED")
        return E_OK, rem

    # -- Authenticated pi: Remote Telemetry (with non-destructive A_NODESCT peek) --

    def send_pipe_telemetry(
        self,
        peer: "FlexNetSvcNode",
        pipe_uri: str,
        telemetry: dict[str, Any],
        tamper_wire: bool = False,
    ) -> PipeTelemetryPacket:
        """Send authenticated remote pi: telemetry over AEAD CPNetFrame.

        Unlike sm: shared memory (hard-blocked for mid != 0), FlexOS Pipe RM
        explicitly permits remote pi: pipes subject to FlexNet capability checks
        and ChaCha20-Poly1305 AEAD verification.
        """
        self._tick += 1
        ok, reason = self.capabilities.authorize(self.flex_node, pipe_uri, "WRITE")
        if not ok:
            raise CapabilityError(reason)
        if ":pi:" not in pipe_uri and "::pi:" not in pipe_uri:
            raise CapabilityError(f"pipe_uri must target pi: device, got {pipe_uri!r}")

        local_nab = NetworkAddressBuffer(
            node_name=self._loclname or self.identity.name,
            mid=self.mid,
            socket_name=SOCKET_DRIRQSTR,
            node_id=self.identity.node_id,
        )
        op = self.noip.allocate(SVC_PIPE_TELEMETRY, local_nab=local_nab, tick=self._tick)
        try:
            frame, _seq = self._seal_svc_frame(
                peer.identity.name,
                SVC_PIPE_TELEMETRY,
                {"uri": pipe_uri, "mid": self.mid, "t": telemetry},
            )
            wire = frame.to_bytes()
            if tamper_wire:
                mut = bytearray(wire)
                mut[-1] ^= 0x01
                wire = bytes(mut)
            body, rseq, verified = peer._open_svc_frame(self.identity.name, wire)
            pkt = PipeTelemetryPacket(
                seq=rseq,
                sender_name=self.identity.name,
                sender_mid=int(body["mid"]),
                pipe_uri=str(body["uri"]),
                payload=dict(body["t"]),
                frame_hex=verified.to_hex(),
                aead_verified=True,
            )
            peer._pi_queues.setdefault(pkt.pipe_uri, deque()).append(pkt)
            return pkt
        finally:
            self.noip.release(op.op_id, state="COMPLETED")

    def receive_raw_pipe_frame(
        self,
        sender_name: str,
        raw_frame: bytes | CPNetFrame,
    ) -> PipeTelemetryPacket:
        """Verify and ingest a raw AEAD CPNetFrame carrying remote pi: telemetry."""
        body, rseq, verified = self._open_svc_frame(sender_name, raw_frame)
        pipe_uri = str(body["uri"])
        if "::pi:" not in pipe_uri:
            raise CapabilityError(f"pipe_uri must target pi: device, got {pipe_uri!r}")
        pkt = PipeTelemetryPacket(
            seq=rseq,
            sender_name=sender_name,
            sender_mid=int(body["mid"]),
            pipe_uri=pipe_uri,
            payload=dict(body["t"]),
            frame_hex=verified.to_hex(),
            aead_verified=True,
        )
        self._pi_queues.setdefault(pkt.pipe_uri, deque()).append(pkt)
        return pkt

    def peek_pipe_nodesct(self, pipe_uri: str) -> list[PipeTelemetryPacket]:
        """FlexOS pi: A_NODESCT non-destructive peek (zero queue mutation)."""
        return list(self._pi_queues.get(pipe_uri, ()))

    def read_pipe_telemetry(self, pipe_uri: str) -> PipeTelemetryPacket | None:
        """Consume next authenticated pi: telemetry packet from queue."""
        q = self._pi_queues.get(pipe_uri)
        if not q:
            return None
        return q.popleft()

    def status(self) -> dict[str, Any]:
        return {
            "node_name": self.identity.name,
            "flex_node": self.flex_node,
            "mid": self.mid,
            "loclname": self._loclname,
            "loclname_locked": self.since_loclname_locked.active,
            "i6_loclname_ok": self.obs_loclname_once.ok,
            "noip": self.noip.stats(),
            "active_connections": len(self._connections),
            "pending_listeners": sorted(self._listeners.keys()),
            "shmem": self.shmem.status() if self.shmem is not None else None,
            "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
        }


def build_default_flexnet_fabric(
    noip_max: int = DEFAULT_NOIP_MAX,
    seed_prefix: bytes = b"kildall-flexnet-svc-v1",
) -> tuple[dict[str, FlexNetSvcNode], FlexNetCapabilityTable, NodeRegistry]:
    """Build an authenticated 4-node FlexNet V1.3 SVC + sm:/pi: locality fabric.

    Nodes:
      - x86::fcc0   (mid=0x00, local host owning sm: SharedMemoryFirewall)
      - z80::sensor0 (mid=0x01, remote sensor)
      - m68k::act0  (mid=0x03, remote actuator)
      - llm::peer0  (mid=0x04, remote advisory peer; sm: blocked, pi: allowed)
    """
    specs = (
        (0x02, "x86::fcc0", "x86", "x86", 0x00, True),
        (0x01, "z80::sensor0", "z80", "z80", 0x01, False),
        (0x03, "m68k::act0", "m68k", "m68k", 0x03, False),
        (0x04, "llm::peer0", "llm", "llm", 0x04, False),
    )
    registry = NodeRegistry()
    caps = FlexNetCapabilityTable()
    # Explicit pi: remote telemetry capabilities (default-deny everything else)
    caps.grant("llm", r"x86::pi:\telemetry\*", {"READ", "WRITE"})
    caps.grant("z80", r"x86::pi:\telemetry\*", {"WRITE"})
    caps.grant("m68k", r"x86::pi:\telemetry\*", {"READ", "WRITE"})
    caps.grant("x86", r"x86::pi:\telemetry\*", {"READ", "WRITE"})

    nodes: dict[str, FlexNetSvcNode] = {}
    for nid, name, flex_node, arch, mid, is_host in specs:
        ident = NodeIdentity.from_seed(nid, name, arch, seed_prefix + b"|" + name.encode("ascii"))
        registry.register(ident.registration())
        node = FlexNetSvcNode(
            identity=ident,
            flex_node=flex_node,
            mid=mid,
            capabilities=caps,
            noip_max=noip_max,
            is_local_host=is_host,
        )
        nodes[name] = node

    # Pairwise directional ChaCha20-Poly1305 channels + DRINAMES directory seeding
    names = list(nodes.keys())
    for src_name in names:
        src = nodes[src_name]
        for dst_name in names:
            dst = nodes[dst_name]
            src.register_directory_entry(
                NetworkAddressBuffer(
                    node_name=dst_name,
                    mid=dst.mid,
                    socket_name=SOCKET_DRISRVR,
                    node_id=dst.identity.node_id,
                )
            )
            if src_name == dst_name:
                continue
            dst_reg = registry.get_by_name(dst_name)
            assert dst_reg is not None
            shared = src.identity.shared_secret_with(dst_reg)
            tx = SecureChannel(src.identity.node_id, dst.identity.node_id, shared)
            rx = SecureChannel(dst.identity.node_id, src.identity.node_id, shared)
            src.attach_peer_channels(dst_name, tx_channel=tx, rx_channel=rx)

    return nodes, caps, registry


__all__ = [
    "CONSTITUTIONAL_INVARIANTS",
    "DEFAULT_MAX_DATAGRAM",
    "DEFAULT_NOIP_MAX",
    "E_CANCELLED",
    "E_CONFAIL",
    "E_LNAMESET",
    "E_LOCKED",
    "E_MOREDATA",
    "E_NO_OIP",
    "E_NOT_FOUND",
    "E_OK",
    "E_REQTMO",
    "E_SM_REMOTE_DENIED",
    "NOIP_BYTES_PER_OP",
    "SHMEM_DESCRIPTOR_BYTES",
    "SHMEM_DEVICE_TABLE_ID",
    "SOCKET_DRINAMES",
    "SOCKET_DRIRQSTR",
    "SOCKET_DRISRVR",
    "SVC_AWAIT_CONNECT",
    "SVC_CANCEL",
    "SVC_CONNECT",
    "SVC_DG_RECEIVE",
    "SVC_DG_SEND",
    "SVC_DISCONNECT",
    "SVC_PIPE_TELEMETRY",
    "SVC_READ_MORE",
    "WELL_KNOWN_SOCKETS",
    "FlexNetConnection",
    "FlexNetSvcError",
    "FlexNetSvcNode",
    "LocalNameAlreadySetError",
    "NetworkAddressBuffer",
    "NoipExhaustedError",
    "NoipPool",
    "PendingOperation",
    "PipeTelemetryPacket",
    "SharedMemoryFirewall",
    "SharedMemoryLocalityError",
    "ShmemDescriptor",
    "build_default_flexnet_fabric",
]
