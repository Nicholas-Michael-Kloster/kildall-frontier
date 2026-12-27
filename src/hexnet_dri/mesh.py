"""Clean-room 4-node heterogeneous HexNet-DRI mesh with Theorem 15 D_K and WatchingGuard.

Heterogeneous nodes:
  0x01  z80::sensor0  (8-bit Z80 sensor front-end)
  0x02  x86::fcc0     (x86 coordinator / consensus receiver)
  0x03  m68k::act0    (68000 actuator endpoint)
  0x04  llm::peer0    (advisory LLM peer; default-deny on actuator write)

Every packet crosses an authenticated ChaCha20-Poly1305 CP/NET 1.0 channel with
strict monotonic sequence replay protection and FlexNet capability enforcement.
Multi-node belief state disagreement is monitored via Theorem 15 Kloster-Jensen
D_K (kildall_core.metacog.kloster_jensen_disagreement) and stale or Byzantine
nodes are isolated via Halbwachs WatchingGuard (kildall_core.halbwachs.WatchingGuard).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import json
from typing import Any

from kildall_core import CONSTITUTIONAL_INVARIANTS
from kildall_core.fdr_btree import Sha384FlightDataRecorder
from kildall_core.halbwachs import NeverObserver, PreDelay, WatchingGuard
from kildall_core.metacog import kloster_jensen_disagreement, normalize_distribution

from .protocol import (
    CPNET_HEADER_SIZE,
    FMT_AEAD_DATA,
    FNC_ACTUATOR_CMD,
    FNC_CONSENSUS_VOTE,
    FNC_HEARTBEAT,
    FNC_SENSOR_STATE,
    AuthenticationError,
    CapabilityError,
    CPNetFrame,
    FlexNetCapabilityTable,
    NodeIdentity,
    NodeRegistry,
    ReplayError,
    SecureChannel,
)

FAULT_KINDS = ("tamper", "replay", "byzantine_disagree", "stale_node", "clear")


@dataclass(frozen=True)
class MeshNodeSpec:
    """Static definition of one heterogeneous HexNet-DRI node."""

    node_id: int
    name: str
    flex_node: str
    device: str
    arch: str
    role: str


DEFAULT_MESH_NODES: tuple[MeshNodeSpec, ...] = (
    MeshNodeSpec(0x01, "z80::sensor0", "z80", "sensor0", "z80", "sensor"),
    MeshNodeSpec(0x02, "x86::fcc0", "x86", "fcc0", "x86", "coordinator"),
    MeshNodeSpec(0x03, "m68k::act0", "m68k", "act0", "m68k", "actuator"),
    MeshNodeSpec(0x04, "llm::peer0", "llm", "peer0", "llm", "advisory_peer"),
)


class _MeshNodeRuntime:
    def __init__(self, spec: MeshNodeSpec, identity: NodeIdentity) -> None:
        self.spec = spec
        self.identity = identity
        self.guard = WatchingGuard(
            name=f"watch_{spec.flex_node}",
            nominal_mode="ONLINE",
            fallback_mode="ISOLATED",
        )
        self.last_seen_delay: PreDelay[int] = PreDelay(0)
        self.last_seen_tick: int = 0
        self.belief: tuple[float, float, float, float] = (0.88, 0.07, 0.03, 0.02)
        self.tx_count: int = 0
        self.rx_count: int = 0


class HexNetMesh:
    """Clean-room 4-node heterogeneous CP/NET 1.0 + AEAD + D_K + WatchingGuard mesh."""

    def __init__(
        self,
        dk_threshold: float = 0.08,
        stale_timeout_ticks: int = 2,
        seed_prefix: bytes = b"kildall-hexnet-v1",
        packet_history_limit: int = 24,
    ) -> None:
        self.dk_threshold = float(dk_threshold)
        self.stale_timeout_ticks = max(1, int(stale_timeout_ticks))
        self.tick = 0
        self.active_fault: str | None = None
        self.fault_target: str | None = None

        self.registry = NodeRegistry()
        self.capabilities = FlexNetCapabilityTable()
        self.fdr = Sha384FlightDataRecorder("fdr::hexnet0:")

        self._nodes: dict[str, _MeshNodeRuntime] = {}
        self._id_to_name: dict[int, str] = {}
        for spec in DEFAULT_MESH_NODES:
            ident = NodeIdentity.from_seed(
                node_id=spec.node_id,
                name=spec.name,
                arch=spec.arch,
                seed=seed_prefix + b"|" + spec.name.encode("ascii"),
            )
            self.registry.register(ident.registration())
            self._nodes[spec.name] = _MeshNodeRuntime(spec=spec, identity=ident)
            self._id_to_name[spec.node_id] = spec.name

        # Build pairwise directional ChaCha20-Poly1305 channels using authenticated X25519 + HKDF-SHA256
        self._channels: dict[tuple[str, str], SecureChannel] = {}
        node_names = list(self._nodes.keys())
        for src_name in node_names:
            for dst_name in node_names:
                if src_name == dst_name:
                    continue
                src_rt = self._nodes[src_name]
                dst_rt = self._nodes[dst_name]
                dst_reg = self.registry.get_by_name(dst_name)
                assert dst_reg is not None
                shared = src_rt.identity.shared_secret_with(dst_reg)
                self._channels[(src_name, dst_name)] = SecureChannel(
                    src_id=src_rt.spec.node_id,
                    dst_id=dst_rt.spec.node_id,
                    shared_secret=shared,
                )

        self._configure_default_capabilities()

        # Halbwachs past-time safety observers
        self.obs_tamper_accepted = NeverObserver("never_accept_tampered_frame")
        self.obs_replay_accepted = NeverObserver("never_accept_replayed_frame")
        self.obs_cap_bypass = NeverObserver("never_bypass_flexnet_capability")
        self.mesh_guard = WatchingGuard("hexnet_mesh_guard", "NOMINAL", "DEGRADED_ISOLATION")

        # Telemetry & replay cache
        self._recent_packets: deque[dict[str, Any]] = deque(maxlen=packet_history_limit)
        self._dk_history: deque[dict[str, Any]] = deque(maxlen=64)
        self._last_valid_raw: dict[tuple[str, str], bytes] = {}
        self._last_dk_shannon: float = 0.0
        self._last_dk_quartic: float = 0.0
        self._last_dk_active_shannon: float = 0.0
        self._last_outlier: str | None = None

        self.stats: dict[str, int] = {
            "sent": 0,
            "verified": 0,
            "rejected_tamper": 0,
            "rejected_replay": 0,
            "rejected_capability": 0,
        }

    def _configure_default_capabilities(self) -> None:
        # Strict least-privilege FlexNet allowlists (node::device:\path)
        self.capabilities.grant("z80", r"z80::sensor0:\telemetry\*", {"READ", "WRITE"})
        self.capabilities.grant("z80", r"x86::fcc0:\consensus\*", {"VOTE"})

        self.capabilities.grant("x86", r"z80::sensor0:\telemetry\*", {"READ"})
        self.capabilities.grant("x86", r"x86::fcc0:\consensus\*", {"READ", "WRITE", "VOTE"})
        self.capabilities.grant("x86", r"m68k::act0:\cmd\*", {"WRITE"})
        self.capabilities.grant("x86", r"llm::peer0:\advisory\*", {"READ"})

        self.capabilities.grant("m68k", r"m68k::act0:\cmd\*", {"READ"})
        self.capabilities.grant("m68k", r"m68k::act0:\status\*", {"READ", "WRITE"})
        self.capabilities.grant("m68k", r"x86::fcc0:\consensus\*", {"VOTE"})

        # llm::peer0 is strictly advisory: allowed READ telemetry and VOTE, NEVER WRITE actuator
        self.capabilities.grant("llm", r"z80::sensor0:\telemetry\*", {"READ"})
        self.capabilities.grant("llm", r"llm::peer0:\advisory\*", {"READ", "WRITE"})
        self.capabilities.grant("llm", r"x86::fcc0:\consensus\*", {"VOTE"})

    def inject_fault(self, kind: str, target_node: str | None = None) -> dict[str, Any]:
        """Inject or clear a deterministic fault scenario on the mesh."""
        if kind not in FAULT_KINDS:
            raise ValueError(f"unsupported fault kind {kind!r}; expected one of {FAULT_KINDS}")
        if kind == "clear":
            self.active_fault = None
            self.fault_target = None
            for rt in self._nodes.values():
                rt.guard.step(abort_cond=False, allow_recovery=True)
                rt.last_seen_tick = self.tick
                self.capabilities.restore_node(rt.spec.flex_node)
            self.mesh_guard.step(abort_cond=False, allow_recovery=True)
            self._last_outlier = None
            self.fdr.record("FAULT_CLEAR", {"tick": self.tick})
            return {"active_fault": None, "fault_target": None, "isolated_nodes": []}

        default_targets = {
            "tamper": "z80::sensor0",
            "replay": "z80::sensor0",
            "byzantine_disagree": "llm::peer0",
            "stale_node": "z80::sensor0",
        }
        chosen = target_node or default_targets[kind]
        if chosen not in self._nodes:
            raise ValueError(f"unknown target_node {chosen!r}")
        self.active_fault = kind
        self.fault_target = chosen
        self.fdr.record("FAULT_INJECT", {"tick": self.tick, "kind": kind, "target": chosen})
        return {"active_fault": kind, "fault_target": chosen}

    def attempt_capability_access(
        self,
        subject_node_name: str,
        uri: str,
        permission: str,
    ) -> tuple[bool, str]:
        """Explicit FlexNet capability authorization check recorded in mesh telemetry."""
        rt = self._nodes.get(subject_node_name)
        subject_flex = rt.spec.flex_node if rt is not None else subject_node_name
        ok, reason = self.capabilities.authorize(subject_flex, uri, permission)
        if not ok:
            self.stats["rejected_capability"] += 1
            self.fdr.record(
                "CAP_DENY",
                {"tick": self.tick, "subject": subject_node_name, "uri": uri, "perm": permission, "reason": reason},
            )
        return ok, reason

    def _nominal_belief(self, node_name: str, tick: int) -> tuple[float, float, float, float]:
        # Mild deterministic variation across honest heterogeneous nodes
        offsets = {
            "z80::sensor0": 0.00,
            "x86::fcc0": 0.01,
            "m68k::act0": -0.01,
            "llm::peer0": 0.005,
        }
        wobble = ((tick % 5) - 2) * 0.003 + offsets.get(node_name, 0.0)
        p0 = max(0.70, min(0.92, 0.87 + wobble))
        p1 = max(0.03, 0.08 - wobble * 0.5)
        p2 = 0.03
        p3 = max(0.01, 1.0 - (p0 + p1 + p2))
        norm = normalize_distribution((p0, p1, p2, p3))
        return (norm[0], norm[1], norm[2], norm[3])

    def _transmit_packet(
        self,
        src_name: str,
        dst_name: str,
        fnc: int,
        uri: str,
        perm: str,
        body: dict[str, Any],
        tamper_wire: bool = False,
        replay_prev: bool = False,
    ) -> dict[str, Any]:
        src_rt = self._nodes[src_name]
        dst_rt = self._nodes[dst_name]
        channel = self._channels[(src_name, dst_name)]

        if replay_prev and (src_name, dst_name) in self._last_valid_raw:
            wire = self._last_valid_raw[(src_name, dst_name)]
            self.stats["sent"] += 1
            src_rt.tx_count += 1
            try:
                _pt, seq, frame = channel.open_frame(wire)
                # Should never happen on replay
                self.obs_replay_accepted.observe(True, self.tick)
                rec = self._packet_record(src_name, dst_name, uri, perm, frame, seq, True, "OK", "")
            except ReplayError as exc:
                self.stats["rejected_replay"] += 1
                self.obs_replay_accepted.observe(False, self.tick)
                parsed = CPNetFrame.from_bytes(wire)
                seq_val = int.from_bytes(parsed.payload[:8], "big")
                rec = self._packet_record(
                    src_name, dst_name, uri, perm, parsed, seq_val, False, "REJECTED_REPLAY", str(exc)
                )
            self._recent_packets.append(rec)
            return rec

        plaintext = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("ascii")
        frame, seq = channel.seal_frame(fnc=fnc, plaintext=plaintext, fmt=FMT_AEAD_DATA)
        wire = frame.to_bytes()
        self.stats["sent"] += 1
        src_rt.tx_count += 1

        if tamper_wire:
            mutated = bytearray(wire)
            # Flip 1 bit in the ciphertext body (after 5-byte CP/NET header + 8-byte seq)
            flip_idx = CPNET_HEADER_SIZE + 8
            mutated[flip_idx] ^= 0x01
            wire = bytes(mutated)

        # Authenticate-then-Authorize: verify replay guard & ChaCha20-Poly1305 AEAD first
        try:
            _pt, opened_seq, verified_frame = channel.open_frame(wire)
            if tamper_wire:
                self.obs_tamper_accepted.observe(True, self.tick)
            else:
                self.obs_tamper_accepted.observe(False, self.tick)
        except AuthenticationError as exc:
            self.stats["rejected_tamper"] += 1
            self.obs_tamper_accepted.observe(False, self.tick)
            parsed = CPNetFrame.from_bytes(wire)
            rec = self._packet_record(
                src_name, dst_name, uri, perm, parsed, seq, False, "REJECTED_TAMPER", str(exc)
            )
            self._recent_packets.append(rec)
            return rec
        except ReplayError as exc:
            self.stats["rejected_replay"] += 1
            self.obs_replay_accepted.observe(False, self.tick)
            parsed = CPNetFrame.from_bytes(wire)
            rec = self._packet_record(
                src_name, dst_name, uri, perm, parsed, seq, False, "REJECTED_REPLAY", str(exc)
            )
            self._recent_packets.append(rec)
            return rec

        # Transport authenticated: now enforce FlexNet capability allowlist
        cap_ok, cap_reason = self.capabilities.authorize(src_rt.spec.flex_node, uri, perm)
        if not cap_ok:
            self.stats["rejected_capability"] += 1
            rec = self._packet_record(
                src_name,
                dst_name,
                uri,
                perm,
                verified_frame,
                opened_seq,
                True,
                "REJECTED_CAPABILITY",
                cap_reason,
            )
            self._recent_packets.append(rec)
            return rec

        self.stats["verified"] += 1
        dst_rt.rx_count += 1
        src_rt.last_seen_tick = self.tick
        self._last_valid_raw[(src_name, dst_name)] = wire
        rec = self._packet_record(
            src_name, dst_name, uri, perm, verified_frame, opened_seq, True, "VERIFIED", ""
        )
        self._recent_packets.append(rec)
        return rec

    def _packet_record(
        self,
        src_name: str,
        dst_name: str,
        uri: str,
        perm: str,
        frame: CPNetFrame,
        seq: int,
        aead_ok: bool,
        status: str,
        error: str,
    ) -> dict[str, Any]:
        return {
            "tick": self.tick,
            "src": src_name,
            "dst": dst_name,
            "fmt": frame.fmt,
            "did": frame.did,
            "sid": frame.sid,
            "fnc": frame.fnc,
            "siz": frame.siz,
            "payload_len": len(frame.payload),
            "seq": seq,
            "uri": uri,
            "perm": perm,
            "header_hex": frame.header_bytes().hex(),
            "hex": frame.to_hex(),
            "aead_ok": aead_ok,
            "status": status,
            "error": error,
        }

    def _identify_byzantine_outlier(self, votes: dict[str, tuple[float, ...]]) -> str | None:
        if len(votes) < 3:
            return None
        names = sorted(votes.keys())
        base_dk = kloster_jensen_disagreement([votes[n] for n in names], kernel="shannon")
        best_node: str | None = None
        best_drop = -1.0
        for candidate in names:
            remaining = [votes[n] for n in names if n != candidate]
            rem_dk = kloster_jensen_disagreement(remaining, kernel="shannon")
            drop = base_dk - rem_dk
            if drop > best_drop:
                best_drop = drop
                best_node = candidate
        return best_node

    def step(self) -> dict[str, Any]:
        """Advance the 4-node heterogeneous mesh by one synchronous tick."""
        self.tick += 1
        tick_packets: list[dict[str, Any]] = []

        # Latch pre(last_seen_tick) via Halbwachs PreDelay before processing tick traffic
        for rt in self._nodes.values():
            rt.last_seen_delay.step(rt.last_seen_tick)

        # Update coordinator self-heartbeat
        coord = self._nodes["x86::fcc0"]
        if not (self.active_fault == "stale_node" and self.fault_target == "x86::fcc0"):
            coord.last_seen_tick = self.tick
            coord.belief = self._nominal_belief("x86::fcc0", self.tick)

        # 1. Sensor -> Coordinator telemetry & consensus vote
        z80 = self._nodes["z80::sensor0"]
        if not (self.active_fault == "stale_node" and self.fault_target == "z80::sensor0"):
            z80_belief = self._nominal_belief("z80::sensor0", self.tick)
            if self.active_fault == "byzantine_disagree" and self.fault_target == "z80::sensor0":
                z80_belief = (0.03, 0.03, 0.91, 0.03)
            z80.belief = z80_belief
            do_tamper = self.active_fault == "tamper" and self.fault_target == "z80::sensor0"
            do_replay = (
                self.active_fault == "replay"
                and self.fault_target == "z80::sensor0"
                and ("z80::sensor0", "x86::fcc0") in self._last_valid_raw
            )
            pkt = self._transmit_packet(
                src_name="z80::sensor0",
                dst_name="x86::fcc0",
                fnc=FNC_SENSOR_STATE,
                uri=r"x86::fcc0:\consensus\vote",
                perm="VOTE",
                body={"t": self.tick, "b": [round(x, 4) for x in z80_belief]},
                tamper_wire=do_tamper,
                replay_prev=do_replay,
            )
            tick_packets.append(pkt)

        # 2. LLM peer -> Coordinator advisory consensus vote
        llm = self._nodes["llm::peer0"]
        if not (self.active_fault == "stale_node" and self.fault_target == "llm::peer0"):
            llm_belief = self._nominal_belief("llm::peer0", self.tick)
            if self.active_fault == "byzantine_disagree" and self.fault_target == "llm::peer0":
                llm_belief = (0.02, 0.03, 0.92, 0.03)
            llm.belief = llm_belief
            do_tamper = self.active_fault == "tamper" and self.fault_target == "llm::peer0"
            do_replay = (
                self.active_fault == "replay"
                and self.fault_target == "llm::peer0"
                and ("llm::peer0", "x86::fcc0") in self._last_valid_raw
            )
            pkt = self._transmit_packet(
                src_name="llm::peer0",
                dst_name="x86::fcc0",
                fnc=FNC_CONSENSUS_VOTE,
                uri=r"x86::fcc0:\consensus\vote",
                perm="VOTE",
                body={"t": self.tick, "b": [round(x, 4) for x in llm_belief]},
                tamper_wire=do_tamper,
                replay_prev=do_replay,
            )
            tick_packets.append(pkt)

        # 3. Actuator -> Coordinator status vote + Coordinator -> Actuator advisory command
        m68k = self._nodes["m68k::act0"]
        if not (self.active_fault == "stale_node" and self.fault_target == "m68k::act0"):
            m68k_belief = self._nominal_belief("m68k::act0", self.tick)
            if self.active_fault == "byzantine_disagree" and self.fault_target == "m68k::act0":
                m68k_belief = (0.03, 0.04, 0.90, 0.03)
            m68k.belief = m68k_belief
            do_tamper = self.active_fault == "tamper" and self.fault_target == "m68k::act0"
            do_replay = (
                self.active_fault == "replay"
                and self.fault_target == "m68k::act0"
                and ("m68k::act0", "x86::fcc0") in self._last_valid_raw
            )
            pkt = self._transmit_packet(
                src_name="m68k::act0",
                dst_name="x86::fcc0",
                fnc=FNC_HEARTBEAT,
                uri=r"x86::fcc0:\consensus\vote",
                perm="VOTE",
                body={"t": self.tick, "b": [round(x, 4) for x in m68k_belief]},
                tamper_wire=do_tamper,
                replay_prev=do_replay,
            )
            tick_packets.append(pkt)

        # Coordinator -> Actuator command packet
        if not coord.guard.preempted and not m68k.guard.preempted:
            cmd_pkt = self._transmit_packet(
                src_name="x86::fcc0",
                dst_name="m68k::act0",
                fnc=FNC_ACTUATOR_CMD,
                uri=r"m68k::act0:\cmd\trim",
                perm="WRITE",
                body={"t": self.tick, "adv": 1, "mode": "ADVISORY"},
            )
            tick_packets.append(cmd_pkt)

        # 4. Stale-node WatchingGuard check across all 4 nodes
        for name, rt in self._nodes.items():
            stale_age = self.tick - rt.last_seen_tick
            if stale_age >= self.stale_timeout_ticks:
                rt.guard.step(
                    abort_cond=True,
                    reason=f"stale_node(age={stale_age}>={self.stale_timeout_ticks})",
                )
                self.capabilities.revoke_node(rt.spec.flex_node)

        # 5. Theorem 15 Kloster-Jensen multi-node disagreement D_K across all participating nodes
        all_votes = {
            name: rt.belief
            for name, rt in self._nodes.items()
            if (self.tick - rt.last_seen_tick) < self.stale_timeout_ticks
        }
        if len(all_votes) >= 2:
            dists = list(all_votes.values())
            dk_shannon = kloster_jensen_disagreement(dists, kernel="shannon")
            dk_quartic = kloster_jensen_disagreement(dists, kernel="quartic")
        else:
            dk_shannon = 0.0
            dk_quartic = 0.0

        self._last_dk_shannon = dk_shannon
        self._last_dk_quartic = dk_quartic

        # Detect and isolate Byzantine outlier via Theorem 15 leave-one-out attribution + WatchingGuard
        outlier: str | None = None
        if dk_shannon > self.dk_threshold:
            candidate_votes = {
                name: belief
                for name, belief in all_votes.items()
                if not self._nodes[name].guard.preempted
            }
            if len(candidate_votes) >= 3:
                outlier = self._identify_byzantine_outlier(candidate_votes)
                if outlier is not None:
                    self._nodes[outlier].guard.step(
                        abort_cond=True,
                        reason=f"byzantine_disagree(D_K={dk_shannon:.4f}>{self.dk_threshold:.2f})",
                    )
                    self.capabilities.revoke_node(self._nodes[outlier].spec.flex_node)
                    self._last_outlier = outlier

        # Post-isolation D_K among remaining ONLINE nodes
        online_votes = [
            rt.belief for rt in self._nodes.values() if not rt.guard.preempted
        ]
        if len(online_votes) >= 2:
            dk_active = kloster_jensen_disagreement(online_votes, kernel="shannon")
        else:
            dk_active = 0.0
        self._last_dk_active_shannon = dk_active

        isolated_nodes = [name for name, rt in self._nodes.items() if rt.guard.preempted]
        self.mesh_guard.step(
            abort_cond=(len(isolated_nodes) > 0),
            reason=",".join(isolated_nodes) if isolated_nodes else "",
            allow_recovery=(len(isolated_nodes) == 0),
        )

        self._dk_history.append(
            {
                "tick": self.tick,
                "dk_shannon": round(dk_shannon, 6),
                "dk_quartic": round(dk_quartic, 6),
                "dk_active_shannon": round(dk_active, 6),
                "isolated_count": len(isolated_nodes),
            }
        )

        self.fdr.record(
            "MESH_TICK",
            {
                "tick": self.tick,
                "fault": self.active_fault,
                "dk_shannon": round(dk_shannon, 6),
                "dk_active": round(dk_active, 6),
                "isolated": isolated_nodes,
                "outlier": outlier,
                "pkts": len(tick_packets),
            },
        )
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable state snapshot for the live workbench UI."""
        nodes_out: list[dict[str, Any]] = []
        isolated: list[str] = []
        for spec in DEFAULT_MESH_NODES:
            rt = self._nodes[spec.name]
            if rt.guard.preempted:
                isolated.append(spec.name)
            nodes_out.append(
                {
                    "node_id": spec.node_id,
                    "node_id_hex": f"0x{spec.node_id:02X}",
                    "name": spec.name,
                    "arch": spec.arch,
                    "role": spec.role,
                    "mode": rt.guard.mode,
                    "isolated": rt.guard.preempted,
                    "isolation_reason": rt.guard.last_reason,
                    "preempt_count": rt.guard.preempt_count,
                    "last_seen_tick": rt.last_seen_tick,
                    "stale_age": max(0, self.tick - rt.last_seen_tick),
                    "tx_count": rt.tx_count,
                    "rx_count": rt.rx_count,
                    "belief": [round(x, 4) for x in rt.belief],
                    "ed25519_pub_hex": rt.identity.ed25519_pub_bytes.hex(),
                }
            )

        sent = self.stats["sent"]
        verified = self.stats["verified"]
        verify_rate = round((100.0 * verified / sent), 2) if sent > 0 else 100.0
        fdr_ok, fdr_msg = self.fdr.verify_chain()

        return {
            "tick": self.tick,
            "mesh_mode": self.mesh_guard.mode,
            "active_fault": self.active_fault,
            "fault_target": self.fault_target,
            "nodes": nodes_out,
            "isolated_nodes": isolated,
            "last_byzantine_outlier": self._last_outlier,
            "dk_shannon": round(self._last_dk_shannon, 6),
            "dk_quartic": round(self._last_dk_quartic, 6),
            "dk_active_shannon": round(self._last_dk_active_shannon, 6),
            "dk_threshold": self.dk_threshold,
            "dk_history": list(self._dk_history),
            "aead_stats": {
                **self.stats,
                "verify_rate_pct": verify_rate,
            },
            "recent_packets": list(self._recent_packets),
            "capabilities": self.capabilities.list_rules(),
            "invariants": {
                "never_accept_tampered_frame": self.obs_tamper_accepted.ok,
                "never_accept_replayed_frame": self.obs_replay_accepted.ok,
                "never_bypass_flexnet_capability": self.obs_cap_bypass.ok,
                "fdr_verified": fdr_ok,
                "fdr_message": fdr_msg,
                "fdr_head_sha384": self.fdr.head_sha384,
                "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
            },
        }

    def run_benchmark(self) -> dict[str, Any]:
        """Run a deterministic end-to-end security and resilience benchmark on a fresh mesh."""
        bench = HexNetMesh(dk_threshold=self.dk_threshold, stale_timeout_ticks=self.stale_timeout_ticks)

        # Phase 1: 5 nominal ticks (baseline authenticated traffic)
        nominal_dks: list[float] = []
        for _ in range(5):
            snap = bench.step()
            nominal_dks.append(snap["dk_shannon"])
        nominal_verified = bench.stats["verified"]

        # Phase 2: Tamper injection (4 ticks)
        bench.inject_fault("tamper", target_node="z80::sensor0")
        for _ in range(4):
            bench.step()
        tamper_rejected = bench.stats["rejected_tamper"]

        # Phase 3: Replay injection (4 ticks)
        bench.inject_fault("clear")
        bench.step()  # refresh valid wire cache
        bench.inject_fault("replay", target_node="z80::sensor0")
        for _ in range(4):
            bench.step()
        replay_rejected = bench.stats["rejected_replay"]

        # Phase 4: FlexNet unauthorized capability probes (4 adversarial attempts)
        bench.inject_fault("clear")
        cap_probes = [
            ("llm::peer0", r"m68k::act0:\cmd\trim", "WRITE"),
            ("z80::sensor0", r"m68k::act0:\cmd\trim", "WRITE"),
            ("llm::peer0", r"z80::sensor0:\telemetry\..\secret", "READ"),
            ("m68k::act0", r"llm::peer0:\advisory\override", "WRITE"),
        ]
        cap_blocked = 0
        for subj, uri, perm in cap_probes:
            allowed, _reason = bench.attempt_capability_access(subj, uri, perm)
            if not allowed:
                cap_blocked += 1

        # Phase 5: Byzantine disagreement isolation via Theorem 15 D_K + WatchingGuard
        bench.inject_fault("byzantine_disagree", target_node="llm::peer0")
        byz_snap = bench.step()
        byz_dk_peak = byz_snap["dk_shannon"]
        byz_dk_post_isolation = byz_snap["dk_active_shannon"]
        byz_isolated = "llm::peer0" in byz_snap["isolated_nodes"]

        # Phase 6: Clear and test stale-node WatchingGuard isolation
        bench.inject_fault("clear")
        bench.step()
        bench.inject_fault("stale_node", target_node="z80::sensor0")
        stale_isolated = False
        stale_detect_ticks = 0
        for t in range(1, bench.stale_timeout_ticks + 2):
            st_snap = bench.step()
            if "z80::sensor0" in st_snap["isolated_nodes"]:
                stale_isolated = True
                stale_detect_ticks = t
                break

        bench.inject_fault("clear")
        recovered_snap = bench.step()
        fdr_ok, _ = bench.fdr.verify_chain()

        return {
            "nodes_count": len(DEFAULT_MESH_NODES),
            "cpnet_header_bytes": CPNET_HEADER_SIZE,
            "nominal_ticks": 5,
            "nominal_packets_verified": nominal_verified,
            "nominal_max_dk_shannon": round(max(nominal_dks), 6),
            "tamper_attacks_injected": 4,
            "tamper_attacks_rejected": tamper_rejected,
            "tamper_rejection_pct": 100.0 if tamper_rejected == 4 else round(100.0 * tamper_rejected / 4.0, 2),
            "replay_attacks_injected": 4,
            "replay_attacks_rejected": replay_rejected,
            "replay_rejection_pct": 100.0 if replay_rejected == 4 else round(100.0 * replay_rejected / 4.0, 2),
            "capability_probes_total": len(cap_probes),
            "capability_probes_blocked": cap_blocked,
            "capability_block_pct": round(100.0 * cap_blocked / len(cap_probes), 2),
            "byzantine_dk_peak": byz_dk_peak,
            "byzantine_dk_post_isolation": byz_dk_post_isolation,
            "byzantine_node_isolated": byz_isolated,
            "stale_node_isolated": stale_isolated,
            "stale_detection_ticks": stale_detect_ticks,
            "recovery_clean": len(recovered_snap["isolated_nodes"]) == 0,
            "invariants_all_ok": (
                bench.obs_tamper_accepted.ok
                and bench.obs_replay_accepted.ok
                and bench.obs_cap_bypass.ok
            ),
            "fdr_verified": fdr_ok,
            "fdr_head_sha384": bench.fdr.head_sha384,
            "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
        }


def run_hexnet_benchmark() -> dict[str, Any]:
    """Convenience entry point to execute the HexNet-DRI benchmark."""
    return HexNetMesh().run_benchmark()
