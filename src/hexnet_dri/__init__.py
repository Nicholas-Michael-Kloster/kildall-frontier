"""Pillar 4 (HexNet-DRI): Clean-room CP/NET 1.0 + ChaCha20-Poly1305 + FlexNet mesh.

Combines:
  - Authentic 5-byte CP/NET 1.0 framing (FMT, DID, SID, FNC, SIZ = len(msg) - 1,
    payload 1..256 bytes)
  - Real ChaCha20-Poly1305 AEAD with HKDF-SHA256 directional session keys,
    strict monotonic sequence replay protection, and Ed25519 node registration
  - FlexNet logical capability namespace enforcement (node::device:\\path)
  - 4-node heterogeneous mesh (z80::sensor0, x86::fcc0, m68k::act0, llm::peer0)
    with Theorem 15 Kloster-Jensen disagreement (D_K) and Halbwachs WatchingGuard
    isolation
"""

from __future__ import annotations

from .mesh import (
    DEFAULT_MESH_NODES,
    FAULT_KINDS,
    HexNetMesh,
    MeshNodeSpec,
    run_hexnet_benchmark,
)
from .protocol import (
    BROADCAST_DID,
    CPNET_HEADER_SIZE,
    CPNET_HEADER_STRUCT,
    FMT_AEAD_DATA,
    FMT_FAULT_ALERT,
    FMT_HELLO,
    FMT_REQUEST,
    FMT_RESPONSE,
    FNC_ACTUATOR_CMD,
    FNC_CAP_ACCESS,
    FNC_CONSENSUS_VOTE,
    FNC_HEARTBEAT,
    FNC_ISOLATE_NOTICE,
    FNC_NODE_REGISTER,
    FNC_SENSOR_STATE,
    MAX_AEAD_PLAINTEXT,
    MAX_CPNET_PAYLOAD,
    MIN_CPNET_PAYLOAD,
    AuthenticationError,
    CapabilityError,
    CPNetFrame,
    FlexNetCapabilityTable,
    FlexNetResource,
    FlexNetRule,
    HexNetProtocolError,
    NodeIdentity,
    NodeRegistration,
    NodeRegistry,
    ReplayError,
    SecureChannel,
    derive_directional_session,
    parse_flexnet_uri,
)

__all__ = [
    "BROADCAST_DID",
    "CPNET_HEADER_SIZE",
    "CPNET_HEADER_STRUCT",
    "DEFAULT_MESH_NODES",
    "FAULT_KINDS",
    "FMT_AEAD_DATA",
    "FMT_FAULT_ALERT",
    "FMT_HELLO",
    "FMT_REQUEST",
    "FMT_RESPONSE",
    "FNC_ACTUATOR_CMD",
    "FNC_CAP_ACCESS",
    "FNC_CONSENSUS_VOTE",
    "FNC_HEARTBEAT",
    "FNC_ISOLATE_NOTICE",
    "FNC_NODE_REGISTER",
    "FNC_SENSOR_STATE",
    "MAX_AEAD_PLAINTEXT",
    "MAX_CPNET_PAYLOAD",
    "MIN_CPNET_PAYLOAD",
    "AuthenticationError",
    "CapabilityError",
    "CPNetFrame",
    "FlexNetCapabilityTable",
    "FlexNetResource",
    "FlexNetRule",
    "HexNetMesh",
    "HexNetProtocolError",
    "MeshNodeSpec",
    "NodeIdentity",
    "NodeRegistration",
    "NodeRegistry",
    "ReplayError",
    "SecureChannel",
    "derive_directional_session",
    "parse_flexnet_uri",
    "run_hexnet_benchmark",
]
