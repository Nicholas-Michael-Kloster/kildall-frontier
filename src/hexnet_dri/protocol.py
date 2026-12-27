"""Clean-room CP/NET 1.0 wire framing, ChaCha20-Poly1305 AEAD, Ed25519 identity,
and FlexNet logical capability namespaces (node::device:\\path).

Wire layout for CP/NET 1.0 (5-byte header + 1..256 byte payload):
  Byte 0: FMT  Message format code (0x00..0xFF)
  Byte 1: DID  Destination node ID (0x00..0xFE, 0xFF = broadcast)
  Byte 2: SID  Source node ID (0x00..0xFE)
  Byte 3: FNC  Function code (0x00..0xFF)
  Byte 4: SIZ  Payload length minus 1 (0..255 => 1..256 bytes on the wire)
  Bytes 5..(5 + SIZ + 1): Message payload

For AEAD-protected frames, the 5-byte CP/NET header is cryptographically bound
as Associated Data (AAD), and the CP/NET payload holds:
  [8-byte big-endian uint64 monotonic seq] + [ciphertext + 16-byte Poly1305 tag]
leaving 1..232 bytes of authenticated plaintext per CP/NET 1.0 frame.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CPNET_HEADER_STRUCT = struct.Struct("!BBBBB")
CPNET_HEADER_SIZE = CPNET_HEADER_STRUCT.size  # 5 bytes
MIN_CPNET_PAYLOAD = 1
MAX_CPNET_PAYLOAD = 256
BROADCAST_DID = 0xFF

SEQ_STRUCT = struct.Struct("!Q")
SEQ_SIZE = SEQ_STRUCT.size  # 8 bytes
POLY1305_TAG_SIZE = 16
AEAD_OVERHEAD = SEQ_SIZE + POLY1305_TAG_SIZE  # 24 bytes
MAX_AEAD_PLAINTEXT = MAX_CPNET_PAYLOAD - AEAD_OVERHEAD  # 232 bytes

# CP/NET 1.0 clean-room format codes
FMT_REQUEST = 0x00
FMT_RESPONSE = 0x01
FMT_AEAD_DATA = 0x02
FMT_HELLO = 0x03
FMT_FAULT_ALERT = 0x04

# Clean-room function codes
FNC_SENSOR_STATE = 0x40
FNC_CONSENSUS_VOTE = 0x41
FNC_ACTUATOR_CMD = 0x42
FNC_HEARTBEAT = 0x43
FNC_CAP_ACCESS = 0x44
FNC_NODE_REGISTER = 0x45
FNC_ISOLATE_NOTICE = 0x46

VALID_PERMISSIONS = frozenset({"READ", "WRITE", "EXEC", "VOTE"})

_NODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_DEV_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class HexNetProtocolError(Exception):
    """Base error for HexNet-DRI protocol violations."""


class AuthenticationError(HexNetProtocolError):
    """Raised when ChaCha20-Poly1305 AEAD or Ed25519 verification fails."""


class ReplayError(HexNetProtocolError):
    """Raised when a non-monotonic or replayed sequence number is received."""


class CapabilityError(HexNetProtocolError):
    """Raised when a FlexNet namespace URI is malformed or unauthorized."""


def _check_u8(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (0 <= value <= 0xFF):
        raise ValueError(f"{name} must be an integer in 0..255, got {value!r}")
    return value


@dataclass(frozen=True)
class CPNetFrame:
    """Exact clean-room CP/NET 1.0 message frame (5-byte header + 1..256 B payload)."""

    fmt: int
    did: int
    sid: int
    fnc: int
    payload: bytes

    def __post_init__(self) -> None:
        _check_u8("fmt", self.fmt)
        _check_u8("did", self.did)
        _check_u8("sid", self.sid)
        _check_u8("fnc", self.fnc)
        if not isinstance(self.payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes")
        if len(self.payload) < MIN_CPNET_PAYLOAD or len(self.payload) > MAX_CPNET_PAYLOAD:
            raise ValueError(
                f"CP/NET 1.0 payload must be {MIN_CPNET_PAYLOAD}..{MAX_CPNET_PAYLOAD} bytes, "
                f"got {len(self.payload)}"
            )

    @property
    def siz(self) -> int:
        """CP/NET 1.0 SIZ field: exact payload length minus 1 (0..255)."""
        return len(self.payload) - 1

    def header_bytes(self) -> bytes:
        return CPNET_HEADER_STRUCT.pack(self.fmt, self.did, self.sid, self.fnc, self.siz)

    def to_bytes(self) -> bytes:
        return self.header_bytes() + bytes(self.payload)

    def to_hex(self) -> str:
        return self.to_bytes().hex()

    @classmethod
    def from_bytes(cls, raw: bytes) -> "CPNetFrame":
        if len(raw) < CPNET_HEADER_SIZE + MIN_CPNET_PAYLOAD:
            raise HexNetProtocolError(
                f"truncated CP/NET frame: need >= {CPNET_HEADER_SIZE + MIN_CPNET_PAYLOAD} B, "
                f"got {len(raw)}"
            )
        fmt, did, sid, fnc, siz = CPNET_HEADER_STRUCT.unpack_from(raw, 0)
        expected_len = siz + 1
        actual_payload = raw[CPNET_HEADER_SIZE:]
        if len(actual_payload) != expected_len:
            raise HexNetProtocolError(
                f"CP/NET SIZ length mismatch: header declares {expected_len} B, "
                f"got {len(actual_payload)} B"
            )
        return cls(fmt=fmt, did=did, sid=sid, fnc=fnc, payload=bytes(actual_payload))

    def to_dict(self) -> dict[str, Any]:
        return {
            "fmt": self.fmt,
            "did": self.did,
            "sid": self.sid,
            "fnc": self.fnc,
            "siz": self.siz,
            "payload_len": len(self.payload),
            "header_hex": self.header_bytes().hex(),
            "hex": self.to_hex(),
        }


# ---------------------------------------------------------------------------
# Ed25519 node identity registration & authenticated X25519 + HKDF-SHA256 keys
# ---------------------------------------------------------------------------


def _registration_transcript(
    node_id: int,
    name: str,
    arch: str,
    ed25519_pub: bytes,
    x25519_pub: bytes,
) -> bytes:
    return (
        b"HEXNET-DRI-REG-V1|"
        + bytes([node_id])
        + b"|"
        + name.encode("ascii")
        + b"|"
        + arch.encode("ascii")
        + b"|"
        + ed25519_pub
        + b"|"
        + x25519_pub
    )


@dataclass(frozen=True)
class NodeRegistration:
    """Public signed node registration certificate (Ed25519 self-attested)."""

    node_id: int
    name: str
    arch: str
    ed25519_pub_bytes: bytes
    x25519_pub_bytes: bytes
    signature: bytes

    def verify(self) -> bool:
        if len(self.ed25519_pub_bytes) != 32 or len(self.x25519_pub_bytes) != 32:
            return False
        if len(self.signature) != 64:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(self.ed25519_pub_bytes)
            transcript = _registration_transcript(
                self.node_id,
                self.name,
                self.arch,
                self.ed25519_pub_bytes,
                self.x25519_pub_bytes,
            )
            pub.verify(self.signature, transcript)
            return True
        except (InvalidSignature, ValueError):
            return False

    def ed25519_public_key(self) -> Ed25519PublicKey:
        return Ed25519PublicKey.from_public_bytes(self.ed25519_pub_bytes)

    def x25519_public_key(self) -> X25519PublicKey:
        return X25519PublicKey.from_public_bytes(self.x25519_pub_bytes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "name": self.name,
            "arch": self.arch,
            "ed25519_pub_hex": self.ed25519_pub_bytes.hex(),
            "x25519_pub_hex": self.x25519_pub_bytes.hex(),
            "signature_hex": self.signature.hex(),
        }


class NodeIdentity:
    """Per-node Ed25519 identity keypair paired with X25519 key-agreement key."""

    def __init__(
        self,
        node_id: int,
        name: str,
        arch: str,
        ed25519_private: Ed25519PrivateKey | None = None,
        x25519_private: X25519PrivateKey | None = None,
    ) -> None:
        _check_u8("node_id", node_id)
        if node_id == BROADCAST_DID:
            raise ValueError("node_id 0xFF is reserved for broadcast")
        self.node_id = node_id
        self.name = name
        self.arch = arch
        self._ed_priv = ed25519_private or Ed25519PrivateKey.generate()
        self._x_priv = x25519_private or X25519PrivateKey.generate()

    @classmethod
    def from_seed(cls, node_id: int, name: str, arch: str, seed: bytes) -> "NodeIdentity":
        """Deterministically derive Ed25519 and X25519 keys from a seed for testing."""
        ed_seed = hashlib.sha256(b"hexnet-ed25519|" + seed).digest()
        x_seed = hashlib.sha256(b"hexnet-x25519|" + seed).digest()
        return cls(
            node_id=node_id,
            name=name,
            arch=arch,
            ed25519_private=Ed25519PrivateKey.from_private_bytes(ed_seed),
            x25519_private=X25519PrivateKey.from_private_bytes(x_seed),
        )

    @property
    def ed25519_pub_bytes(self) -> bytes:
        return self._ed_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def x25519_pub_bytes(self) -> bytes:
        return self._x_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, message: bytes) -> bytes:
        return self._ed_priv.sign(message)

    def registration(self) -> NodeRegistration:
        transcript = _registration_transcript(
            self.node_id,
            self.name,
            self.arch,
            self.ed25519_pub_bytes,
            self.x25519_pub_bytes,
        )
        sig = self.sign(transcript)
        return NodeRegistration(
            node_id=self.node_id,
            name=self.name,
            arch=self.arch,
            ed25519_pub_bytes=self.ed25519_pub_bytes,
            x25519_pub_bytes=self.x25519_pub_bytes,
            signature=sig,
        )

    def shared_secret_with(self, peer: NodeRegistration) -> bytes:
        if not peer.verify():
            raise AuthenticationError(f"peer registration signature invalid for {peer.name}")
        return self._x_priv.exchange(peer.x25519_public_key())


class NodeRegistry:
    """Verified Ed25519 node identity registry."""

    def __init__(self) -> None:
        self._by_id: dict[int, NodeRegistration] = {}
        self._by_name: dict[str, NodeRegistration] = {}

    def register(self, reg: NodeRegistration) -> None:
        if not reg.verify():
            raise AuthenticationError(
                f"Ed25519 registration signature failed for node {reg.name} (0x{reg.node_id:02x})"
            )
        if reg.node_id in self._by_id:
            existing = self._by_id[reg.node_id]
            if existing.ed25519_pub_bytes != reg.ed25519_pub_bytes or existing.name != reg.name:
                raise AuthenticationError(
                    f"conflicting registration for node_id 0x{reg.node_id:02x}"
                )
            return
        if reg.name in self._by_name:
            raise AuthenticationError(f"duplicate node name {reg.name!r}")
        self._by_id[reg.node_id] = reg
        self._by_name[reg.name] = reg

    def get_by_id(self, node_id: int) -> NodeRegistration | None:
        return self._by_id.get(node_id)

    def get_by_name(self, name: str) -> NodeRegistration | None:
        return self._by_name.get(name)

    def verify_signature(self, node_id: int, message: bytes, signature: bytes) -> bool:
        reg = self._by_id.get(node_id)
        if reg is None:
            return False
        try:
            reg.ed25519_public_key().verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def all_registrations(self) -> list[NodeRegistration]:
        return [self._by_id[nid] for nid in sorted(self._by_id)]


def derive_directional_session(
    shared_secret: bytes,
    src_id: int,
    dst_id: int,
    salt: bytes = b"hexnet-dri-hkdf-salt-v1",
) -> tuple[bytes, bytes]:
    """Derive a 32-byte ChaCha20-Poly1305 key and 4-byte nonce prefix via HKDF-SHA256."""
    _check_u8("src_id", src_id)
    _check_u8("dst_id", dst_id)
    info = f"hexnet-dri:chacha20poly1305:v1:{src_id:02x}->{dst_id:02x}".encode("ascii")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=36,
        salt=salt,
        info=info,
    )
    okm = hkdf.derive(shared_secret)
    return okm[:32], okm[32:36]


class SecureChannel:
    """Directional ChaCha20-Poly1305 AEAD channel with monotonic sequence replay guard.

    Each direction (src_id -> dst_id) uses an independent HKDF-SHA256 derived
    key and 4-byte nonce prefix, combined with an 8-byte strictly increasing
    uint64 sequence counter to form the 12-byte ChaCha20-Poly1305 nonce.
    """

    def __init__(
        self,
        src_id: int,
        dst_id: int,
        shared_secret: bytes,
        salt: bytes = b"hexnet-dri-hkdf-salt-v1",
    ) -> None:
        self.src_id = _check_u8("src_id", src_id)
        self.dst_id = _check_u8("dst_id", dst_id)
        self._key, self._nonce_prefix = derive_directional_session(
            shared_secret=shared_secret,
            src_id=self.src_id,
            dst_id=self.dst_id,
            salt=salt,
        )
        self._aead = ChaCha20Poly1305(self._key)
        self._send_seq = 0
        self._recv_high_water = 0

    @property
    def send_seq(self) -> int:
        return self._send_seq

    @property
    def recv_high_water(self) -> int:
        return self._recv_high_water

    def _make_nonce(self, seq: int) -> bytes:
        return self._nonce_prefix + SEQ_STRUCT.pack(seq)

    def _make_aad(self, header: bytes, seq: int) -> bytes:
        return b"HEXNET-AAD-V1|" + header + SEQ_STRUCT.pack(seq)

    def seal_frame(
        self,
        fnc: int,
        plaintext: bytes,
        fmt: int = FMT_AEAD_DATA,
    ) -> tuple[CPNetFrame, int]:
        """Encrypt plaintext and wrap into a valid 5-byte-header CP/NET 1.0 frame."""
        if not plaintext:
            raise ValueError("AEAD plaintext must be at least 1 byte")
        if len(plaintext) > MAX_AEAD_PLAINTEXT:
            raise ValueError(
                f"plaintext exceeds CP/NET AEAD frame budget ({MAX_AEAD_PLAINTEXT} B): "
                f"got {len(plaintext)} B"
            )
        seq = self._send_seq + 1
        payload_len = SEQ_SIZE + len(plaintext) + POLY1305_TAG_SIZE
        header = CPNET_HEADER_STRUCT.pack(fmt, self.dst_id, self.src_id, fnc, payload_len - 1)
        nonce = self._make_nonce(seq)
        aad = self._make_aad(header, seq)
        ct = self._aead.encrypt(nonce, plaintext, aad)
        frame = CPNetFrame(
            fmt=fmt,
            did=self.dst_id,
            sid=self.src_id,
            fnc=fnc,
            payload=SEQ_STRUCT.pack(seq) + ct,
        )
        self._send_seq = seq
        return frame, seq

    def open_frame(self, raw_or_frame: bytes | CPNetFrame) -> tuple[bytes, int, CPNetFrame]:
        """Verify monotonic sequence, header binding, and ChaCha20-Poly1305 tag.

        Rejects replays immediately and never advances recv_high_water on
        failed AEAD authentication.
        """
        frame = (
            raw_or_frame
            if isinstance(raw_or_frame, CPNetFrame)
            else CPNetFrame.from_bytes(raw_or_frame)
        )
        if frame.sid != self.src_id or frame.did != self.dst_id:
            raise AuthenticationError(
                f"routing header mismatch: expected {self.src_id:02x}->{self.dst_id:02x}, "
                f"got {frame.sid:02x}->{frame.did:02x}"
            )
        if len(frame.payload) < AEAD_OVERHEAD + 1:
            raise AuthenticationError(
                f"AEAD payload too short: {len(frame.payload)} B < {AEAD_OVERHEAD + 1} B"
            )
        seq = SEQ_STRUCT.unpack_from(frame.payload, 0)[0]
        if seq == 0 or seq <= self._recv_high_water:
            raise ReplayError(
                f"replay or non-monotonic sequence rejected: seq={seq} <= high_water={self._recv_high_water}"
            )
        ct = frame.payload[SEQ_SIZE:]
        header = frame.header_bytes()
        nonce = self._make_nonce(seq)
        aad = self._make_aad(header, seq)
        try:
            plaintext = self._aead.decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise AuthenticationError("ChaCha20-Poly1305 tag verification failed") from exc
        self._recv_high_water = seq
        return plaintext, seq, frame


# ---------------------------------------------------------------------------
# FlexNet logical capability namespace table (node::device:\path)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FlexNetResource:
    """Parsed FlexNet namespace locator of the form node::device:\\path."""

    node: str
    device: str
    path: str  # Normalized leading backslash, e.g. "\imu\pitch" or "\imu\*"

    @property
    def uri(self) -> str:
        return f"{self.node}::{self.device}:{self.path}"


def parse_flexnet_uri(uri: str, allow_wildcard: bool = False) -> FlexNetResource:
    """Parse and strictly validate a FlexNet URI (node::device:\\path)."""
    if not isinstance(uri, str) or "\x00" in uri or "\u2014" in uri:
        raise CapabilityError("invalid or unsafe FlexNet URI")
    if "::" not in uri:
        raise CapabilityError(f"FlexNet URI missing '::' node separator: {uri!r}")
    node, rest = uri.split("::", 1)
    if not _NODE_RE.match(node):
        raise CapabilityError(f"invalid FlexNet node identifier: {node!r}")
    if ":" not in rest:
        raise CapabilityError(f"FlexNet URI missing ':' device separator: {uri!r}")
    device, raw_path = rest.split(":", 1)
    if not _DEV_RE.match(device):
        raise CapabilityError(f"invalid FlexNet device identifier: {device!r}")
    if not raw_path.startswith("\\"):
        raise CapabilityError(f"FlexNet path must start with backslash '\\': {raw_path!r}")
    if "/" in raw_path:
        raise CapabilityError(f"forward slash not permitted in FlexNet path: {raw_path!r}")

    segments = raw_path[1:].split("\\")
    if not segments or any(seg == "" for seg in segments):
        raise CapabilityError(f"empty path segment in FlexNet URI: {uri!r}")
    for idx, seg in enumerate(segments):
        if seg in (".", ".."):
            raise CapabilityError(f"path traversal segment {seg!r} forbidden in FlexNet URI")
        if seg == "*":
            if not allow_wildcard or idx != len(segments) - 1:
                raise CapabilityError(f"wildcard '*' only allowed as terminal segment in rules: {uri!r}")
        elif not _SEG_RE.match(seg):
            raise CapabilityError(f"illegal path segment {seg!r} in FlexNet URI")

    normalized_path = "\\" + "\\".join(segments)
    return FlexNetResource(node=node, device=device, path=normalized_path)


@dataclass(frozen=True)
class FlexNetRule:
    """Explicit allowlist entry granting permissions on a FlexNet resource pattern."""

    subject_node: str
    pattern: FlexNetResource
    permissions: frozenset[str]

    def matches(self, target: FlexNetResource) -> bool:
        if self.pattern.node != target.node or self.pattern.device != target.device:
            return False
        if self.pattern.path.endswith("\\*"):
            prefix = self.pattern.path[:-1]  # includes trailing backslash
            return target.path.startswith(prefix)
        return self.pattern.path == target.path

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_node": self.subject_node,
            "pattern": self.pattern.uri,
            "permissions": sorted(self.permissions),
        }


class FlexNetCapabilityTable:
    """Default-deny per-node FlexNet capability allowlist table."""

    def __init__(self) -> None:
        self._rules: dict[str, list[FlexNetRule]] = {}
        self._revoked_nodes: set[str] = set()

    def grant(
        self,
        subject_node: str,
        uri_pattern: str,
        permissions: Iterable[str],
    ) -> FlexNetRule:
        if not _NODE_RE.match(subject_node):
            raise CapabilityError(f"invalid subject_node: {subject_node!r}")
        perms = frozenset(p.upper() for p in permissions)
        if not perms or not perms.issubset(VALID_PERMISSIONS):
            raise CapabilityError(f"invalid permissions: {sorted(perms)}")
        res = parse_flexnet_uri(uri_pattern, allow_wildcard=True)
        rule = FlexNetRule(subject_node=subject_node, pattern=res, permissions=perms)
        self._rules.setdefault(subject_node, []).append(rule)
        return rule

    def revoke_node(self, subject_node: str) -> None:
        self._revoked_nodes.add(subject_node)

    def restore_node(self, subject_node: str) -> None:
        self._revoked_nodes.discard(subject_node)

    def is_revoked(self, subject_node: str) -> bool:
        return subject_node in self._revoked_nodes

    def authorize(self, subject_node: str, uri: str, permission: str) -> tuple[bool, str]:
        perm = permission.upper()
        if perm not in VALID_PERMISSIONS:
            return False, f"unknown permission {permission!r}"
        if subject_node in self._revoked_nodes:
            return False, f"node {subject_node!r} capabilities revoked (isolated)"
        try:
            target = parse_flexnet_uri(uri, allow_wildcard=False)
        except CapabilityError as exc:
            return False, str(exc)
        for rule in self._rules.get(subject_node, ()):
            if perm in rule.permissions and rule.matches(target):
                return True, f"allowed by {rule.pattern.uri}"
        return False, f"default-deny: {subject_node} lacks {perm} on {target.uri}"

    def require(self, subject_node: str, uri: str, permission: str) -> FlexNetResource:
        ok, reason = self.authorize(subject_node, uri, permission)
        if not ok:
            raise CapabilityError(reason)
        return parse_flexnet_uri(uri, allow_wildcard=False)

    def list_rules(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for subject in sorted(self._rules):
            for rule in self._rules[subject]:
                out.append(rule.to_dict())
        return out
