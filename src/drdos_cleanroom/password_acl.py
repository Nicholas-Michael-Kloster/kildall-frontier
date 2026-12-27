"""Clean-room hierarchical file/directory ACL models (v1 ambient PD vs. v2 HMAC capability).

Implements a Halbwachs v1 -> flaw -> v2 progression modeling DR-DOS-style
hierarchical file/directory protection modes (NONE < READ < WRITE < DELETE):
  - AmbientPdAclV1: Historical model storing plaintext ambient passwords in
    process descriptors (PDs) and walking parent PD chains on lookup. Exposes
    a concrete confused-deputy / ambient-authority counterexample where an
    untrusted child inherits full parent delete clearance implicitly.
  - CapabilityAclV2: Hardened clean-room model replacing ambient PD passwords
    with scoped, constant-time HMAC-SHA384 capability tokens enforcing strict
    monotonic attenuation (child_level <= parent_level) and path prefix scoping.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import hashlib
import hmac
import secrets


class AccessLevel(IntEnum):
    NONE = 0
    READ = 1
    WRITE = 2
    DELETE = 3


@dataclass
class _LegacyPd:
    pid: int
    parent_pid: int | None
    default_password: str | None = None


class AmbientPdAclV1:
    """Historical v1 model: plaintext ambient PD-chain password inheritance.

    Demonstrates why walking parent Process Descriptors for an ambient default
    password violates least privilege (any child process inherits the parent's
    full password authority without attenuation).
    """

    def __init__(self) -> None:
        self._pds: dict[int, _LegacyPd] = {}
        self._protected_paths: dict[str, tuple[str, AccessLevel]] = {}

    def register_process(self, pid: int, parent_pid: int | None = None, default_password: str | None = None) -> None:
        if default_password is not None and len(default_password) > 8:
            raise ValueError("v1 legacy passwords are bounded to 8 characters")
        self._pds[pid] = _LegacyPd(pid=pid, parent_pid=parent_pid, default_password=default_password)

    def protect_path(self, path: str, password: str, min_level_requiring_pw: AccessLevel = AccessLevel.READ) -> None:
        if len(password) > 8:
            raise ValueError("v1 legacy passwords are bounded to 8 characters")
        self._protected_paths[path.upper()] = (password, min_level_requiring_pw)

    def resolve_ambient_password(self, pid: int) -> str | None:
        """Walk parent PD pointers until a non-null default password is found."""
        seen: set[int] = set()
        cur: int | None = pid
        while cur is not None and cur not in seen:
            seen.add(cur)
            pd = self._pds.get(cur)
            if pd is None:
                return None
            if pd.default_password is not None:
                return pd.default_password
            cur = pd.parent_pid
        return None

    def check_access(self, pid: int, path: str, requested: AccessLevel, explicit_password: str | None = None) -> bool:
        rule = self._protected_paths.get(path.upper())
        if rule is None:
            return True
        required_pw, min_level = rule
        if requested < min_level:
            return True
        presented = explicit_password if explicit_password is not None else self.resolve_ambient_password(pid)
        return presented == required_pw


@dataclass(frozen=True)
class CapabilityToken:
    """Scoped, unforgeable HMAC-SHA384 capability token."""

    holder_pid: int
    path_prefix: str
    max_level: AccessLevel
    nonce: str
    mac_hex: str


class CapabilityAclV2:
    """Clean-room v2 model: attenuated constant-time HMAC-SHA384 capabilities."""

    def __init__(self, master_key: bytes | None = None) -> None:
        self._key = master_key if master_key is not None else secrets.token_bytes(48)
        self._protected_paths: dict[str, AccessLevel] = {}
        self._revoked_nonces: set[str] = set()

    def _compute_mac(self, holder_pid: int, path_prefix: str, max_level: AccessLevel, nonce: str) -> str:
        msg = f"{holder_pid}|{path_prefix.upper()}|{int(max_level)}|{nonce}".encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha384).hexdigest()

    def protect_path(self, path: str, required_min_level: AccessLevel = AccessLevel.READ) -> None:
        self._protected_paths[path.upper()] = required_min_level

    def mint_root_capability(self, holder_pid: int, path_prefix: str, max_level: AccessLevel) -> CapabilityToken:
        norm = path_prefix.upper()
        nonce = secrets.token_hex(16)
        mac = self._compute_mac(holder_pid, norm, max_level, nonce)
        return CapabilityToken(holder_pid=holder_pid, path_prefix=norm, max_level=max_level, nonce=nonce, mac_hex=mac)

    def verify_token(self, token: CapabilityToken) -> bool:
        if token.nonce in self._revoked_nonces:
            return False
        expected = self._compute_mac(token.holder_pid, token.path_prefix, token.max_level, token.nonce)
        return hmac.compare_digest(token.mac_hex, expected)

    def attenuate(
        self,
        parent_token: CapabilityToken,
        child_pid: int,
        subpath_prefix: str,
        child_max_level: AccessLevel,
    ) -> CapabilityToken:
        """Delegate a strictly attenuated capability: child_level <= parent_level and subpath scoped."""
        if not self.verify_token(parent_token):
            raise PermissionError("Parent capability token failed HMAC verification or was revoked")
        norm_sub = subpath_prefix.upper()
        if not norm_sub.startswith(parent_token.path_prefix):
            raise PermissionError(
                f"Subpath {norm_sub!r} escapes parent scope {parent_token.path_prefix!r}"
            )
        if child_max_level > parent_token.max_level:
            raise PermissionError(
                f"Privilege escalation denied: child level {child_max_level.name} > parent {parent_token.max_level.name}"
            )
        nonce = secrets.token_hex(16)
        mac = self._compute_mac(child_pid, norm_sub, child_max_level, nonce)
        return CapabilityToken(
            holder_pid=child_pid,
            path_prefix=norm_sub,
            max_level=child_max_level,
            nonce=nonce,
            mac_hex=mac,
        )

    def revoke(self, token: CapabilityToken) -> None:
        self._revoked_nonces.add(token.nonce)

    def check_access(self, pid: int, path: str, requested: AccessLevel, token: CapabilityToken | None) -> bool:
        norm = path.upper()
        req_floor = self._protected_paths.get(norm)
        if req_floor is None:
            return True
        if requested < req_floor:
            return True
        if token is None:
            return False
        if token.holder_pid != pid:
            return False
        if not self.verify_token(token):
            return False
        if not norm.startswith(token.path_prefix):
            return False
        return requested <= token.max_level
