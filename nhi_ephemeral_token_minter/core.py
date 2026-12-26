"""Core HMAC-SHA256 Non-Human Identity (NHI) capability token minter and verifier."""
import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


TOKEN_PREFIX = "nhi1"


class TokenSecurityError(ValueError):
    """Raised on malformed tokens, policy violations, or privilege escalation."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise TokenSecurityError("Empty token segment.")
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except Exception as exc:
        raise TokenSecurityError("Invalid base64url encoding in token.") from exc


def _canonical_json(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass(frozen=True)
class TokenClaims:
    """Structured claims embedded inside an NHI capability token."""

    jti: str
    iss: str
    sub: str
    aud: str
    scopes: Tuple[str, ...]
    iat: int
    exp: int
    parent_jti: Optional[str] = None
    delegation_depth: int = 0
    max_delegation_depth: int = 3

    def to_dict(self) -> Dict[str, Any]:
        return {
            "jti": self.jti,
            "iss": self.iss,
            "sub": self.sub,
            "aud": self.aud,
            "scopes": list(self.scopes),
            "iat": self.iat,
            "exp": self.exp,
            "parent_jti": self.parent_jti,
            "delegation_depth": self.delegation_depth,
            "max_delegation_depth": self.max_delegation_depth,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TokenClaims":
        required = ("jti", "iss", "sub", "aud", "scopes", "iat", "exp")
        for key in required:
            if key not in raw:
                raise TokenSecurityError(f"Missing required claim '{key}'.")
        scopes = raw["scopes"]
        if not isinstance(scopes, list) or not all(isinstance(s, str) and s.strip() for s in scopes):
            raise TokenSecurityError("Claim 'scopes' must be a list of non-empty strings.")
        iat = raw["iat"]
        exp = raw["exp"]
        depth = raw.get("delegation_depth", 0)
        max_depth = raw.get("max_delegation_depth", 3)
        if not isinstance(iat, int) or not isinstance(exp, int) or isinstance(iat, bool) or isinstance(exp, bool):
            raise TokenSecurityError("Claims 'iat' and 'exp' must be integers.")
        if not isinstance(depth, int) or not isinstance(max_depth, int):
            raise TokenSecurityError("Delegation depth claims must be integers.")
        return cls(
            jti=str(raw["jti"]),
            iss=str(raw["iss"]),
            sub=str(raw["sub"]),
            aud=str(raw["aud"]),
            scopes=tuple(sorted(set(s.strip() for s in scopes))),
            iat=iat,
            exp=exp,
            parent_jti=str(raw["parent_jti"]) if raw.get("parent_jti") is not None else None,
            delegation_depth=depth,
            max_delegation_depth=max_depth,
        )


@dataclass(frozen=True)
class VerificationResult:
    """Result of verifying an NHI capability token."""

    valid: bool
    reason: str
    claims: Optional[TokenClaims] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "claims": self.claims.to_dict() if self.claims else None,
        }


class RevocationRegistry:
    """Tracks revoked JTI identifiers with optional expiration timestamps."""

    def __init__(self) -> None:
        self._revoked: Dict[str, Optional[int]] = {}

    def revoke(self, jti: str, expires_at: Optional[int] = None) -> None:
        if not isinstance(jti, str) or not jti.strip():
            raise TokenSecurityError("Cannot revoke empty JTI.")
        self._revoked[jti.strip()] = expires_at

    def is_revoked(self, jti: str, parent_jti: Optional[str] = None) -> bool:
        if jti in self._revoked:
            return True
        if parent_jti is not None and parent_jti in self._revoked:
            return True
        return False

    def prune_expired(self, now: Optional[int] = None) -> int:
        current = int(time.time()) if now is None else int(now)
        expired_keys = [
            jti for jti, exp in self._revoked.items() if exp is not None and exp < current
        ]
        for key in expired_keys:
            del self._revoked[key]
        return len(expired_keys)

    def revoked_ids(self) -> List[str]:
        return sorted(self._revoked.keys())


class NHITokenMinter:
    """Mints, attenuates, and verifies HMAC-SHA256 Non-Human Identity tokens."""

    def __init__(
        self,
        secret_key: bytes,
        issuer: str = "nhi-authority",
        max_ttl_seconds: int = 3600,
        clock_skew_seconds: int = 5,
    ) -> None:
        if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) < 16:
            raise TokenSecurityError("Secret key must be at least 16 bytes.")
        if not issuer.strip():
            raise TokenSecurityError("Issuer must be a non-empty string.")
        if max_ttl_seconds <= 0:
            raise TokenSecurityError("max_ttl_seconds must be positive.")
        self._secret = bytes(secret_key)
        self._issuer = issuer.strip()
        self._max_ttl = int(max_ttl_seconds)
        self._skew = max(0, int(clock_skew_seconds))

    def _sign(self, signing_input: bytes) -> str:
        digest = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return _b64url_encode(digest)

    def _encode_claims(self, claims: TokenClaims) -> str:
        body_b64 = _b64url_encode(_canonical_json(claims.to_dict()))
        signing_input = f"{TOKEN_PREFIX}.{body_b64}".encode("ascii")
        sig_b64 = self._sign(signing_input)
        return f"{TOKEN_PREFIX}.{body_b64}.{sig_b64}"

    def mint(
        self,
        sub: str,
        aud: str,
        scopes: Sequence[str],
        ttl_seconds: int = 300,
        max_delegation_depth: int = 3,
        now: Optional[int] = None,
        jti: Optional[str] = None,
    ) -> str:
        """Mint a fresh short-lived root capability token for an agent."""
        if not isinstance(sub, str) or not sub.strip():
            raise TokenSecurityError("Subject 'sub' must be non-empty.")
        if not isinstance(aud, str) or not aud.strip():
            raise TokenSecurityError("Audience 'aud' must be non-empty.")
        cleaned_scopes = sorted({s.strip() for s in scopes if isinstance(s, str) and s.strip()})
        if not cleaned_scopes:
            raise TokenSecurityError("At least one non-empty scope is required.")
        if ttl_seconds <= 0 or ttl_seconds > self._max_ttl:
            raise TokenSecurityError(f"ttl_seconds must be in range [1, {self._max_ttl}].")
        if max_delegation_depth < 0:
            raise TokenSecurityError("max_delegation_depth cannot be negative.")

        issued_at = int(time.time()) if now is None else int(now)
        claims = TokenClaims(
            jti=jti or f"nhi_{secrets.token_hex(12)}",
            iss=self._issuer,
            sub=sub.strip(),
            aud=aud.strip(),
            scopes=tuple(cleaned_scopes),
            iat=issued_at,
            exp=issued_at + int(ttl_seconds),
            parent_jti=None,
            delegation_depth=0,
            max_delegation_depth=int(max_delegation_depth),
        )
        return self._encode_claims(claims)

    def _parse_and_verify_signature(self, token: str) -> TokenClaims:
        if not isinstance(token, str):
            raise TokenSecurityError("Token must be a string.")
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
            raise TokenSecurityError("Malformed NHI token format.")
        _, body_b64, sig_b64 = parts
        signing_input = f"{TOKEN_PREFIX}.{body_b64}".encode("ascii")
        expected_sig = self._sign(signing_input)
        if not hmac.compare_digest(sig_b64, expected_sig):
            raise TokenSecurityError("Invalid token HMAC signature.")
        try:
            payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        except TokenSecurityError:
            raise
        except Exception as exc:
            raise TokenSecurityError("Token claims are not valid UTF-8 JSON.") from exc
        if not isinstance(payload, dict):
            raise TokenSecurityError("Token payload must be a JSON object.")
        return TokenClaims.from_dict(payload)

    def verify(
        self,
        token: str,
        expected_aud: str,
        required_scopes: Iterable[str] = (),
        now: Optional[int] = None,
        registry: Optional[RevocationRegistry] = None,
    ) -> VerificationResult:
        """Verify signature, expiration, audience, revocation status, and required scopes."""
        try:
            claims = self._parse_and_verify_signature(token)
        except TokenSecurityError as exc:
            return VerificationResult(valid=False, reason=str(exc), claims=None)

        current = int(time.time()) if now is None else int(now)
        if claims.iss != self._issuer:
            return VerificationResult(valid=False, reason="Issuer mismatch.", claims=claims)
        if claims.aud != expected_aud:
            return VerificationResult(valid=False, reason=f"Audience mismatch: got '{claims.aud}'.", claims=claims)
        if current > claims.exp + self._skew:
            return VerificationResult(valid=False, reason="Token expired.", claims=claims)
        if claims.iat - self._skew > current:
            return VerificationResult(valid=False, reason="Token issued in the future.", claims=claims)
        if registry is not None and registry.is_revoked(claims.jti, claims.parent_jti):
            return VerificationResult(valid=False, reason="Token or parent delegation revoked.", claims=claims)

        granted: Set[str] = set(claims.scopes)
        missing = [s for s in required_scopes if s not in granted]
        if missing:
            return VerificationResult(
                valid=False,
                reason=f"Missing required scopes: {', '.join(missing)}.",
                claims=claims,
            )
        return VerificationResult(valid=True, reason="ok", claims=claims)

    def attenuate(
        self,
        parent_token: str,
        child_sub: str,
        requested_scopes: Optional[Sequence[str]] = None,
        child_aud: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        now: Optional[int] = None,
        registry: Optional[RevocationRegistry] = None,
    ) -> str:
        """Derive a strictly attenuated child token from a valid parent token."""
        if not isinstance(child_sub, str) or not child_sub.strip():
            raise TokenSecurityError("child_sub must be non-empty.")

        parent_claims = self._parse_and_verify_signature(parent_token)
        current = int(time.time()) if now is None else int(now)
        if current > parent_claims.exp + self._skew:
            raise TokenSecurityError("Cannot attenuate an expired parent token.")
        if registry is not None and registry.is_revoked(parent_claims.jti, parent_claims.parent_jti):
            raise TokenSecurityError("Cannot attenuate a revoked parent token.")
        if parent_claims.delegation_depth >= parent_claims.max_delegation_depth:
            raise TokenSecurityError("Delegation depth limit reached.")

        target_aud = parent_claims.aud if child_aud is None else child_aud.strip()
        if target_aud != parent_claims.aud:
            raise TokenSecurityError("Child audience cannot expand or alter parent audience.")

        parent_scopes = set(parent_claims.scopes)
        if requested_scopes is None:
            child_scopes = tuple(parent_claims.scopes)
        else:
            req_clean = sorted({s.strip() for s in requested_scopes if isinstance(s, str) and s.strip()})
            if not req_clean:
                raise TokenSecurityError("Attenuated token must retain at least one scope.")
            escalated = [s for s in req_clean if s not in parent_scopes]
            if escalated:
                raise TokenSecurityError(
                    f"Scope escalation denied: {', '.join(escalated)} not in parent token."
                )
            child_scopes = tuple(req_clean)

        remaining_ttl = parent_claims.exp - current
        if remaining_ttl <= 0:
            raise TokenSecurityError("Parent token has no remaining lifetime.")
        if ttl_seconds is None:
            child_exp = parent_claims.exp
        else:
            if ttl_seconds <= 0:
                raise TokenSecurityError("ttl_seconds must be positive.")
            child_exp = min(parent_claims.exp, current + int(ttl_seconds))

        child_claims = TokenClaims(
            jti=f"nhi_{secrets.token_hex(12)}",
            iss=self._issuer,
            sub=child_sub.strip(),
            aud=target_aud,
            scopes=child_scopes,
            iat=current,
            exp=child_exp,
            parent_jti=parent_claims.jti,
            delegation_depth=parent_claims.delegation_depth + 1,
            max_delegation_depth=parent_claims.max_delegation_depth,
        )
        return self._encode_claims(child_claims)
