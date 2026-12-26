"""NHI Ephemeral Token Minter for short-lived scoped agent capability tokens."""
from .core import (
    NHITokenMinter,
    RevocationRegistry,
    TokenClaims,
    TokenSecurityError,
    VerificationResult,
)

__version__ = "0.1.0"
__all__ = [
    "NHITokenMinter",
    "RevocationRegistry",
    "TokenClaims",
    "TokenSecurityError",
    "VerificationResult",
]
