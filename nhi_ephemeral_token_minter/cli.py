"""CLI entrypoint for nhi-ephemeral-token-minter."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import NHITokenMinter, RevocationRegistry, TokenSecurityError


DEFAULT_DEMO_SECRET = b"demo-nhi-hmac-key-do-not-use-prod"


def _run_demo() -> Dict[str, Any]:
    minter = NHITokenMinter(secret_key=DEFAULT_DEMO_SECRET, issuer="nhi.demo")
    registry = RevocationRegistry()
    now = 1_780_000_000

    root_token = minter.mint(
        sub="agent:orchestrator",
        aud="mcp://github",
        scopes=["repo:read", "issue:read", "issue:write"],
        ttl_seconds=300,
        now=now,
    )
    child_token = minter.attenuate(
        root_token,
        child_sub="agent:triage-worker",
        requested_scopes=["issue:read"],
        ttl_seconds=90,
        now=now + 5,
        registry=registry,
    )
    child_ok = minter.verify(
        child_token,
        expected_aud="mcp://github",
        required_scopes=["issue:read"],
        now=now + 10,
        registry=registry,
    )
    write_denied = minter.verify(
        child_token,
        expected_aud="mcp://github",
        required_scopes=["issue:write"],
        now=now + 10,
        registry=registry,
    )
    if child_ok.claims is not None:
        registry.revoke(child_ok.claims.jti, expires_at=child_ok.claims.exp)
    revoked_check = minter.verify(
        child_token,
        expected_aud="mcp://github",
        required_scopes=["issue:read"],
        now=now + 11,
        registry=registry,
    )
    return {
        "demo": True,
        "root_token_preview": root_token[:28] + "...",
        "child_valid": child_ok.to_dict(),
        "attenuation_blocked_write": write_denied.to_dict(),
        "after_revocation": revoked_check.to_dict(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nhi-ephemeral-token-minter",
        description="Mint, attenuate, and verify short-lived NHI capability tokens.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in NHI token lifecycle demo")
    parser.add_argument("--input", type=str, help="Path to JSON file specifying mint/verify/attenuate operation")
    args = parser.parse_args(argv)

    if args.demo:
        print(json.dumps(_run_demo(), indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <file.json> or --demo")

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        secret = raw.get("secret", DEFAULT_DEMO_SECRET.decode("utf-8")).encode("utf-8")
        issuer = raw.get("issuer", "nhi.cli")
        minter = NHITokenMinter(secret_key=secret, issuer=issuer)
        action = raw.get("action", "mint")

        if action == "mint":
            tok = minter.mint(
                sub=raw["sub"],
                aud=raw["aud"],
                scopes=raw["scopes"],
                ttl_seconds=int(raw.get("ttl_seconds", 300)),
                now=raw.get("now"),
            )
            res = minter.verify(tok, expected_aud=raw["aud"], now=raw.get("now"))
            print(json.dumps({"token": tok, "verification": res.to_dict()}, indent=2))
            return 0
        if action == "verify":
            res = minter.verify(
                raw["token"],
                expected_aud=raw["expected_aud"],
                required_scopes=raw.get("required_scopes", []),
                now=raw.get("now"),
            )
            print(json.dumps(res.to_dict(), indent=2))
            return 0 if res.valid else 2
        raise TokenSecurityError(f"Unsupported action '{action}'.")
    except (OSError, KeyError, json.JSONDecodeError, TokenSecurityError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
