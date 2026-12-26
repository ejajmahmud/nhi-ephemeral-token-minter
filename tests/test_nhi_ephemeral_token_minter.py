"""Unit tests for nhi-ephemeral-token-minter."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from nhi_ephemeral_token_minter import (
    NHITokenMinter,
    RevocationRegistry,
    TokenSecurityError,
)
from nhi_ephemeral_token_minter.cli import main


class TestNHIEphemeralTokenMinter(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = b"test-nhi-secret-key-at-least-32b"
        self.minter = NHITokenMinter(secret_key=self.secret, issuer="nhi.test", clock_skew_seconds=2)
        self.now = 1_780_000_000

    def test_mint_and_verify_roundtrip(self) -> None:
        tok = self.minter.mint(
            sub="agent:sql-reader",
            aud="mcp://postgres",
            scopes=["db:select", "db:explain"],
            ttl_seconds=120,
            now=self.now,
        )
        res = self.minter.verify(
            tok,
            expected_aud="mcp://postgres",
            required_scopes=["db:select"],
            now=self.now + 30,
        )
        self.assertTrue(res.valid)
        self.assertIsNotNone(res.claims)
        assert res.claims is not None
        self.assertEqual(res.claims.sub, "agent:sql-reader")
        self.assertEqual(res.claims.scopes, ("db:explain", "db:select"))

    def test_expired_and_audience_mismatch_rejected(self) -> None:
        tok = self.minter.mint("agent:a", "mcp://s1", ["read"], ttl_seconds=30, now=self.now)
        expired = self.minter.verify(tok, expected_aud="mcp://s1", now=self.now + 40)
        self.assertFalse(expired.valid)
        self.assertIn("expired", expired.reason.lower())

        wrong_aud = self.minter.verify(tok, expected_aud="mcp://s2", now=self.now + 5)
        self.assertFalse(wrong_aud.valid)
        self.assertIn("audience", wrong_aud.reason.lower())

    def test_attenuation_restricts_scopes_and_blocks_escalation(self) -> None:
        parent = self.minter.mint(
            "agent:parent",
            "mcp://repo",
            ["repo:read", "repo:write"],
            ttl_seconds=200,
            max_delegation_depth=2,
            now=self.now,
        )
        child = self.minter.attenuate(
            parent,
            child_sub="agent:child",
            requested_scopes=["repo:read"],
            ttl_seconds=50,
            now=self.now + 10,
        )
        res = self.minter.verify(child, "mcp://repo", required_scopes=["repo:read"], now=self.now + 20)
        self.assertTrue(res.valid)
        assert res.claims is not None
        self.assertEqual(res.claims.delegation_depth, 1)
        self.assertEqual(res.claims.exp, self.now + 60)

        with self.assertRaises(TokenSecurityError):
            self.minter.attenuate(parent, "agent:rogue", requested_scopes=["repo:admin"], now=self.now + 10)

    def test_delegation_depth_limit_enforced(self) -> None:
        t0 = self.minter.mint("a0", "mcp://x", ["read"], max_delegation_depth=1, now=self.now)
        t1 = self.minter.attenuate(t0, "a1", now=self.now + 1)
        with self.assertRaises(TokenSecurityError):
            self.minter.attenuate(t1, "a2", now=self.now + 2)

    def test_revocation_blocks_token_and_child_chain(self) -> None:
        reg = RevocationRegistry()
        parent = self.minter.mint("a0", "mcp://x", ["read"], ttl_seconds=100, now=self.now)
        child = self.minter.attenuate(parent, "a1", now=self.now + 1, registry=reg)
        parent_res = self.minter.verify(parent, "mcp://x", now=self.now + 2)
        assert parent_res.claims is not None
        reg.revoke(parent_res.claims.jti, expires_at=parent_res.claims.exp)

        child_res = self.minter.verify(child, "mcp://x", now=self.now + 3, registry=reg)
        self.assertFalse(child_res.valid)
        self.assertIn("revoked", child_res.reason.lower())
        self.assertEqual(reg.prune_expired(now=self.now + 200), 1)

    def test_tampered_signature_rejected(self) -> None:
        tok = self.minter.mint("a0", "mcp://x", ["read"], now=self.now)
        tampered = tok[:-4] + ("AAAA" if not tok.endswith("AAAA") else "BBBB")
        res = self.minter.verify(tampered, "mcp://x", now=self.now + 1)
        self.assertFalse(res.valid)
        self.assertIn("signature", res.reason.lower())

        with self.assertRaises(TokenSecurityError):
            NHITokenMinter(secret_key=b"too-short")

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--demo"])
        self.assertEqual(code, 0)
        demo_out = json.loads(buf.getvalue())
        self.assertTrue(demo_out["child_valid"]["valid"])
        self.assertFalse(demo_out["after_revocation"]["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            req_path = Path(tmp) / "mint.json"
            req_path.write_text(
                json.dumps({
                    "action": "mint",
                    "sub": "agent:cli",
                    "aud": "mcp://tool",
                    "scopes": ["tool:run"],
                    "ttl_seconds": 60,
                    "now": self.now,
                }),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code2 = main(["--input", str(req_path)])
            self.assertEqual(code2, 0)
            out2 = json.loads(buf2.getvalue())
            self.assertTrue(out2["verification"]["valid"])


if __name__ == "__main__":
    unittest.main()
