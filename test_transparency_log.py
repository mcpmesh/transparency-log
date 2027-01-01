#!/usr/bin/env python3
"""Zero-dependency unit tests for MCP Mesh external Merkle root transparency log."""
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import anchor
import verify


def _build_rfc6962_tree(leaves: list[str]) -> tuple[str, dict[int, list[dict]]]:
    """Reference RFC 6962 Merkle tree + inclusion proofs for cross-verification."""
    if not leaves:
        return hashlib.sha256(b"mcpmesh:empty").hexdigest(), {}
    level = [hashlib.sha256(b"\x00" + s.encode("utf-8")).digest() for s in leaves]
    proofs: dict[int, list[dict]] = {i: [] for i in range(len(leaves))}
    indices = {i: i for i in range(len(leaves))}

    while len(level) > 1:
        next_level: list[bytes] = []
        n = len(level)
        for idx in range(0, n, 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < n else left
            parent = hashlib.sha256(b"\x01" + left + right).digest()
            next_level.append(parent)
            for orig_i, cur_pos in list(indices.items()):
                if cur_pos == idx:
                    proofs[orig_i].append({"position": "right", "hash": right.hex()})
                    indices[orig_i] = idx // 2
                elif cur_pos == idx + 1:
                    proofs[orig_i].append({"position": "left", "hash": left.hex()})
                    indices[orig_i] = idx // 2
        level = next_level

    return level[0].hex(), proofs


class TestTransparencyLog(unittest.TestCase):
    def test_anchor_appends_finalized_days_skips_today_and_is_idempotent(self):
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        with tempfile.TemporaryDirectory() as td:
            root_dir = Path(td)
            roots_v2 = root_dir / "roots-v2"
            chain_v2 = root_dir / "chain-v2.jsonl"
            sample = [
                {"log_date": "2026-12-23", "merkle_root": "a" * 64, "leaf_count": 40},
                {"log_date": "2026-12-24", "merkle_root": "b" * 64, "leaf_count": 751},
                {"log_date": today, "merkle_root": "c" * 64, "leaf_count": 3},
            ]
            with mock.patch.object(anchor, "ROOTS_DIR", roots_v2), mock.patch.object(
                anchor, "CHAIN_PATH", chain_v2
            ), mock.patch.object(verify, "ROOTS_DIR", roots_v2), mock.patch.object(
                verify, "CHAIN_PATH", chain_v2
            ):
                added = anchor.anchor_roots(sample)
                self.assertEqual(added, 2)
                self.assertTrue((roots_v2 / "2026-12-23.json").exists())
                self.assertTrue((roots_v2 / "2026-12-24.json").exists())
                self.assertFalse((roots_v2 / f"{today}.json").exists())

                # Re-running with identical data is strictly idempotent
                self.assertEqual(anchor.anchor_roots(sample), 0)

                # verify_chain validates both anchored roots
                anchored = verify.verify_chain()
                self.assertEqual(anchored, {"2026-12-23": "a" * 64, "2026-12-24": "b" * 64})

    def test_anchor_detects_retroactive_tampering_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as td:
            root_dir = Path(td)
            roots_v2 = root_dir / "roots-v2"
            chain_v2 = root_dir / "chain-v2.jsonl"
            orig = [{"log_date": "2026-12-23", "merkle_root": "1" * 64, "leaf_count": 10}]
            tampered = [{"log_date": "2026-12-23", "merkle_root": "9" * 64, "leaf_count": 10}]
            with mock.patch.object(anchor, "ROOTS_DIR", roots_v2), mock.patch.object(
                anchor, "CHAIN_PATH", chain_v2
            ):
                self.assertEqual(anchor.anchor_roots(orig), 1)
                self.assertEqual(anchor.anchor_roots(tampered), -1)
                saved = json.loads((roots_v2 / "2026-12-23.json").read_text(encoding="utf-8"))
                self.assertEqual(saved["merkle_root"], "1" * 64)

    def test_verify_chain_rejects_broken_hash_or_root_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            root_dir = Path(td)
            roots_v2 = root_dir / "roots-v2"
            chain_v2 = root_dir / "chain-v2.jsonl"
            with mock.patch.object(anchor, "ROOTS_DIR", roots_v2), mock.patch.object(
                anchor, "CHAIN_PATH", chain_v2
            ), mock.patch.object(verify, "ROOTS_DIR", roots_v2), mock.patch.object(
                verify, "CHAIN_PATH", chain_v2
            ):
                anchor.anchor_roots(
                    [
                        {"log_date": "2026-12-23", "merkle_root": "a" * 64, "leaf_count": 5},
                        {"log_date": "2026-12-24", "merkle_root": "b" * 64, "leaf_count": 6},
                    ]
                )
                # Tamper with roots-v2 file -> must fail loudly
                p = roots_v2 / "2026-12-24.json"
                obj = json.loads(p.read_text(encoding="utf-8"))
                obj["merkle_root"] = "f" * 64
                p.write_text(json.dumps(obj), encoding="utf-8")
                with self.assertRaises(ValueError):
                    verify.verify_chain()

                # Restore root file, then tamper with entry_sha256 in chain-v2.jsonl
                obj["merkle_root"] = "b" * 64
                p.write_text(json.dumps(obj), encoding="utf-8")
                lines = chain_v2.read_text(encoding="utf-8").splitlines()
                e0 = json.loads(lines[0])
                e0["leaf_count"] = 999
                lines[0] = json.dumps(e0)
                chain_v2.write_text("\n".join(lines) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    verify.verify_chain()

    def test_rfc6962_inclusion_proof_verifies_and_rejects_tampering(self):
        leaves = sorted(
            [
                "zapier:88c5f4252f93ba1d",
                "vercel:1111222233334444",
                "webflow:5555666677778888",
                "resend:9999aaaabbbbcccc",
                "notion:ddddeeeeffff0000",
            ]
        )
        root, proofs = _build_rfc6962_tree(leaves)
        for idx, leaf in enumerate(leaves):
            self.assertEqual(verify.compute_inclusion_root(leaf, proofs[idx]), root)

        # Tampered leaf must not match root
        self.assertNotEqual(verify.compute_inclusion_root("zapier:tampered", proofs[0]), root)
        # Invalid sibling length / position must raise ValueError
        with self.assertRaises(ValueError):
            verify.compute_inclusion_root(leaves[0], [{"position": "right", "hash": "abcd"}])
        with self.assertRaises(ValueError):
            verify.compute_inclusion_root(leaves[0], [{"position": "middle", "hash": "a" * 64}])

    def test_verify_corrections_validates_required_fields(self):
        with tempfile.TemporaryDirectory() as td:
            root_dir = Path(td)
            corr = root_dir / "corrections.jsonl"
            corr.write_text(
                json.dumps(
                    {
                        "correction_id": "corr_001",
                        "previous_claim": "old",
                        "corrected_claim": "new",
                        "issued_at": "2026-12-26T00:00:00Z",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            with mock.patch.object(verify, "ROOT", root_dir):
                self.assertEqual(verify.verify_corrections(), 1)
                corr.write_text(json.dumps({"correction_id": "corr_002"}) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    verify.verify_corrections()

    def test_live_repo_chain_and_corrections_are_valid(self):
        anchored = verify.verify_chain()
        self.assertGreaterEqual(len(anchored), 4)
        self.assertGreaterEqual(verify.verify_corrections(), 1)

    def test_rfc8032_ed25519_official_test_vectors(self):
        # RFC 8032 Section 7.1 TEST 1 (empty message)
        pub1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig1 = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertTrue(verify.verify_ed25519_raw(pub1, b"", sig1))
        self.assertFalse(verify.verify_ed25519_raw(pub1, b"x", sig1))

        # RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        pub2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig2 = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        self.assertTrue(verify.verify_ed25519_raw(pub2, b"\x72", sig2))
        bad_sig2 = bytearray(sig2)
        bad_sig2[0] ^= 0x01
        self.assertFalse(verify.verify_ed25519_raw(pub2, b"\x72", bytes(bad_sig2)))

    def test_verify_signed_verdict_matches_production_jwks_and_rejects_tampering(self):
        # Real signed_verdict + JWKS emitted by mcpmesh.com Node crypto.sign(Ed25519)
        jwks = {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "8eKYgsTTUFb77hNPvMbdz2TfyJ9JavCUaTiJzA75ue4",
                    "kid": "mcpmesh-ed25519-v1",
                    "use": "sig",
                    "alg": "EdDSA",
                }
            ]
        }
        signed_verdict = {
            "alg": "EdDSA",
            "kid": "mcpmesh-ed25519-v1",
            "jwks_url": "https://mcpmesh.com/.well-known/jwks.json",
            "issued_at": "2027-01-01T18:23:03.302Z",
            "expires_at": "2027-01-02T18:23:03.302Z",
            "payload_b64": (
                "eyJzZXJ2aWNlIjoibWNwbWVzaC5jb20iLCJzY2FubmVyX3ZlcnNpb24iOiJ2NSIsInNsdWciOiJtY3BtZXNoIiwiZW5kcG9pbnRfdXJsIjoi"
                "aHR0cHM6Ly9tY3BtZXNoLmNvbS9hcGkvbWNwIiwic2NoZW1hX3NoYTI1NiI6IjFmNGRmNWQ2NDY0MzRiYzYzNjA2ZWZmMmE2OWU3OTQ4OTNl"
                "ZWY4MDIzNmNkMmEyYmI2NTZkMDQyYjM4YTg2YjYiLCJvYnNlcnZlZF9hdCI6IjIwMjctMDEtMDFUMTc6NTE6NTYuOTg4WiIsInZlcmRpY3Qi"
                "OiJTQUZFX1RPX01PVU5UIiwiaW5qZWN0aW9uX3Jpc2tfc2NvcmUiOjAsImNvbm5lY3RfdG9rZW5fdGF4IjoyOTM0LCJpc3N1ZWRfYXQiOiIy"
                "MDI3LTAxLTAxVDE4OjIzOjAzLjMwMloiLCJleHBpcmVzX2F0IjoiMjAyNy0wMS0wMlQxODoyMzowMy4zMDJaIn0"
            ),
            "sig_ed25519_b64u": "qM3e0POThv7LCszWZZJQa0NahH16mweJCwcI-6X77pu_aT4jxRldiVVkXLJ5Xj_11VsVz94OR6dQz0tECmLuCw",
        }
        now_valid = datetime(2027, 1, 1, 20, 0, 0, tzinfo=timezone.utc)
        payload = verify.verify_signed_verdict(signed_verdict, jwks, expected_slug="mcpmesh", now_utc=now_valid)
        self.assertEqual(payload["slug"], "mcpmesh")
        self.assertEqual(payload["verdict"], "SAFE_TO_MOUNT")

        # Expired verdict must fail when check_expiry=True
        now_expired = datetime(2027, 1, 3, 0, 0, 0, tzinfo=timezone.utc)
        with self.assertRaises(ValueError):
            verify.verify_signed_verdict(signed_verdict, jwks, expected_slug="mcpmesh", now_utc=now_expired)

        # Wrong slug must fail
        with self.assertRaises(ValueError):
            verify.verify_signed_verdict(signed_verdict, jwks, expected_slug="stripe", now_utc=now_valid)

        # Tampered signature must fail
        tampered = dict(signed_verdict)
        tampered["sig_ed25519_b64u"] = "A" + signed_verdict["sig_ed25519_b64u"][1:]
        with self.assertRaises(ValueError):
            verify.verify_signed_verdict(tampered, jwks, expected_slug="mcpmesh", now_utc=now_valid)

        # Missing kid in JWKS must fail
        with self.assertRaises(ValueError):
            verify.verify_signed_verdict(signed_verdict, {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "other", "x": "AAAA"}]}, now_utc=now_valid)

    def test_verify_merkle_proof_obj_detects_stored_root_and_anchor_mismatch(self):
        leaves = sorted(["mcpmesh:" + "a" * 64, "stripe:" + "b" * 64, "vercel:" + "c" * 64])
        root, proofs = _build_rfc6962_tree(leaves)
        leaf_hash = hashlib.sha256(b"\x00" + leaves[0].encode("utf-8")).hexdigest()
        valid_obj = {
            "log_date": "2026-12-30",
            "leaf_payload": leaves[0],
            "leaf_hash": leaf_hash,
            "computed_root": root,
            "stored_root": root,
            "proof": proofs[0],
        }
        computed, is_anchored = verify.verify_merkle_proof_obj(valid_obj, {"2026-12-30": root}, "test-claim")
        self.assertEqual(computed, root)
        self.assertTrue(is_anchored)

        # Mismatched stored_root must fail loudly
        bad_stored = dict(valid_obj, stored_root="f" * 64)
        with self.assertRaises(ValueError):
            verify.verify_merkle_proof_obj(bad_stored, {"2026-12-30": root}, "test-claim")

        # Mismatched GitHub anchor must fail loudly
        with self.assertRaises(ValueError):
            verify.verify_merkle_proof_obj(valid_obj, {"2026-12-30": "e" * 64}, "test-claim")


if __name__ == "__main__":
    unittest.main()
