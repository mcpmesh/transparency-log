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


if __name__ == "__main__":
    unittest.main()
