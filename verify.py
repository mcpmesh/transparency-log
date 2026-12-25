#!/usr/bin/env python3
"""Zero-dependency verifier for the MCP Mesh external Merkle root transparency log."""
import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

LOG_URL = "https://mcpmesh.com/v1/log?format=json"
ROOT = Path(__file__).resolve().parent
ROOTS_DIR = ROOT / "roots"
CHAIN_PATH = ROOT / "chain.jsonl"
GENESIS_HASH = "0" * 64


def canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_chain() -> dict[str, str]:
    if not CHAIN_PATH.exists():
        raise ValueError("chain.jsonl not found")
    lines = [ln.strip() for ln in CHAIN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        raise ValueError("chain.jsonl is empty")

    expected_prev = GENESIS_HASH
    expected_seq = 0
    anchored_by_date: dict[str, str] = {}

    for idx, line in enumerate(lines):
        entry = json.loads(line)
        seq = entry.get("seq")
        if seq != expected_seq:
            raise ValueError(f"Line {idx}: expected seq={expected_seq}, got {seq}")
        if entry.get("prev_entry_sha256") != expected_prev:
            raise ValueError(f"Seq {seq}: prev_entry_sha256 mismatch")

        claimed_hash = entry.get("entry_sha256")
        core = {k: v for k, v in entry.items() if k != "entry_sha256"}
        computed_hash = sha256_hex(canonical_json(core))
        if claimed_hash != computed_hash:
            raise ValueError(f"Seq {seq}: entry_sha256 mismatch (claimed={claimed_hash}, computed={computed_hash})")

        log_date = str(entry["log_date"])
        merkle_root = str(entry["merkle_root"]).lower()
        root_file = ROOTS_DIR / f"{log_date}.json"
        if not root_file.exists():
            raise ValueError(f"Seq {seq}: missing root file {root_file.name}")

        file_data = json.loads(root_file.read_text(encoding="utf-8"))
        file_root = str(file_data.get("merkle_root") or "").lower()
        if file_root != merkle_root:
            raise ValueError(f"Seq {seq}: roots/{log_date}.json mismatch vs chain.jsonl")

        anchored_by_date[log_date] = merkle_root
        expected_prev = claimed_hash
        expected_seq += 1

    print(f"OK: verified {expected_seq} chained Merkle root(s) in chain.jsonl & roots/")
    return anchored_by_date


def verify_live(anchored: dict[str, str]) -> None:
    req = urllib.request.Request(
        LOG_URL,
        headers={"Accept": "application/json", "User-Agent": "mcpmesh-transparency-verifier/1.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    live_by_date: dict[str, str] = {}
    for r in data.get("recent_roots") or []:
        if r and r.get("log_date") and r.get("merkle_root"):
            live_by_date[str(r["log_date"])[:10]] = str(r["merkle_root"]).lower()
    latest = data.get("latest_merkle_root")
    if latest and latest.get("log_date") and latest.get("merkle_root"):
        live_by_date[str(latest["log_date"])[:10]] = str(latest["merkle_root"]).lower()

    checked = 0
    for d, mr in sorted(live_by_date.items()):
        if d in anchored:
            if anchored[d] != mr:
                raise ValueError(f"LIVE MISMATCH on {d}: anchored={anchored[d]} vs live={mr}")
            checked += 1
    print(f"OK: live cross-check matched {checked} anchored root(s) on mcpmesh.com")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify MCP Mesh external Merkle root log.")
    parser.add_argument("--live", action="store_true", help="Cross-check anchored roots against live mcpmesh.com/v1/log")
    args = parser.parse_args()
    try:
        anchored = verify_chain()
        if args.live:
            verify_live(anchored)
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
