#!/usr/bin/env python3
"""Fetch daily Merkle roots from mcpmesh.com and append immutably to roots/ + chain.jsonl."""
import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LOG_URL = "https://mcpmesh.com/v1/log?format=json"
ROOT = Path(__file__).resolve().parent
ROOTS_DIR = ROOT / "roots-v2"
CHAIN_PATH = ROOT / "chain-v2.jsonl"
GENESIS_HASH = "0" * 64


def canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_last_chain_entry() -> tuple[int, str]:
    if not CHAIN_PATH.exists():
        return -1, GENESIS_HASH
    lines = [ln.strip() for ln in CHAIN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return -1, GENESIS_HASH
    last = json.loads(lines[-1])
    return int(last["seq"]), str(last["entry_sha256"])


def fetch_roots(url: str = LOG_URL) -> list[dict]:
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "mcpmesh-transparency-anchor/1.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    by_date: dict[str, dict] = {}
    for item in data.get("recent_roots") or []:
        if item and item.get("log_date") and item.get("merkle_root"):
            by_date[str(item["log_date"])] = item
    latest = data.get("latest_merkle_root")
    if latest and latest.get("log_date") and latest.get("merkle_root"):
        by_date[str(latest["log_date"])] = latest

    return [by_date[d] for d in sorted(by_date.keys())]


def anchor_roots(roots: list[dict], *, include_today: bool = False) -> int:
    ROOTS_DIR.mkdir(parents=True, exist_ok=True)
    last_seq, prev_hash = load_last_chain_entry()
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    added = 0
    skipped_today = 0
    tamper_detected = []

    for r in roots:
        log_date = str(r["log_date"]).strip()[:10]
        if not include_today and log_date >= today_utc:
            skipped_today += 1
            continue
        merkle_root = str(r["merkle_root"]).strip().lower()
        root_file = ROOTS_DIR / f"{log_date}.json"

        record = {
            "log_date": log_date,
            "merkle_root": merkle_root,
            "leaf_count": int(r.get("leaf_count") or 0),
            "first_snapshot_id": r.get("first_snapshot_id"),
            "last_snapshot_id": r.get("last_snapshot_id"),
            "computed_at": r.get("computed_at"),
            "source_url": LOG_URL,
        }

        if root_file.exists():
            existing = json.loads(root_file.read_text(encoding="utf-8"))
            existing_root = str(existing.get("merkle_root") or "").strip().lower()
            if existing_root != merkle_root:
                tamper_detected.append(
                    f"MISMATCH on {log_date}: anchored={existing_root} vs live={merkle_root}"
                )
            continue

        # Never overwrite past files: write atomically as a new date record.
        anchored_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        record["anchored_at"] = anchored_at
        root_file.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        next_seq = last_seq + 1
        entry_core = {
            "seq": next_seq,
            "log_date": log_date,
            "merkle_root": merkle_root,
            "leaf_count": record["leaf_count"],
            "anchored_at": anchored_at,
            "prev_entry_sha256": prev_hash,
        }
        entry_hash = sha256_hex(canonical_json(entry_core))
        entry = {**entry_core, "entry_sha256": entry_hash}

        with CHAIN_PATH.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(entry) + "\n")

        last_seq = next_seq
        prev_hash = entry_hash
        added += 1
        print(f"ANCHORED {log_date} merkle_root={merkle_root[:16]}... seq={next_seq}")

    if tamper_detected:
        for msg in tamper_detected:
            print(f"ERROR [TAMPER DETECTED] {msg}", file=sys.stderr)
        return -1

    suffix = f" (skipped {skipped_today} in-progress UTC day(s) >= {today_utc})" if skipped_today else ""
    print(f"Done. Newly anchored: {added}{suffix}")
    return added


def main() -> int:
    roots = fetch_roots()
    if not roots:
        print("No Merkle roots returned by live endpoint.", file=sys.stderr)
        return 1
    res = anchor_roots(roots)
    return 1 if res < 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
