# MCP Mesh Transparency Log (External Merkle Anchor & Offline Verifier)

Independent, append-only public mirror of daily UTC SHA-256 Merkle roots published by [mcpmesh.com/log](https://mcpmesh.com/log), plus a **zero-dependency offline verifier** (`verify.py`) for RFC 6962 Merkle inclusion proofs and Ed25519 (`EdDSA`) signed verdicts.

This repository pulls strictly from the public endpoint `https://mcpmesh.com/v1/log?format=json` via GitHub Actions (`github-actions[bot]`) with **zero database credentials**.

## Guarantee & UTC Sealing Schedule
- **Append-only:** Existing files under `roots-v2/YYYY-MM-DD.json` are **never overwritten**. If a previously anchored `merkle_root` ever changes on `mcpmesh.com`, the workflow **fails loudly** instead of modifying history.
- **Completed UTC Day Sealing (`00:30 UTC`):** `anchor.yml` runs daily at **`00:30 UTC`** and anchors every completed UTC day (`log_date < today_utc`). The current in-progress UTC day is intentionally provisional on `mcpmesh.com/log` until `00:30 UTC` the following day so mid-day snapshots never conflict with a sealed root.
- **Zero-Snapshot Quiet Days:** If `0` new snapshots are captured during a UTC day (e.g., `2026-12-27`, documented in `corrections.jsonl` as `err_2026-12-27_001`), no snapshot leaf tree is emitted for that date.
- **Hash-chained + Bitcoin OpenTimestamps:** Every entry in `chain-v2.jsonl` links to the previous entry's SHA-256 (`prev_entry_sha256` -> `entry_sha256`) and is timestamped on Bitcoin via `chain-v2.jsonl.ots`.
- **Zero-Dependency Ed25519 + RFC 6962 Verification:** `verify.py` implements RFC 8032 Ed25519 verification and RFC 6962 Merkle tree verification using Python's standard library alone (`pip install` not required).

## Layout
```text
roots-v2/YYYY-MM-DD.json       # Immutable daily v2 Merkle roots (sorted <slug>:<sha256>)
chain-v2.jsonl                 # Append-only hash-chained v2 ledger
chain-v2.jsonl.ots             # OpenTimestamps Bitcoin anchor proof (updated by CI)
roots/ & chain.jsonl           # Legacy v1 archive preserved permanently (see err_2026-12-26_001)
corrections.jsonl              # Append-only errata, false-positive retractions & empty-day notes
anchor.py                      # Daily pull + finalized-UTC-day tamper-detection script
verify.py                      # Zero-dependency chain, RFC 6962 Merkle & Ed25519 verdict verifier
test_transparency_log.py       # Unit tests (RFC 8032 vectors, RFC 6962 proofs, tamper detection)
.github/workflows/anchor.yml   # Daily 00:30 UTC GitHub Action
```

## Verify Locally (1 Command, Zero Dependencies)
```bash
# 1. Verify local hash chain + corrections.jsonl offline
python3 verify.py

# 2. Cross-check anchored roots against live https://mcpmesh.com/v1/log?format=json
python3 verify.py --live

# 3. Verify a server's Ed25519 signed_verdict (via /.well-known/jwks.json) + RFC 6962 Merkle proof
python3 verify.py --live --server mcpmesh

# 4. Verify a single atomic claim's inline RFC 6962 Merkle proof
python3 verify.py --claim clm:mcpmesh:1f4df5d64643:version

# 5. Verify a specific snapshot schema_sha256 against the GitHub-anchored Merkle root
python3 verify.py --hash <schema_sha256>
```

## Scope Note
This log proves **observation consistency, Ed25519 verdict authenticity, and non-retroactive tampering** of daily Merkle roots once anchored. It does not independently attest to runtime backend behavior of third-party MCP servers.

## Brand Disambiguation
`mcpmesh.com` is the MCP Pre-Flight DNS & Scanner v5 readiness observatory (CC-BY-SA-4.0, operated by Zilch Labs — `security@mcpmesh.com`). It is unrelated to `mcp-mesh.ai` or the Rust `mcpmesh` crate.
