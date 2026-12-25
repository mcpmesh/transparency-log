# MCP Mesh Transparency Log (External Merkle Anchor)

Independent, append-only public mirror of daily UTC SHA-256 Merkle roots published by [mcpmesh.com/log](https://mcpmesh.com/log).

This repository pulls strictly from the public endpoint `https://mcpmesh.com/v1/log?format=json` via GitHub Actions (`github-actions[bot]`) with **zero database credentials**.

## Guarantee
- **Append-only:** Existing files under `roots/YYYY-MM-DD.json` are **never overwritten**. If a previously anchored `merkle_root` ever changes on `mcpmesh.com`, the workflow **fails loudly** instead of modifying history.
- **Hash-chained:** Every entry in `chain.jsonl` links to the previous entry's SHA-256 (`prev_entry_sha256` -> `entry_sha256`).
- **Independently verifiable:** Run `python3 verify.py` locally with zero third-party dependencies.

## Layout
```text
roots/YYYY-MM-DD.json          # Immutable daily Merkle root snapshots
chain.jsonl                    # Append-only hash-chained ledger
chain.jsonl.ots                # OpenTimestamps Bitcoin anchor proof (updated by CI)
corrections.jsonl              # Append-only errata & false-positive retraction log
anchor.py                      # Daily pull + finalized-UTC-day tamper-detection script
verify.py                      # Zero-dependency local, --live & --hash proof verifier
.github/workflows/anchor.yml   # Daily 00:30 UTC GitHub Action
```

## Verify Locally
```bash
# Verify local hash chain + corrections.jsonl
python3 verify.py

# Cross-check against live https://mcpmesh.com/v1/log?format=json
python3 verify.py --live

# Cryptographically verify a single vendor snapshot against the GitHub-anchored Merkle root
python3 verify.py --hash <schema_sha256>
```

## Scope Note
This log proves **observation consistency and non-retroactive tampering** of daily Merkle roots once anchored. It does not independently attest to runtime backend behavior of third-party MCP servers.

## Brand Disambiguation
`mcpmesh.com` is the MCP Pre-Flight DNS & Scanner v5 readiness index (CC-BY-SA-4.0). It is unrelated to `mcp-mesh.ai` or the Rust `mcpmesh` crate.
