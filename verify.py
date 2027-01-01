#!/usr/bin/env python3
"""Zero-dependency verifier for the MCP Mesh external Merkle root transparency log & Ed25519 verdicts."""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LOG_URL = "https://mcpmesh.com/v1/log?format=json"
JWKS_URL = "https://mcpmesh.com/.well-known/jwks.json"
SERVER_URL_TMPL = "https://mcpmesh.com/v1/server?vendor={slug}"
CLAIM_URL_TMPL = "https://mcpmesh.com/v1/claims/{claim_id}?format=json"
PROOF_URL_TMPL = "https://mcpmesh.com/verify?hash={hash}&format=proof"
ROOT = Path(__file__).resolve().parent
ROOTS_DIR = ROOT / "roots-v2"
CHAIN_PATH = ROOT / "chain-v2.jsonl"
GENESIS_HASH = "0" * 64
USER_AGENT = "mcpmesh-transparency-verifier/2.0"

# --- Pure-Python RFC 8032 Ed25519 Verifier (zero external dependencies) ---
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, -1, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - xx) % _ED_P != 0:
        raise ValueError("Invalid Ed25519 curve point")
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ID = (0, 1, 1, 0)


def _ed_point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_point_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = _ED_ID
    cur = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, cur)
        cur = _ed_point_add(cur, cur)
        k >>= 1
    return acc


def _ed_point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _ED_P == 0 and (y1 * z2 - y2 * z1) % _ED_P == 0


def _ed_decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise ValueError("Ed25519 point must be 32 bytes")
    val = int.from_bytes(raw, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    if y >= _ED_P:
        raise ValueError("Ed25519 y coordinate out of range")
    x = _ed_xrecover(y)
    if x == 0 and sign == 1:
        raise ValueError("Non-canonical Ed25519 point")
    if (x & 1) != sign:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def verify_ed25519_raw(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    """Verify a raw RFC 8032 Ed25519 signature with zero external dependencies."""
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    try:
        a_pt = _ed_decode_point(pub_bytes)
        r_bytes = sig_bytes[:32]
        r_pt = _ed_decode_point(r_bytes)
        s = int.from_bytes(sig_bytes[32:], "little")
        if s >= _ED_L:
            return False
        k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % _ED_L
        lhs = _ed_point_mul(s, _ED_B)
        rhs = _ed_point_add(r_pt, _ed_point_mul(k, a_pt))
        return _ed_point_equal(lhs, rhs)
    except Exception:
        return False


def b64url_decode(text: str) -> bytes:
    clean = text.strip()
    pad = "=" * ((4 - len(clean) % 4) % 4)
    return base64.urlsafe_b64decode(clean + pad)


def fetch_json(url: str) -> dict:
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_iso_utc(ts: str) -> datetime:
    clean = str(ts).strip()
    if clean.endswith("Z"):
        clean = clean[:-1] + "+00:00"
    dt = datetime.fromisoformat(clean)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def verify_signed_verdict(
    signed_verdict: dict,
    jwks: dict,
    *,
    expected_slug: str | None = None,
    check_expiry: bool = True,
    now_utc: datetime | None = None,
) -> dict:
    """Verify an Ed25519 (EdDSA) mcpmesh.com signed_verdict against a JWKS document."""
    if not isinstance(signed_verdict, dict):
        raise ValueError("Missing signed_verdict object")
    if signed_verdict.get("alg") != "EdDSA":
        raise ValueError(f"Unsupported verdict alg: {signed_verdict.get('alg')}")

    kid = str(signed_verdict.get("kid") or "")
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        raise ValueError("JWKS document contains no keys")

    matching = [
        k for k in keys
        if isinstance(k, dict) and k.get("kty") == "OKP" and k.get("crv") == "Ed25519"
        and (not kid or k.get("kid") == kid)
    ]
    if not matching:
        raise ValueError(f"No Ed25519 public key in JWKS matching kid='{kid}'")

    pub_bytes = b64url_decode(str(matching[0].get("x") or ""))
    payload_b64 = str(signed_verdict.get("payload_b64") or "")
    sig_b64u = str(signed_verdict.get("sig_ed25519_b64u") or "")
    if not payload_b64 or not sig_b64u:
        raise ValueError("signed_verdict missing payload_b64 or sig_ed25519_b64u")

    sig_bytes = b64url_decode(sig_b64u)
    if not verify_ed25519_raw(pub_bytes, payload_b64.encode("utf-8"), sig_bytes):
        raise ValueError("Ed25519 signature verification FAILED (payload or signature tampered)")

    payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    if payload.get("service") != "mcpmesh.com":
        raise ValueError(f"Unexpected verdict service: {payload.get('service')}")
    if expected_slug and str(payload.get("slug") or "").lower() != expected_slug.strip().lower():
        raise ValueError(f"Verdict slug mismatch: expected '{expected_slug}', got '{payload.get('slug')}'")

    if check_expiry and payload.get("expires_at"):
        exp = parse_iso_utc(str(payload["expires_at"]))
        now = now_utc or datetime.now(timezone.utc)
        if now > exp:
            raise ValueError(f"Signed verdict expired at {payload['expires_at']}")

    return payload


def verify_chain() -> dict[str, str]:
    if not CHAIN_PATH.exists():
        raise ValueError("chain-v2.jsonl not found")
    lines = [ln.strip() for ln in CHAIN_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        raise ValueError("chain-v2.jsonl is empty")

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
            raise ValueError(f"Seq {seq}: roots-v2/{log_date}.json mismatch vs chain-v2.jsonl")

        anchored_by_date[log_date] = merkle_root
        expected_prev = claimed_hash
        expected_seq += 1

    print(f"OK: verified {expected_seq} chained Merkle root(s) in {CHAIN_PATH.name} & {ROOTS_DIR.name}/")
    return anchored_by_date


def verify_live(anchored: dict[str, str]) -> None:
    data = fetch_json(LOG_URL)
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


def verify_corrections() -> int:
    corr_path = ROOT / "corrections.jsonl"
    if not corr_path.exists():
        return 0
    count = 0
    for idx, line in enumerate(corr_path.read_text(encoding="utf-8").splitlines()):
        s = line.strip()
        if not s:
            continue
        obj = json.loads(s)
        for req_key in ("correction_id", "previous_claim", "corrected_claim", "issued_at"):
            if not obj.get(req_key):
                raise ValueError(f"corrections.jsonl line {idx}: missing '{req_key}'")
        count += 1
    print(f"OK: validated {count} append-only errata record(s) in corrections.jsonl")
    return count


def compute_inclusion_root(leaf_payload: str, proof: list[dict]) -> str:
    current = hashlib.sha256(b"\x00" + leaf_payload.encode("utf-8")).digest()
    for step in proof:
        pos = step.get("position")
        sib_hex = str(step.get("hash") or "")
        if len(sib_hex) != 64:
            raise ValueError("Invalid sibling hash length in proof")
        sib = bytes.fromhex(sib_hex)
        if pos == "left":
            current = hashlib.sha256(b"\x01" + sib + current).digest()
        elif pos == "right":
            current = hashlib.sha256(b"\x01" + current + sib).digest()
        else:
            raise ValueError(f"Invalid proof position: {pos}")
    return current.hex()


def verify_merkle_proof_obj(merkle: dict, anchored: dict[str, str], label: str) -> tuple[str, bool]:
    """Verify an RFC 6962 inclusion proof dict against stored_root & GitHub-anchored roots."""
    log_date = str(merkle.get("log_date") or "")[:10]
    leaf_payload = str(merkle.get("leaf_payload") or "")
    proof = list(merkle.get("proof") or [])
    if not log_date or not leaf_payload:
        raise ValueError(f"{label}: incomplete merkle proof object")

    computed_leaf = hashlib.sha256(b"\x00" + leaf_payload.encode("utf-8")).hexdigest()
    claimed_leaf = str(merkle.get("leaf_hash") or "").lower()
    if claimed_leaf and computed_leaf != claimed_leaf:
        raise ValueError(f"{label}: leaf_hash mismatch (computed={computed_leaf}, claimed={claimed_leaf})")

    computed = compute_inclusion_root(leaf_payload, proof)
    claimed_computed = str(merkle.get("computed_root") or "").lower()
    if claimed_computed and computed != claimed_computed:
        raise ValueError(f"{label}: computed_root mismatch (recomputed={computed}, endpoint={claimed_computed})")

    claimed_stored = str(merkle.get("stored_root") or "").lower()
    if claimed_stored and computed != claimed_stored:
        raise ValueError(f"{label}: stored_root mismatch (recomputed={computed}, stored={claimed_stored})")

    if log_date in anchored:
        if computed != anchored[log_date]:
            raise ValueError(
                f"ANCHOR MISMATCH on {log_date}: proof root={computed} vs GitHub-anchored={anchored[log_date]}"
            )
        print(f"OK: {label} cryptographically PROVEN inside GitHub-anchored root for {log_date} ({computed[:16]}...)")
        return computed, True

    print(
        f"OK (provisional): {label} verified against live computed root {computed[:16]}... "
        f"({log_date} UTC seals on GitHub at 00:30 UTC next day)"
    )
    return computed, False


def verify_snapshot_proof(target_hash: str, anchored: dict[str, str]) -> None:
    clean = target_hash.strip().lower().removeprefix("sha256:")
    data = fetch_json(PROOF_URL_TMPL.format(hash=urllib.parse.quote(clean)))
    if not data.get("verified") or not data.get("merkle"):
        raise ValueError(f"Snapshot hash '{clean}' not found in proof endpoint")
    slug = (data.get("snapshot") or {}).get("entity_slug") or "unknown"
    verify_merkle_proof_obj(data["merkle"], anchored, f"snapshot '{clean[:16]}...' ({slug})")


def verify_claim_proof(claim_id: str, anchored: dict[str, str]) -> None:
    clean_id = claim_id.strip()
    data = fetch_json(CLAIM_URL_TMPL.format(claim_id=urllib.parse.quote(clean_id, safe=":")))
    claim = data.get("claim") if isinstance(data, dict) else None
    if not isinstance(claim, dict):
        raise ValueError(f"Claim '{clean_id}' not found")
    vp = claim.get("verification_proof") or {}
    mp = vp.get("merkle_proof")
    if not isinstance(mp, dict):
        raise ValueError(f"Claim '{clean_id}' does not include an inline merkle_proof")
    verify_merkle_proof_obj(mp, anchored, f"claim '{clean_id}'")


def verify_server_dossier(slug: str, anchored: dict[str, str], *, jwks_url: str = JWKS_URL) -> dict:
    clean_slug = slug.strip().lower()
    dossier = fetch_json(SERVER_URL_TMPL.format(slug=urllib.parse.quote(clean_slug)))
    if not dossier.get("found"):
        raise ValueError(f"Server '{clean_slug}' not found on mcpmesh.com")
    signed = dossier.get("signed_verdict")
    if not isinstance(signed, dict):
        raise ValueError(f"Server '{clean_slug}' response missing signed_verdict")

    jwks = fetch_json(jwks_url)
    payload = verify_signed_verdict(signed, jwks, expected_slug=clean_slug, check_expiry=True)
    print(
        f"OK: Ed25519 signature VERIFIED for '{clean_slug}' (kid={signed.get('kid')}, "
        f"verdict={payload.get('verdict')}, tokens={payload.get('connect_token_tax')}, "
        f"expires={payload.get('expires_at')})"
    )

    schema_sha = str(payload.get("schema_sha256") or "").strip().lower()
    if schema_sha and len(schema_sha) == 64:
        verify_snapshot_proof(schema_sha, anchored)
    else:
        print(f"NOTE: '{clean_slug}' has no 64-char live schema_sha256 to Merkle-prove (auth-gated or docs-only).")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify MCP Mesh transparency log, Merkle proofs, and Ed25519 verdicts.")
    parser.add_argument("--live", action="store_true", help="Cross-check anchored roots against live mcpmesh.com/v1/log")
    parser.add_argument("--hash", dest="target_hash", help="Fetch and cryptographically verify a snapshot inclusion proof")
    parser.add_argument("--server", dest="server_slug", help="Verify Ed25519 signed_verdict (via JWKS) + RFC 6962 Merkle proof for a server slug")
    parser.add_argument("--claim", dest="claim_id", help="Fetch and cryptographically verify an atomic claim's RFC 6962 Merkle proof")
    parser.add_argument("--jwks-url", default=JWKS_URL, help=f"Override JWKS URL (default: {JWKS_URL})")
    args = parser.parse_args()
    try:
        anchored = verify_chain()
        verify_corrections()
        if args.live:
            verify_live(anchored)
        if args.target_hash:
            verify_snapshot_proof(args.target_hash, anchored)
        if args.claim_id:
            verify_claim_proof(args.claim_id, anchored)
        if args.server_slug:
            verify_server_dossier(args.server_slug, anchored, jwks_url=args.jwks_url)
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
