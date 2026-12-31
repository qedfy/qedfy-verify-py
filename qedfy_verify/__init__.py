"""qedfy-verify — offline verification of QEDFY M4CALL01 receipts, receipt chains and the
HTTP 428 X-QEDFY-Receipt header. One dependency (cryptography) for Ed25519.

A receipt is a signed diagnostic result for the inputs supplied — not permission to execute,
not proof of solvency. ALLOW is one verified check; execute only if your own policy also allows it.
"""
from __future__ import annotations
import base64, hashlib, json
from dataclasses import dataclass, field
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

QEDFY_NODE_KEYS = ("ad284d1b606fcef165989ade94f4ad4c62bcb0f303b9d1dec7b42fe2ec10a660",)
QEDFY_NODE_URL = "https://p8090.m357.opf-mainnet-rofl-35.rofl.app"
BASE_CHAIN_ID = 8453
RECEIPT_BYTES = 332
MAX_CHAIN = 64
_DOMAIN = b"M4-CALL-v1"
_VERDICTS = {1: "ALLOW", 2: "BLOCK", 3: "INVALID"}


def canonical(x) -> str:
    """Canonical JSON exactly as the node hashes it: sorted keys, no spaces, non-ASCII escaped."""
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _as_text(x):
    return None if x is None else (x if isinstance(x, str) else canonical(x))


@dataclass
class ReceiptFields:
    chain_id: int; req_sha256: str; res_sha256: str; payer: str; tx: str; block: int
    block_hash: str; amount_atoms: int; issued: int; status: int; verdict: str; policy_digest: str


def parse_m4call01(frame: bytes) -> ReceiptFields:
    if len(frame) != RECEIPT_BYTES:
        raise ValueError(f"M4CALL01 is {RECEIPT_BYTES} bytes; got {len(frame)}")
    if frame[:10] != _DOMAIN:
        raise ValueError("not an M4CALL01 receipt")
    u = lambda o: int.from_bytes(frame[o:o + 8], "big")
    v = _VERDICTS.get(frame[229])
    if v is None:
        raise ValueError(f"unknown verdict byte {frame[229]}")
    return ReceiptFields(u(16), frame[56:88].hex(), frame[88:120].hex(), "0x" + frame[120:140].hex(),
                         "0x" + frame[140:172].hex(), u(172), "0x" + frame[180:212].hex(), u(212), u(220),
                         frame[228], v, frame[236:268].hex())


@dataclass
class VerifyResult:
    valid: bool = False; reasons: list = field(default_factory=list); verdict: str | None = None
    signer: str | None = None; receipt_sha256: str | None = None; fields: ReceiptFields | None = None
    request_matches: bool | None = None; result_matches: bool | None = None


def _ed_verify(key_hex: str, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(sig, msg); return True
    except (InvalidSignature, ValueError):
        return False


def verify_receipt(receipt_hex: str, request=None, result=None, *, trusted_keys=QEDFY_NODE_KEYS,
                   expected_chain_id=BASE_CHAIN_ID, expected_amount_atoms=None, expected_payer=None,
                   expected_req_sha256=None, max_age_sec=None, now=None) -> VerifyResult:
    """Verify one receipt offline. Never raises on a bad receipt: returns valid=False with reasons."""
    r = VerifyResult()
    try:
        frame = bytes.fromhex(receipt_hex.strip().removeprefix("0x")); f = parse_m4call01(frame)
    except Exception as e:
        r.reasons.append(str(e)); return r
    r.fields = f; r.verdict = f.verdict; r.receipt_sha256 = hashlib.sha256(frame).hexdigest()
    for k in trusted_keys:
        if _ed_verify(k, frame[268:332], frame[:268]): r.signer = k; break
    if not r.signer: r.reasons.append("signature: not signed by a trusted issuer key")
    if f.status != 1: r.reasons.append(f"status byte {f.status}")
    if f.chain_id != expected_chain_id: r.reasons.append(f"chain {f.chain_id}")
    if expected_amount_atoms is not None and f.amount_atoms != expected_amount_atoms: r.reasons.append(f"amount {f.amount_atoms}")
    if expected_payer and f.payer.lower() != expected_payer.lower(): r.reasons.append(f"payer {f.payer}")
    req = _as_text(request)
    if req is not None:
        r.request_matches = hashlib.sha256(req.encode()).hexdigest() == f.req_sha256
        if not r.request_matches: r.reasons.append("request does not match receipt")
    res = _as_text(result)
    if res is not None:
        r.result_matches = hashlib.sha256(res.encode()).hexdigest() == f.res_sha256
        if not r.result_matches: r.reasons.append("result does not match receipt")
    if expected_req_sha256 and expected_req_sha256.lower() != f.req_sha256:
        r.reasons.append("receipt covers a different request (order binding)")
    if max_age_sec is not None:
        import time as _t
        if (now or int(_t.time())) - f.issued > max_age_sec: r.reasons.append(f"receipt older than {max_age_sec} s")
    r.valid = not r.reasons
    return r


@dataclass
class ChainResult:
    valid: bool = False; length: int = 0; reasons: list = field(default_factory=list)
    links: list = field(default_factory=list); head_sha256: str | None = None


def verify_chain(items, *, min_depth=None, same_payer=True, require_monotonic=True, **opts) -> ChainResult:
    """Verify a chain of receipts oldest-first. items[i] = {"receipt_hex", "request"(, "result")}.
    Each request (i>=1) must carry prev_receipt_sha256 = SHA-256 of the previous receipt frame."""
    out = ChainResult(length=len(items))
    if len(items) > MAX_CHAIN: out.reasons.append(f"chain longer than {MAX_CHAIN}"); return out
    if min_depth and len(items) < min_depth: out.reasons.append(f"chain shorter than {min_depth}")
    prev = None
    for i, it in enumerate(items):
        if it.get("request") is None: out.reasons.append(f"#{i+1}: request missing (needed for the chain link)")
        v = verify_receipt(it["receipt_hex"], it.get("request"), it.get("result"), **opts)
        out.links.append(v)
        if not v.valid: out.reasons.append(f"#{i+1}: " + "; ".join(v.reasons))
        if prev is not None and it.get("request") is not None:
            try:
                link = json.loads(_as_text(it["request"])).get("prev_receipt_sha256")
            except Exception:
                link = None
            if link != prev.receipt_sha256: out.reasons.append(f"#{i+1}: prev_receipt_sha256 does not point to #{i}")
            if same_payer and prev.fields and v.fields and prev.fields.payer != v.fields.payer:
                out.reasons.append(f"#{i+1}: different payer")
            if require_monotonic and prev.fields and v.fields:
                if v.fields.block < prev.fields.block: out.reasons.append(f"#{i+1}: block not monotonic")
                if v.fields.issued < prev.fields.issued: out.reasons.append(f"#{i+1}: issued not monotonic")
        prev = v
    out.head_sha256 = prev.receipt_sha256 if prev else None
    out.valid = (not out.reasons) and len(items) > 0
    return out


def verify_qedfy_header(header_value: str, *, expected_req_sha256=None, max_age_sec=300, **opts) -> VerifyResult:
    """Receiving side: verify an X-QEDFY-Receipt value (Evidence Envelope v1 base64url-JSON, or bare JSON/hex)."""
    s = header_value.strip()
    if s.lower().startswith("x-qedfy-receipt:"): s = s.split(":", 1)[1].strip()
    if s.startswith("{"):
        env = json.loads(s)
    else:
        try:
            env = json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode())
        except Exception:
            env = {"receipt_hex": s}
    return verify_receipt(env["receipt_hex"], env.get("request"), env.get("result"),
                          expected_req_sha256=expected_req_sha256, max_age_sec=max_age_sec, **opts)


# ---------------------------------------------------------------------------------------------------------------
# 0.1.1 — receiving-side lock with a typed recovery block (parity with @qedfy/verify 0.1.6 requireQedfyReceipt).
QEDFY_CALL_URL = "https://api.qedfy.com/v1/call"


def usdc_to_atoms(usdc) -> str:
    """Exact USDC decimal string ("0.25") to atoms ("250000"); no floating point. Raises ValueError on a bad amount."""
    import re
    s = str(usdc)
    m = re.fullmatch(r"(0|[1-9][0-9]{0,11})(?:\.([0-9]{1,6}))?", s)
    if not m: raise ValueError("price_usdc must be a decimal USDC amount with at most 6 decimals: " + s)
    atoms = int(m.group(1)) * 1_000_000 + int((m.group(2) or "").ljust(6, "0"))
    if atoms <= 0: raise ValueError("price_usdc must be positive")
    return str(atoms)


def _atoms_or_none(usdc):
    try: return usdc_to_atoms(usdc)
    except ValueError: return None


def build_challenge(order=None, *, expected_request=None, require_verdict="ALLOW", node_url=None, price_usdc="0.25",
                    trusted_keys=QEDFY_NODE_KEYS) -> dict:
    """The X-QEDFY-Challenge object, field for field as @qedfy/verify 0.1.6 builds it (incl. recovery_protocol)."""
    expected = None
    if expected_request is not None and order is not None:
        er = expected_request(order); expected = er if isinstance(er, str) else canonical(er)
    c = {"v": "QEDFY-CHALLENGE-v1", "node_url": (node_url or QEDFY_NODE_URL) + "/v1/call", "price_usdc": price_usdc,
         "required_verdict": require_verdict, "trusted_keys": list(trusted_keys)}
    if expected is not None:
        c["expected_req_sha256"] = hashlib.sha256(expected.encode()).hexdigest(); c["canonical_request"] = expected
    c["header"] = "X-QEDFY-Receipt (Evidence Envelope v1)"
    c["recovery_protocol"] = {
        "v": "QEDFY-RECOVERY-v1", "flow": ["428", "402", "M4CALL01", "retry"], "gateway": QEDFY_CALL_URL,
        "direct": c["node_url"], "issuer": list(trusted_keys)[0], "price_atoms": _atoms_or_none(price_usdc),
        "network": "eip155:8453", "pay_for": "canonical_request" if expected is not None else "your own order request",
        "retry_header": "X-QEDFY-Receipt", "required_verdict": require_verdict}
    return c


def require_qedfy_receipt(header_value, order=None, *, expected_request=None, require_verdict="ALLOW", node_url=None,
                          price_usdc="0.25", trusted_keys=QEDFY_NODE_KEYS, max_age_sec=300, **opts) -> dict:
    """Accept an order only with a valid QEDFY receipt that covers it. Returns {"ok": True, ...} or an HTTP 428 answer:
    {"ok": False, "status": 428, "headers": {"X-QEDFY-Challenge": ..., "Content-Type": ...}, "body": {...}}.
    Use it in any framework (FastAPI, Flask, Django): copy status, headers and body into the response."""
    ch = build_challenge(order, expected_request=expected_request, require_verdict=require_verdict, node_url=node_url,
                         price_usdc=price_usdc, trusted_keys=trusted_keys)

    def fail(error, reasons):
        return {"ok": False, "status": 428, "headers": {"X-QEDFY-Challenge": json.dumps(ch, separators=(",", ":"), ensure_ascii=False),
                "Content-Type": "application/json"}, "body": {"error": error, "reasons": reasons, "challenge": ch}}
    if not header_value: return fail("QEDFY receipt required", ["no X-QEDFY-Receipt header"])
    try:
        s = header_value.strip()
        env = json.loads(s) if s.startswith("{") else json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode())
        if not isinstance(env, dict) or "receipt_hex" not in env: raise ValueError("no receipt_hex")
    except Exception as e:
        return fail("bad X-QEDFY-Receipt", [str(e)])
    exp = ch.get("canonical_request")
    if exp is not None and env.get("request") is not None and _as_text(env.get("request")) != exp:
        return fail("receipt covers a different order", ["request differs from this order"])
    v = verify_receipt(env["receipt_hex"], env.get("request"), env.get("result"), trusted_keys=trusted_keys,
                       expected_req_sha256=ch.get("expected_req_sha256"), max_age_sec=max_age_sec, **opts)
    reasons = list(v.reasons)
    if v.valid and v.verdict != require_verdict: reasons.append("verdict " + str(v.verdict))
    if reasons: return fail("QEDFY receipt not accepted", reasons)
    return {"ok": True, "verdict": v.verdict, "receipt_sha256": v.receipt_sha256, "payer": v.fields.payer}
