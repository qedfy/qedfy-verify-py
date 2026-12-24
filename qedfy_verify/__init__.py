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
