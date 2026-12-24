import json, hashlib, os, pathlib, pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from qedfy_verify import verify_receipt, verify_chain, verify_qedfy_header, canonical, parse_m4call01

HERE = pathlib.Path(__file__).parent
load = lambda n: json.load(open(HERE / n))
NODE = "ad284d1b606fcef165989ade94f4ad4c62bcb0f303b9d1dec7b42fe2ec10a660"

# ---------- real mainnet receipts ----------
def test_real_ledger_allow():
    j = load("01_ledger_conservation.json")
    r = verify_receipt(j["receipt_hex"], j["request"])
    assert r.valid and r.verdict == "ALLOW" and r.signer == NODE and r.request_matches is True

def test_real_first_block():
    j = load("first-block.json")
    r = verify_receipt(j["receipt_hex"], j["request"], j["result"])
    assert r.valid and r.verdict == "BLOCK" and r.request_matches is True and r.result_matches is True

def test_real_second_receipt_signature_and_order():
    j1, j2 = load("01_ledger_conservation.json"), load("02_check_horizon.json")
    r2 = verify_receipt(j2["receipt_hex"])              # 02 has no request field; signature + fields still verify
    assert r2.signer == NODE and r2.verdict == "ALLOW"
    f1 = parse_m4call01(bytes.fromhex(j1["receipt_hex"]))
    f2 = parse_m4call01(bytes.fromhex(j2["receipt_hex"]))
    assert f2.block > f1.block and f1.payer == f2.payer   # ordered, same payer
    assert f2.req_sha256 == "ad8fce9664d7250603e57ad5c50fc025d29f756e52abc23a8fdbded951abaf78"

def test_tamper_breaks_signature():
    j = load("01_ledger_conservation.json")
    b = bytearray(bytes.fromhex(j["receipt_hex"])); b[300] ^= 1
    r = verify_receipt(b.hex())
    assert not r.valid and r.signer is None

# ---------- synthetic signed chain (full prev-link logic) ----------
def _mk(sk, request: dict, prev_frame: bytes | None, block: int, issued: int, verdict=1):
    body = bytearray(268)
    body[0:10] = b"M4-CALL-v1"
    body[16:24] = (8453).to_bytes(8, "big")
    body[56:88] = hashlib.sha256(canonical(request).encode()).digest()
    body[88:120] = hashlib.sha256(b"{}").digest()
    body[120:140] = bytes.fromhex("7be2e8df9b7da4f70362b4be3914e7229c884060")
    body[172:180] = block.to_bytes(8, "big")
    body[212:220] = (250000).to_bytes(8, "big")
    body[220:228] = issued.to_bytes(8, "big")
    body[228] = 1; body[229] = verdict
    sig = sk.sign(bytes(body))
    return bytes(body) + sig

def test_synthetic_chain_depth2():
    sk = Ed25519PrivateKey.generate(); pub = sk.public_key().public_bytes_raw().hex()
    req1 = {"kind": "ledger_conservation", "graph": {"unit": "USDC_micro", "total": 100, "ops": []}}
    f1 = _mk(sk, req1, None, 100, 1000)
    prev = hashlib.sha256(f1).hexdigest()
    req2 = {"kind": "time_reserve_netting", "graph": {"unit": "USDC_micro", "reserve": 100, "floor": 10, "scenarios": [[20]]}, "prev_receipt_sha256": prev}
    f2 = _mk(sk, req2, f1, 200, 1100)
    items = [{"receipt_hex": f1.hex(), "request": req1}, {"receipt_hex": f2.hex(), "request": req2}]
    out = verify_chain(items, min_depth=2, trusted_keys=[pub])
    assert out.valid and out.length == 2
    assert not verify_chain(items, min_depth=3, trusted_keys=[pub]).valid          # too short
    bad = [items[0], {"receipt_hex": f2.hex(), "request": {**req2, "prev_receipt_sha256": "00"*32}}]
    assert not verify_chain(bad, trusted_keys=[pub]).valid                         # broken link
    assert not verify_chain([items[1], items[0]], trusted_keys=[pub]).valid        # wrong order (link+monotonic)

def test_header_helper():
    j = load("01_ledger_conservation.json")
    import base64
    env = base64.urlsafe_b64encode(json.dumps({"v": "QEDFY-EVIDENCE-v1", "receipt_hex": j["receipt_hex"], "request": j["request"]}).encode()).decode().rstrip("=")
    r = verify_qedfy_header(env, max_age_sec=10**12)
    assert r.valid and r.verdict == "ALLOW"
