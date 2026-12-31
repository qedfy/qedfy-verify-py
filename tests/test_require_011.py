# qedfy-verify 0.1.1 — приёмка: 428 с recovery_protocol, байт-в-байт как @qedfy/verify 0.1.6 (JS). Без сети и без ключей.
import json, pathlib
import pytest
import qedfy_verify as q

FIX = json.loads((pathlib.Path(__file__).parent / "parity_js_0.1.6.json").read_text())


def _py_header(case):
    o = case["opts"]
    kw = dict(price_usdc=o.get("priceUsdc", "0.25"), require_verdict=o.get("requireVerdict", "ALLOW"), node_url=o.get("nodeUrl"),
              trusted_keys=tuple(o.get("trustedKeys", q.QEDFY_NODE_KEYS)))
    if case["er"]: kw["expected_request"] = lambda order: {"kind": "backing_roots", "graph": order}
    return q.require_qedfy_receipt(None, case["order"], **kw)["headers"]["X-QEDFY-Challenge"]


@pytest.mark.parametrize("case", FIX["cases"], ids=[c["name"] for c in FIX["cases"]])
def test_1_challenge_header_byte_for_byte_as_js(case):
    assert _py_header(case) == case["header"]


def test_2_recovery_protocol_fields():
    out = q.require_qedfy_receipt(None)
    assert out["ok"] is False and out["status"] == 428 and out["headers"]["Content-Type"] == "application/json"
    rp = out["body"]["challenge"]["recovery_protocol"]
    assert rp == {"v": "QEDFY-RECOVERY-v1", "flow": ["428", "402", "M4CALL01", "retry"], "gateway": "https://api.qedfy.com/v1/call",
                  "direct": q.QEDFY_NODE_URL + "/v1/call", "issuer": q.QEDFY_NODE_KEYS[0], "price_atoms": "250000",
                  "network": "eip155:8453", "pay_for": "your own order request", "retry_header": "X-QEDFY-Receipt", "required_verdict": "ALLOW"}
    assert q.QEDFY_CALL_URL == "https://api.qedfy.com/v1/call"


def test_3_usdc_to_atoms_exact():
    for u, a in [("0.25", "250000"), ("1", "1000000"), ("0.000001", "1"), ("12.5", "12500000")]:
        assert q.usdc_to_atoms(u) == a
    for bad in ["0", "0.0000001", "-1", "1e3", ".5", " 1", "0.25 ", "abc", ""]:
        with pytest.raises(ValueError):
            q.usdc_to_atoms(bad)


def test_4_bad_header_and_foreign_order_stay_428():
    assert q.require_qedfy_receipt("!!!")["body"]["error"] == "bad X-QEDFY-Receipt"
    env = json.dumps({"receipt_hex": "00" * 332, "request": {"kind": "backing_roots", "graph": {"other": 1}}})
    out = q.require_qedfy_receipt(env, {"mine": 1}, expected_request=lambda o: {"kind": "backing_roots", "graph": o})
    assert out["status"] == 428 and out["body"]["error"] == "receipt covers a different order"
    out = q.require_qedfy_receipt(json.dumps({"receipt_hex": "00" * 332}))
    assert out["status"] == 428 and out["body"]["error"] == "QEDFY receipt not accepted"
