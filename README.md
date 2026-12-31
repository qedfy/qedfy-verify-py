# qedfy-verify (Python)

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/qedfy/qedfy-verify-py) [![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/qedfy/qedfy-verify-py/badge)](https://scorecard.dev/viewer/?uri=github.com/qedfy/qedfy-verify-py)

⭐ **If QEDFY is useful to you, please star this repository** — it helps other agent builders find it. Try a receipt check in your browser: https://qedfy.com/verify.html

Offline verification of QEDFY `M4CALL01` receipts, receipt chains and the HTTP 428 `X-QEDFY-Receipt`
header. Ed25519 signature by the Intel TDX node key, request/result binding, and `prev_receipt_sha256`
chain continuity with `min_depth`. A receipt is a signed result for the inputs supplied — not permission
to execute. ALLOW is one verified check; execute only if your own policy also allows it.

```python
from qedfy_verify import verify_receipt, verify_chain, verify_qedfy_header
r = verify_receipt(receipt_hex, request)          # r.valid, r.verdict, r.signer
verify_chain(items, min_depth=2)                  # items oldest-first, each with receipt_hex + request
```
Install: `pip install qedfy-verify`. One dependency: `cryptography`.

## Input lock for pools & counterparties (Require X-QEDFY-Receipt / HTTP 428)
A receiving service accepts an order only with a valid ALLOW receipt bound to it:

    import hashlib
    from qedfy_verify import verify_qedfy_header, canonical
    expected = canonical({"kind": "time_reserve_netting", "graph": {"unit": "USDC_micro", "reserve": o["reserve"], "floor": o["floor"], "scenarios": [[o["payout"]]]}})
    req_sha = hashlib.sha256(expected.encode()).hexdigest()
    r = verify_qedfy_header(request.headers.get("X-QEDFY-Receipt", ""), expected_req_sha256=req_sha)
    if not (r.valid and r.verdict == "ALLOW"):
        return make_response("", 428)   # + X-QEDFY-Challenge

Non-custodial: the 0.25 USDC check fee goes to the node, never to this service.

## 0.1.1: answer 428 with a recovery block (parity with @qedfy/verify 0.1.6)

```python
from qedfy_verify import require_qedfy_receipt

out = require_qedfy_receipt(request.headers.get("X-QEDFY-Receipt"), order,
                            expected_request=lambda o: {"kind": "backing_roots", "graph": o})
if not out["ok"]:
    return Response(json.dumps(out["body"]), status_code=out["status"], headers=out["headers"])  # HTTP 428
```

The 428 `X-QEDFY-Challenge` is byte-for-byte the same as the one `@qedfy/verify` 0.1.6 (JavaScript) produces. A cross-language test pins this. It includes `recovery_protocol` (`428 -> 402 -> M4CALL01 -> retry`, `https://api.qedfy.com/v1/call`, issuer, `price_atoms: "250000"`), so an agent can pass the door unattended. `usdc_to_atoms("0.25") == "250000"` uses exact decimal arithmetic. Releases now go through PyPI Trusted Publishing (OIDC) with PEP 740 attestations.

## Canonical Discovery & Provenance
- Paid calls: the Intel TDX enclave `https://p8090.m357.opf-mainnet-rofl-35.rofl.app/v1/call`. After a payment is signed, re-send the same `PAYMENT-SIGNATURE` on 202/502/503/504 — never sign twice.
- Manifests: `https://qedfy.com/.well-known/mcp.json` · `https://qedfy.com/.well-known/trust-proofs.json`
- npm (provenance) and JSR: `@qedfy/guard@^0.1.6` · `@qedfy/verify@^0.1.5` · PyPI: `qedfy-mcp>=0.1.10`

## Documentation

- [FAQ](docs/FAQ.md) — what QEDFY checks, price, verdicts, receipts, “signed once, never twice”
- [API reference](docs/API.md) — every exported function, type and option
- [Troubleshooting](docs/TROUBLESHOOTING.md) — every error message and what to do
- Spec for agents: https://qedfy.com/llms-full.txt · OpenAPI: https://qedfy.com/openapi.json
