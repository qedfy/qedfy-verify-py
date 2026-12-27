# qedfy-verify (Python)

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/qedfy/qedfy-verify-py) [![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/qedfy/qedfy-verify-py/badge)](https://scorecard.dev/viewer/?uri=github.com/qedfy/qedfy-verify-py)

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

## Canonical Discovery & Provenance
- Gateway: `https://api.qedfy.com/v1/call` (307 -> Intel TDX enclave; use `curl -L`)
- Manifests: `https://qedfy.com/.well-known/mcp.json` · `https://qedfy.com/.well-known/trust-proofs.json`
- JSR: `@qedfy/verify@0.1.3` (18/18, Sigstore Rekor) · `@qedfy/guard@0.1.3` (18/18, Sigstore Rekor)
