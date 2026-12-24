# qedfy-verify (Python)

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
