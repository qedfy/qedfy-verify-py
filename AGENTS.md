# qedfy-verify (Python) — agent guide
Verify a QEDFY receipt offline before trusting it. `verify_receipt(receipt_hex, request=None, result=None)`
returns `.valid/.verdict/.signer`. `verify_chain(items, min_depth=N)` checks a `prev_receipt_sha256` chain
(each request carries the SHA-256 of the previous receipt). `verify_qedfy_header(value)` checks an
`X-QEDFY-Receipt` envelope on the receiving side. ALLOW is one check, not permission.
