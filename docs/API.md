# API reference — qedfy-verify (Python)

Generated from the source. Every public function, class and constant is listed with its signature and docstring.

## `__init__.py`

### `QEDFY_NODE_KEYS`

```python
QEDFY_NODE_KEYS = ('ad284d1b606fcef165989ade94f4ad4c62bcb0f303b9d1dec7b42fe2ec10a660',)
```

### `QEDFY_NODE_URL`

```python
QEDFY_NODE_URL = 'https://p8090.m357.opf-mainnet-rofl-35.rofl.app'
```

### `BASE_CHAIN_ID`

```python
BASE_CHAIN_ID = 8453
```

### `RECEIPT_BYTES`

```python
RECEIPT_BYTES = 332
```

### `MAX_CHAIN`

```python
MAX_CHAIN = 64
```

### `canonical`

Canonical JSON exactly as the node hashes it: sorted keys, no spaces, non-ASCII escaped.

```python
def canonical(x) -> str: ...
```

### `ReceiptFields`



```python
class ReceiptFields:
    chain_id: int
    req_sha256: str
    res_sha256: str
    payer: str
    tx: str
    block: int
    block_hash: str
    amount_atoms: int
    issued: int
    status: int
    verdict: str
    policy_digest: str

```

### `parse_m4call01`



```python
def parse_m4call01(frame: bytes) -> ReceiptFields: ...
```

### `VerifyResult`



```python
class VerifyResult:
    valid: bool = False
    reasons: list = field(default_factory=list)
    verdict: str | None = None
    signer: str | None = None
    receipt_sha256: str | None = None
    fields: ReceiptFields | None = None
    request_matches: bool | None = None
    result_matches: bool | None = None

```

### `verify_receipt`

Verify one receipt offline. Never raises on a bad receipt: returns valid=False with reasons.

```python
def verify_receipt(receipt_hex: str, request=None, result=None, *, trusted_keys=QEDFY_NODE_KEYS, expected_chain_id=BASE_CHAIN_ID, expected_amount_atoms=None, expected_payer=None, expected_req_sha256=None, max_age_sec=None, now=None) -> VerifyResult: ...
```

### `ChainResult`



```python
class ChainResult:
    valid: bool = False
    length: int = 0
    reasons: list = field(default_factory=list)
    links: list = field(default_factory=list)
    head_sha256: str | None = None

```

### `verify_chain`

Verify a chain of receipts oldest-first. items[i] = {"receipt_hex", "request"(, "result")}.
Each request (i>=1) must carry prev_receipt_sha256 = SHA-256 of the previous receipt frame.

```python
def verify_chain(items, *, min_depth=None, same_payer=True, require_monotonic=True, **opts) -> ChainResult: ...
```

### `verify_qedfy_header`

Receiving side: verify an X-QEDFY-Receipt value (Evidence Envelope v1 base64url-JSON, or bare JSON/hex).

```python
def verify_qedfy_header(header_value: str, *, expected_req_sha256=None, max_age_sec=300, **opts) -> VerifyResult: ...
```
