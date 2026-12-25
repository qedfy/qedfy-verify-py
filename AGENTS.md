# qedfy-verify (Python) — agent guide
Verify a QEDFY receipt offline before trusting it. `verify_receipt(receipt_hex, request=None, result=None)`
returns `.valid/.verdict/.signer`. `verify_chain(items, min_depth=N)` checks a `prev_receipt_sha256` chain
(each request carries the SHA-256 of the previous receipt). `verify_qedfy_header(value)` checks an
`X-QEDFY-Receipt` envelope on the receiving side. ALLOW is one check, not permission.

## QEDFY install (one-liners)
- MCP (agents): `claude mcp add qedfy -- uvx qedfy-mcp`
- Python verify: `pip install qedfy-verify`
- JS verify (JSR): `npx jsr add @qedfy/verify` · guard: `npx jsr add @qedfy/guard`
- Framework adapters: `qedfyGuardAgentKitAction` (Coinbase AgentKit), `qedfyElizaAction` / `qedfyLangGraphTool` (ElizaOS / LangGraph)
- Receiving-side input lock: `expressRequireQedfyReceipt` (JS) / `verify_qedfy_header` (Py)
Non-custodial: 0.25 USDC per check via the K8-r2 enclave, straight to the Treasury Safe. No custody, no hidden steps.

- Pinned JSR releases: `@qedfy/verify@0.1.3`, `@qedfy/guard@0.1.3` (18/18, Sigstore Rekor). PyPI: `qedfy-agentkit@0.1.1`.
