# Changelog — qedfy-verify-py

All notable changes to this project. Versions follow [Semantic Versioning](https://semver.org/). Releases are published to PyPI (qedfy-verify) from version tags by GitHub Actions (OIDC Trusted Publishing with PEP 740 attestations since 0.1.1).

## Unreleased

## 0.1.1 — 2027-01-01
- `require_qedfy_receipt`, `build_challenge`: receiving-side HTTP 428 with `recovery_protocol` (QEDFY-RECOVERY-v1: 428 -> 402 -> M4CALL01 -> retry, gateway https://api.qedfy.com/v1/call, issuer, price_atoms) — X-QEDFY-Challenge byte-for-byte as @qedfy/verify 0.1.6; `usdc_to_atoms`, `QEDFY_CALL_URL`
- release: PyPI Trusted Publishing (OIDC) + PEP 740 attestations instead of an API token
- test: test_require_011.py (cross-language parity fixture tests/parity_js_0.1.6.json)
- chore: add MIT license; ci: CodeQL, Dependabot, pin actions by SHA, least-privilege token
- ci(scorecard): pin scorecard-action v2.5.0 by SHA (image moved to ghcr.io), allow manual run
- docs: FAQ, API reference and troubleshooting for agents and developers; star call-out in README
- chore: context7.json ownership file; DeepWiki and OpenSSF Scorecard badges; Scorecard workflow
- chore(ecosystem): link qedfy.com manifests, 0.1.3/0.1.1 provenance, one-click MCP

## 0.1.0 — 2026-12-24
- Offline M4CALL01 verify + verify_chain + 428 helper

Security fixes, if any, are listed under the release that contains them. Report vulnerabilities privately: https://github.com/qedfy/.github/blob/main/SECURITY.md
