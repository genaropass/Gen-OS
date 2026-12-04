# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.3.x` (`main`) | ✅ Active |
| `< 0.3.0` | ⚠️ Upgrade to `0.3.x` |

## Reporting a Vulnerability

If you discover a security vulnerability in `genos-guard`, `genos-sentinel`, `causal-core`, `capability-engine`, or `kernel/`:

1. **Do not** open a public GitHub Issue for unpatched vulnerabilities.
2. Please report it privately via email to **`passerogenaro@gmail.com`** (or GitHub Security Advisories) with:
   - Affected crate and file path.
   - Minimal reproduction steps or adversarial test case.
   - Impact assessment (e.g., DIFC bypass, Escrow bypass, RLP parsing crash, or cryptographic weakness).
3. We aim to acknowledge reports within 48 hours and publish a regression test alongside the fix.

## Cryptographic Note

- `causal-core::hash` implements FIPS 180-4 SHA-256 verified against official NIST CAVP test vectors.
- `causal-core::pqc` implements hash-based post-quantum signatures (**WOTS+** and multi-use **XMSS-SHA256-W16**). While mathematically grounded in SHA-256 preimage resistance, the implementation has not yet undergone a third-party formal cryptographic audit.
