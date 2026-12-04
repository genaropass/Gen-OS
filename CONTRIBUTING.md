# Contributing to GenOS

Thank you for your interest in contributing to **GenOS**!

## Core Engineering Rules

1. **100% Stable Rust (`rustc 1.99.0`):** Never introduce unstable `#![feature(...)]` flags.
2. **Zero External `crates.io` Dependencies:** To keep our supply-chain attack surface at zero and preserve `#![no_std]` portability, all workspace crates must remain dependency-free.
3. **`#![no_std]` Kernel Core:** `kernel/`, `crates/causal-core`, and `crates/capability-engine` must remain `#![no_std]` compatible.
4. **Adversarial Tests Required:** Every new security feature or parser must include unit and adversarial regression tests.

## Quick Verification Before Opening a PR

```bash
cargo test --workspace
cargo run -p genos-sentinel -- redteam
```

Ensure all tests pass with **0 compiler warnings**.
