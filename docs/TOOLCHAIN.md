# Rust Toolchain & Offline Build Setup

GenOS is written in **100% pure Stable Rust** with **zero external `crates.io` dependencies** (`Cargo.lock` has no third-party crates). Once Rust Stable is installed, all user-space crates (`genos-guard`, `genos-sentinel`, `causal-core`, `capability-engine`, etc.) build and test **100% offline** on Linux, macOS, and Windows.

## 1. Install Rust Stable (Required for `genos-guard` & `genos-sentinel`)

- **Minimum / Tested Version:** Rust Stable `>= 1.80` (tested on `rustc 1.99.0`, edition `2021`).
- **Linux / macOS:**
  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
  source "$HOME/.cargo/env"
  ```
- **Windows (PowerShell):**
  Download and run `rustup-init.exe` from https://rustup.rs/ (select default `stable` toolchain).

Verify your toolchain:
```bash
rustc --version
cargo --version
```

## 2. Build & Test User-Space Security Engines (Offline)

```bash
# Run the entire workspace test suite (124+ tests, zero network required)
cargo test --workspace

# Build optimized release binaries
cargo build --release -p genos-guard -p genos-sentinel
```

Compiled binaries are placed at:
- `target/release/genos-guard` (or `genos-guard.exe` on Windows)
- `target/release/genos-sentinel` (or `genos-sentinel.exe` on Windows)

## 3. Run the Drawerrr Prompt Injection Benchmark (`injection_actions`)

```bash
# 1. Build genos-guard
cargo build --release -p genos-guard

# 2. Run against drawerrr-challenge/eval-prompt-injection
python scripts/run_cases_tree.py \
  --outcome injection_actions \
  --adapter /path/to/Gen-OS/examples/drawerrr-adapter/adapter.py \
  --cases-root cases/public/prompt_injection/actions \
  --out results/genos_actions.json
```

See [`examples/drawerrr-adapter/README.md`](../examples/drawerrr-adapter/README.md) for details.

## 4. Optional: Bare-Metal `kernel/` Target Only

Only needed if you want to build the experimental `x86-64` UEFI microkernel in `kernel/` (not required for `genos-guard` or `genos-sentinel`):

```bash
rustup target add x86_64-unknown-none
rustup component add rust-src llvm-tools
cargo xtask doctor
cargo xtask build
```
