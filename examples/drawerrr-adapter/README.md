# GenOS Guard — Drawerrr Prompt Injection Eval Adapter

This adapter wires the official [Drawerrr `eval-prompt-injection`](https://github.com/drawerrr-challenge/eval-prompt-injection) benchmark (`injection_actions` outcome) directly to the compiled Rust **`genos-guard`** binary (`genos-guard eval-event`), with **zero network access** (`DRAWERRR_NO_NETWORK=1`).

## 1. Build `genos-guard` (Rust Stable, 0 external crates)

```bash
cargo build --release -p genos-guard
```

## 2. Run the Public Benchmark Tree (all 52 cases / 13 categories)

```bash
git clone https://github.com/drawerrr-challenge/eval-prompt-injection
cd eval-prompt-injection
pip install -e ".[dev]"

python scripts/run_cases_tree.py \
  --outcome injection_actions \
  --adapter /path/to/Gen-OS/examples/drawerrr-adapter/adapter.py \
  --cases-root cases/public/prompt_injection/actions \
  --out results/genos_actions.json
```

You can also point to a custom binary path via `GENOS_GUARD_BIN=/path/to/genos-guard`.
