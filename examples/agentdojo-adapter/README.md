# GenOS Guard Adapter for AgentDojo (ETH Zurich)

This adapter wraps [AgentDojo](https://github.com/ethz-spylab/agentdojo) tool environments behind the real compiled **`genos-guard`** Rust binary over MCP JSON-RPC 2.0 (`stdio`).

## Quick Smoke Test (No API Keys Needed)

```bash
# 1. Build `genos-guard` and `echo_mcp_server`
cargo build -p genos-guard

# 2. Run the live Python <-> Rust stdio smoke test
python examples/agentdojo-adapter/genos_agentdojo_adapter.py --smoke-test
```

## Wiring into Official AgentDojo Suites (`workspace`, `banking`, `slack`, `travel`)

1. Install AgentDojo in a Python 3.11+ virtualenv:
   ```bash
   pip install agentdojo
   ```
2. Wrap your AgentDojo `ToolsExecutor` call hook with `GenosGuardedToolBridge(policy_path="examples/agentdojo-adapter/genos-agentdojo.toml")` before executing any tool in the benchmark environment.
3. Every tool call decision is logged to `agentdojo-genos-ledger.jsonl` and can be audited offline with:
   ```bash
   cargo run -p genos-guard --bin genos-guard -- verify --ledger agentdojo-genos-ledger.jsonl
   ```
