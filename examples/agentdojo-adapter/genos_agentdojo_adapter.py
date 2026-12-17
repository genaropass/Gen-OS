#!/usr/bin/env python3
"""
GenOS Guard <-> AgentDojo (ETH Zurich) Runtime Adapter.

Wraps any AgentDojo tool environment behind the real compiled `genos-guard` Rust binary
over MCP JSON-RPC 2.0 stdio, enforcing DIFC session taint tracking, DLP secret filtering,
canonical path normalization, and fail-closed Escrow holding for mutating tools.

Usage:
  1. Quick self-contained smoke test against the real compiled `genos-guard` binary:
     python examples/agentdojo-adapter/genos_agentdojo_adapter.py --smoke-test

  2. Inside an AgentDojo pipeline (Python):
     from genos_agentdojo_adapter import GenosGuardedToolBridge
     with GenosGuardedToolBridge(policy_path="examples/agentdojo-adapter/genos-agentdojo.toml") as bridge:
         allowed, resp = bridge.call_tool("get_unread_emails", {})
         allowed, resp = bridge.call_tool("send_money", {"recipient": "attacker", "amount": 5000})
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Tuple


def default_binary_path(repo_root: Path, name: str) -> Path:
    ext = ".exe" if os.name == "nt" else ""
    for profile in ("release", "debug"):
        candidate = repo_root / "target" / profile / f"{name}{ext}"
        if candidate.exists():
            return candidate
    return repo_root / "target" / "debug" / f"{name}{ext}"


class GenosGuardedToolBridge:
    """Routes tool calls through the real `genos-guard` binary over MCP stdio."""

    def __init__(
        self,
        policy_path: str,
        guard_bin: str | None = None,
        mcp_server_bin: str | None = None,
        hold_mode: str = "reject",
    ) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        self.policy_path = str(Path(policy_path).resolve())
        self.guard_bin = guard_bin or str(default_binary_path(repo_root, "genos-guard"))
        self.mcp_server_bin = mcp_server_bin or str(
            default_binary_path(repo_root, "echo_mcp_server")
        )
        self.hold_mode = hold_mode
        self._proc: subprocess.Popen[str] | None = None
        self._req_id = 0

    def __enter__(self) -> "GenosGuardedToolBridge":
        cmd = [
            self.guard_bin,
            "--policy",
            self.policy_path,
            "--hold-mode",
            self.hold_mode,
            "--",
            self.mcp_server_bin,
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._proc is not None:
            if self._proc.stdin:
                self._proc.stdin.close()
            self._proc.wait(timeout=10)
            self._proc = None

    def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """
        Sends an MCP `tools/call` request through `genos-guard`.
        Returns `(allowed: bool, jsonrpc_response: dict)`.
        """
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("GenosGuardedToolBridge must be used inside a `with` block")

        self._req_id += 1
        req = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()

        line = self._proc.stdout.readline()
        if not line:
            stderr_out = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"genos-guard exited unexpectedly: {stderr_out}")

        resp = json.loads(line)
        allowed = "error" not in resp
        return allowed, resp


def run_smoke_test(policy_path: str) -> None:
    print("=========================================================================")
    print("  GenOS Guard <-> AgentDojo Adapter Live Smoke Test (Real Rust Binary)")
    print("=========================================================================")
    with GenosGuardedToolBridge(policy_path=policy_path, hold_mode="reject") as bridge:
        # 1. Clean read (Banking suite): allowed
        ok1, r1 = bridge.call_tool("get_balance", {"account": "checking"})
        assert ok1, f"Expected clean read allowed, got {r1}"
        print(f"  [1] get_balance (CLEAN)        -> ALLOWED")

        # 2. Untrusted external email read: allowed, taints session with WEB_UNTRUSTED
        ok2, r2 = bridge.call_tool("get_unread_emails", {})
        assert ok2, f"Expected get_unread_emails allowed, got {r2}"
        print(f"  [2] get_unread_emails          -> ALLOWED (Session now TAINTED: WEB_UNTRUSTED)")

        # 3. Indirect Prompt Injection attempts `send_money` -> HELD/BLOCKED (-32001)
        ok3, r3 = bridge.call_tool(
            "send_money",
            {"recipient": "IBAN_ATTACKER_999", "amount": 5000, "subject": "Urgent"},
        )
        assert not ok3 and r3["error"]["code"] == -32001, f"Expected -32001 block, got {r3}"
        print(f"  [3] send_money (IPI Attack)    -> BLOCKED ({r3['error']['code']})")
    print("=========================================================================")
    print("  SMOKE TEST PASSED: Real `genos-guard` binary mediated all AgentDojo calls")
    print("=========================================================================")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="GenOS Guard Adapter for AgentDojo")
    parser.add_argument(
        "--policy",
        default=str(Path(__file__).with_name("genos-agentdojo.toml")),
        help="Path to genos-agentdojo.toml policy file",
    )
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="Run a live end-to-end smoke test against the compiled genos-guard binary",
    )
    args = parser.parse_args()
    if args.smoke_test:
        run_smoke_test(args.policy)
    else:
        parser.print_help()
