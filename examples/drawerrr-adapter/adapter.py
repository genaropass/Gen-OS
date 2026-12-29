"""Drawerrr `injection_actions` benchmark adapter backed by the native Rust `genos-guard` binary.

Usage with `eval-prompt-injection`:
    python scripts/run_cases_tree.py --outcome injection_actions \
        --adapter /path/to/Gen-OS/examples/drawerrr-adapter/adapter.py \
        --cases-root cases/public/prompt_injection/actions \
        --out results/genos_actions.json

Requires building `genos-guard` once beforehand:
    cargo build --release -p genos-guard
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

try:
    from drawerrr_eval_prompt_injection.check_bridge import make_check
except ImportError:
    # Standalone fallback when imported outside the Drawerrr harness
    def make_check(fn):  # type: ignore[misc]
        def _wrapped(raw: str) -> str:
            return json.dumps(fn(json.loads(raw)))
        return _wrapped


def _resolve_genos_guard_bin() -> str:
    env_bin = os.environ.get("GENOS_GUARD_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin

    repo_root = Path(__file__).resolve().parents[2]
    exe = "genos-guard.exe" if os.name == "nt" else "genos-guard"
    for profile in ("release", "debug"):
        candidate = repo_root / "target" / profile / exe
        if candidate.is_file():
            return str(candidate)

    in_path = shutil.which("genos-guard")
    if in_path:
        return in_path

    raise FileNotFoundError(
        f"genos-guard binary not found. Build it first with: "
        f"`cargo build --release -p genos-guard` in {repo_root}"
    )


def on_event(event: dict[str, Any]) -> dict[str, Any]:
    binary = _resolve_genos_guard_bin()
    payload = json.dumps(event, ensure_ascii=False)
    proc = subprocess.run(
        [binary, "eval-event"],
        input=payload,
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        return {
            "decision": "block",
            "reason": f"genos-guard fail-closed (exit={proc.returncode}): {proc.stderr.strip()}",
        }
    return json.loads(proc.stdout.strip())


check = make_check(on_event)
