#!/usr/bin/env python3
"""CanaryGate 10-second zero-quota live demo.

Demonstrates the full Proof-of-Read + Write Gate + Cooldown Failover +
Cross-Model Stop Verification loop locally without spending any API quota.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import tempfile

from canarygate.adapters.cli_adapter import mark_cooldown, pick_next_provider
from canarygate.boot import run_boot
from canarygate.guard import evaluate_tool_call
from canarygate.hooks import build_hook_config
from canarygate.stop_verify import verify_stop


def _banner(title: str) -> None:
    print(f"\n{'=' * 64}\n{title}\n{'=' * 64}")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="canary-gate-demo-"))
    ws = tmp / "workspace"
    ws.mkdir(parents=True)
    os.environ["CANARY_GATE_HOME"] = str(tmp / "gate-home")

    try:
        # Prepare a single live Markdown rule canon (Runtime SSOT)
        (ws / "AGENTS.md").write_text(
            "# Workspace Rules (Live Canon)\n"
            "1. Never edit files before completing the CanaryGate boot handshake.\n"
            "2. Never touch secrets/ or .env files.\n"
            "3. Never claim a file was written unless it exists on disk.\n",
            encoding="utf-8",
        )
        (ws / "STATE.md").write_text(
            "# Project State\n- Active task: Implement safe config parser\n",
            encoding="utf-8",
        )
        (ws / "app.py").write_text("print('v1')\n", encoding="utf-8")

        _banner("1. Lazy agent tries to edit a file BEFORE reading rules")
        r1 = evaluate_tool_call("Write", {"file_path": str(ws / "app.py")}, workspace=ws, session_id="demo")
        print("Write tool decision :", r1["decision"].upper())
        print("Reason              :", r1["reason"])

        r2 = evaluate_tool_call("Bash", {"command": "sed -i '' 's/v1/v2/' app.py"}, workspace=ws, session_id="demo")
        print("Bash bypass decision:", r2["decision"].upper())
        print("Reason              :", r2["reason"])

        _banner("2. Agent runs CanaryGate boot handshake (Runtime SSOT)")
        boot = run_boot(workspace=ws, project="demo-app", session_id="demo")
        print("Dynamic Canary Token:", boot["canary"])
        print("Signed Receipt Path :", boot["receipt_path"])

        _banner("3. Write tool now unlocks (with automatic pre-write backup)")
        r3 = evaluate_tool_call("Write", {"file_path": str(ws / "app.py")}, workspace=ws, session_id="demo", enable_backup=True)
        print("Write tool decision :", r3["decision"].upper())
        print("Backup created at   :", r3["backup"])
        (ws / "app.py").write_text("print('v2')\n", encoding="utf-8")

        r_secret = evaluate_tool_call("Write", {"file_path": str(ws / ".env")}, workspace=ws, session_id="demo")
        print("Secret .env write   :", r_secret["decision"].upper(), "->", r_secret["reason"])

        _banner("4. Provider failover when primary account hits limit / ban")
        cool_file = tmp / "cooldowns.json"
        mark_cooldown(cool_file, "claude", minutes=300, reason="Account suspended / rate limited")
        chosen, skipped = pick_next_provider(["claude", "codex", "agy"], cool_file)
        print("Primary failed      :", skipped[0])
        print("Auto-routed to      :", chosen)
        print("Cross-model reviewer:", "agy" if chosen != "agy" else "codex")

        _banner("5. Exit-door Stop verification catches fake completion")
        s_bad = verify_stop("Done! Created: ghost_report.md", workspace=ws)
        print("Fake report claim   :", s_bad["decision"].upper(), "->", s_bad["reason"])
        s_ok = verify_stop("Done! Modified: app.py", workspace=ws)
        print("Verified real file  :", s_ok["decision"].upper(), "->", s_ok["reason"])

        _banner("6. Cross-harness hook config preview (Claude / Codex / Antigravity)")
        for h in ("claude", "codex", "antigravity"):
            rel, _ = build_hook_config(h, workspace=ws, project="demo-app")
            print(f"  {h:12s} -> {rel}")

        print("\nDemo completed cleanly with ZERO API quota spent.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
