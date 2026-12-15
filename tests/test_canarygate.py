#!/usr/bin/env python3
"""Unit tests for CanaryGate boot handshake, PreToolUse guard, cross-harness hooks,
Stop verification, and cooldown failover.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from canarygate.adapters.cli_adapter import is_in_cooldown, mark_cooldown, pick_next_provider
from canarygate.boot import run_boot
from canarygate.guard import (
    detect_bash_write,
    detect_high_risk_action,
    evaluate_tool_call,
    format_harness_response,
    verify_receipt,
)
from canarygate.hooks import build_hook_config, install_hooks
from canarygate.stop_verify import extract_claimed_files, verify_stop


class CanaryGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cg-test-"))
        self.ws = self.tmp / "ws"
        self.ws.mkdir(parents=True)
        self._old_home = os.environ.get("CANARY_GATE_HOME")
        os.environ["CANARY_GATE_HOME"] = str(self.tmp / "gate-home")
        (self.ws / "AGENTS.md").write_text("# Rules\n1. Do not skip boot.\n", encoding="utf-8")
        (self.ws / "app.py").write_text("x = 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        if self._old_home is None:
            os.environ.pop("CANARY_GATE_HOME", None)
        else:
            os.environ["CANARY_GATE_HOME"] = self._old_home
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_write_blocked_before_boot_and_allowed_after(self) -> None:
        res_before = evaluate_tool_call("Write", {"file_path": str(self.ws / "app.py")}, workspace=self.ws, session_id="s1")
        self.assertEqual(res_before["decision"], "deny")
        self.assertIn("Missing Proof-of-Read receipt", res_before["reason"])

        boot = run_boot(workspace=self.ws, project="demo", session_id="s1")
        self.assertTrue(boot["ok"])
        self.assertTrue(boot["canary"].startswith("[CANARY:"))

        res_after = evaluate_tool_call("Write", {"file_path": str(self.ws / "app.py")}, workspace=self.ws, session_id="s1", enable_backup=True)
        self.assertEqual(res_after["decision"], "allow")
        self.assertIsNotNone(res_after["backup"])
        self.assertTrue(Path(res_after["backup"]).is_file())

    def test_rule_change_invalidates_receipt(self) -> None:
        run_boot(workspace=self.ws, project="demo", session_id="s2")
        ok, _, _ = verify_receipt(self.ws, session_id="s2")
        self.assertTrue(ok)

        (self.ws / "AGENTS.md").write_text("# Rules\n1. Updated rule.\n", encoding="utf-8")
        ok2, msg2, _ = verify_receipt(self.ws, session_id="s2")
        self.assertFalse(ok2)
        self.assertIn("changed", msg2)

    def test_stale_date_receipt_rejected(self) -> None:
        run_boot(workspace=self.ws, project="demo", session_id="s3", today="2026-12-14")
        ok, msg, _ = verify_receipt(self.ws, session_id="s3", today="2026-12-15")
        self.assertFalse(ok)
        self.assertIn("Stale", msg)

    def test_bash_write_bypass_blocked_before_boot(self) -> None:
        for cmd in (
            "echo hack > app.py",
            "sed -i '' 's/1/2/' app.py",
            "printf 'x' | tee app.py",
            "python3 -c \"from pathlib import Path; Path('app.py').write_text('x')\"",
        ):
            self.assertIsNotNone(detect_bash_write(cmd), f"Expected write detection for: {cmd}")
            res = evaluate_tool_call("Bash", {"command": cmd}, workspace=self.ws, session_id="s4")
            self.assertEqual(res["decision"], "deny", f"Expected deny for: {cmd}")

        # Read-only commands and canarygate.boot itself must remain allowed
        self.assertIsNone(detect_bash_write("git status"))
        self.assertIsNone(detect_bash_write("python3 -m canarygate.boot --workspace ."))
        res_ro = evaluate_tool_call("Bash", {"command": "git status"}, workspace=self.ws, session_id="s4")
        self.assertEqual(res_ro["decision"], "allow")

    def test_protected_paths_always_blocked(self) -> None:
        run_boot(workspace=self.ws, project="demo", session_id="s5")
        for path in (
            str(self.ws / ".env"),
            str(self.ws / "secrets/api.txt"),
            str(Path(os.environ["CANARY_GATE_HOME"]) / "receipts/fake.json"),
        ):
            res = evaluate_tool_call("Write", {"file_path": path}, workspace=self.ws, session_id="s5")
            self.assertEqual(res["decision"], "deny", f"Expected deny for protected path: {path}")

    def test_high_risk_negation_awareness(self) -> None:
        self.assertEqual(detect_high_risk_action("Do not spend money and never force push."), [])
        self.assertEqual(detect_high_risk_action("不要花钱，禁止永久删除文件。"), [])
        self.assertTrue(len(detect_high_risk_action("Please spend money on ads now.")) >= 1)
        self.assertTrue(len(detect_high_risk_action("执行 git push --force 覆盖分支")) >= 1)

    def test_cross_harness_response_protocol(self) -> None:
        deny_res = {"decision": "deny", "reason": "No receipt"}
        code_c, out_c = format_harness_response(deny_res, "claude")
        self.assertEqual(code_c, 2)
        self.assertEqual(json.loads(out_c)["decision"], "block")

        code_x, out_x = format_harness_response(deny_res, "codex")
        self.assertEqual(code_x, 2)
        self.assertEqual(json.loads(out_x)["decision"], "block")

        code_a, out_a = format_harness_response(deny_res, "antigravity")
        self.assertEqual(code_a, 0)
        self.assertEqual(json.loads(out_a)["decision"], "deny")

    def test_hooks_install_all_three_harnesses(self) -> None:
        for h, expected_rel in (
            ("claude", ".claude/settings.json"),
            ("codex", ".codex/hooks.json"),
            ("antigravity", ".agents/hooks.json"),
        ):
            rel, cfg = build_hook_config(h, workspace=self.ws, project="demo")
            self.assertEqual(rel, expected_rel)
            self.assertIn("hooks", cfg)
            installed = install_hooks(h, workspace=self.ws, project="demo")
            self.assertTrue(Path(installed["path"]).is_file())

    def test_stop_verification_and_loop_guard(self) -> None:
        claimed = extract_claimed_files("Completed! Created: output.md and modified: app.py")
        self.assertEqual(claimed, ["output.md", "app.py"])

        bad = verify_stop("Done! Created: missing.md", workspace=self.ws)
        self.assertEqual(bad["decision"], "deny")
        self.assertIn("missing.md", bad["reason"])

        loop_safe = verify_stop("Done! Created: missing.md", workspace=self.ws, stop_hook_active=True)
        self.assertEqual(loop_safe["decision"], "allow")

        good = verify_stop("Done! Modified: app.py", workspace=self.ws)
        self.assertEqual(good["decision"], "allow")

    def test_cooldown_failover(self) -> None:
        cool = self.tmp / "cooldowns.json"
        t0 = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)
        mark_cooldown(cool, "claude", minutes=120, reason="Rate limited", now=t0)
        in_cool, _ = is_in_cooldown(cool, "claude", now=t0 + timedelta(minutes=30))
        self.assertTrue(in_cool)
        chosen, skipped = pick_next_provider(["claude", "codex", "agy"], cool, now=t0 + timedelta(minutes=30))
        self.assertEqual(chosen, "codex")
        self.assertEqual(len(skipped), 1)
        expired, _ = is_in_cooldown(cool, "claude", now=t0 + timedelta(minutes=121))
        self.assertFalse(expired)


if __name__ == "__main__":
    unittest.main()
