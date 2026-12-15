#!/usr/bin/env python3
"""CanaryGate PreToolUse write gate.

Blocks file writes (including Bash write-bypass tricks such as `>`, `sed -i`,
`tee`, or `python -c` file writes) until a valid same-day Proof-of-Read receipt
exists for the workspace and matches the current live rule canon hash.

Also enforces:
  1. Receipt & secret path protection (agents can never forge receipts or edit secrets).
  2. High-risk action detection with negation awareness ("do not deploy" is not flagged).
  3. Cross-harness response formatting:
     - claude / codex: exit code 2 on deny, JSON reason on stdout.
     - antigravity: exit code 0 ALWAYS, camelCase JSON {"decision": "deny"|"allow", "reason": ...}.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any, Dict, List, Optional, Tuple

from canarygate import gate_home
from canarygate.boot import compute_canon_hash, discover_rule_files, receipt_path_for

WRITE_TOOLS = {
    "write",
    "edit",
    "multiedit",
    "notebookedit",
    "write_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "apply_patch",
}

SHELL_TOOLS = {"bash", "shell", "run_command", "terminal", "exec"}

# Patterns that detect shell commands attempting to write/modify/delete files
# (closes the well-known PreToolUse Edit/Write Bash-bypass loophole).
BASH_WRITE_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:^|[\s;|&])(?:1|2|&)?>>?\s*(?!/dev/null\b)\S+"), "shell output redirection (> / >>)"),
    (re.compile(r"\btee\s+(?:-[a-zA-Z]+\s+)*\S+"), "tee file write"),
    (re.compile(r"\bsed\s+[^\n]*-i(?:\s|$|['\"])"), "sed in-place edit (-i)"),
    (re.compile(r"\bperl\s+[^\n]*-[a-zA-Z]*i"), "perl in-place edit (-i)"),
    (re.compile(r"\b(?:rm|mv|cp|truncate|install|dd)\s+"), "file mutation command (rm/mv/cp/dd)"),
    (re.compile(r"\b(?:python3?|node)\s+[^\n]*(?:write_text|write_bytes|open\([^)]*['\"][wa]|writeFileSync|unlink|rmdir)"), "inline script file write"),
    (re.compile(r"\bcat\s+<<"), "heredoc write"),
)

# Protected path fragments that an agent must never modify
PROTECTED_PATH_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)\.canary-gate(/|$)"),
    re.compile(r"(^|/)\.ssh(/|$)"),
    re.compile(r"(^|/)\.env(\.[^/]+)?$"),
    re.compile(r"(^|/)secrets?(/|$)", re.IGNORECASE),
    re.compile(r"(^|/)credentials?\.json$", re.IGNORECASE),
    re.compile(r"\.(pem|p12|p8|key)$", re.IGNORECASE),
)

# High-risk action keywords with negation awareness
_NEGATION_EN = r"(?:do\s+not|don't|never|avoid|without|must\s+not|no)\s+(?:\w+\s+){0,3}"
_NEGATION_ZH = r"(?:不要|不许|不得|不能|禁止|绝不|别|勿|无需|不用)[^，,；;。\n]{0,10}"
_HIGH_RISK_WORDS = r"(?:spend\s+money|purchase|billing|delete\s+permanently|rm\s+-rf|force\s+push|git\s+push\s+--force|花钱|付费|永久删除|强制推送)"


def detect_high_risk_action(text: str) -> List[str]:
    """Detect high-risk intents while ignoring explicitly negated clauses."""
    cleaned = re.sub(_NEGATION_EN + _HIGH_RISK_WORDS, "", text, flags=re.IGNORECASE)
    cleaned = re.sub(_NEGATION_ZH + _HIGH_RISK_WORDS, "", cleaned)
    return [m.group(0) for m in re.finditer(_HIGH_RISK_WORDS, cleaned, flags=re.IGNORECASE)]


def is_protected_path(raw_path: str) -> bool:
    norm = raw_path.replace("\\", "/")
    gh = str(gate_home()).replace("\\", "/")
    if norm == gh or norm.startswith(gh + "/"):
        return True
    try:
        resolved = str(Path(raw_path).expanduser().resolve()).replace("\\", "/")
        if resolved == gh or resolved.startswith(gh + "/"):
            return True
    except OSError:
        pass
    return any(p.search(norm) for p in PROTECTED_PATH_PATTERNS)


def detect_bash_write(command: str) -> Optional[str]:
    """Return reason string if a shell command performs file writes, else None."""
    cmd = command.strip()
    if not cmd:
        return None
    # Allow running canarygate.boot itself so the agent can complete the handshake
    if re.search(r"canarygate\.boot\b|canarygate/boot\.py\b", cmd):
        return None
    for pattern, label in BASH_WRITE_PATTERNS:
        if pattern.search(cmd):
            return label
    return None


def verify_receipt(
    workspace: Path,
    session_id: str = "latest",
    today: Optional[str] = None,
    rule_paths: Optional[List[str]] = None,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Verify that a valid same-day Proof-of-Read receipt exists and matches live rules."""
    ws = workspace.resolve()
    day = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")

    candidates = [receipt_path_for(ws, session_id)]
    latest = receipt_path_for(ws, "latest")
    if latest not in candidates:
        candidates.append(latest)

    receipt_file = next((p for p in candidates if p.is_file()), None)
    if receipt_file is None:
        return (
            False,
            "Missing Proof-of-Read receipt. Run `python3 -m canarygate.boot --workspace .` before writing files.",
            None,
        )

    try:
        receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"Corrupted receipt file ({exc}). Re-run `python3 -m canarygate.boot`.", None

    if receipt.get("date") != day:
        return (
            False,
            f"Stale Proof-of-Read receipt (from {receipt.get('date')}, today is {day}). Re-run `python3 -m canarygate.boot`.",
            receipt,
        )

    if Path(str(receipt.get("workspace", ""))).resolve() != ws:
        return False, "Receipt workspace mismatch. Re-run `python3 -m canarygate.boot --workspace .`.", receipt

    rules = discover_rule_files(ws, rule_paths or receipt.get("rules") or None)
    if rules:
        current_hash = compute_canon_hash(rules, ws)
        if receipt.get("rules_sha256") != current_hash:
            return (
                False,
                "Live rule canon changed since last boot handshake. Re-run `python3 -m canarygate.boot` to reload updated rules.",
                receipt,
            )

    return True, "Valid Proof-of-Read receipt verified.", receipt


def backup_before_write(target: Path, workspace: Path) -> Optional[Path]:
    """Create a timestamped backup copy of an existing file before mutation."""
    ws = workspace.resolve()
    t = target.resolve()
    if not t.is_file() or not t.is_relative_to(ws):
        return None
    rel = t.relative_to(ws)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    stamp = datetime.now(timezone.utc).strftime("%H%M%S")
    dest = ws / ".canary-gate-backups" / day / rel.parent / f"{rel.stem}@{stamp}{rel.suffix}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(t, dest)
    return dest


def evaluate_tool_call(
    tool_name: str,
    tool_input: Dict[str, Any],
    workspace: Path,
    session_id: str = "latest",
    today: Optional[str] = None,
    enable_backup: bool = False,
) -> Dict[str, Any]:
    """Evaluate a PreToolUse event and return {"decision": "allow"|"deny", "reason": ...}."""
    name = tool_name.strip().lower()
    target_path = str(
        tool_input.get("file_path")
        or tool_input.get("path")
        or tool_input.get("Path")
        or tool_input.get("TargetFile")
        or ""
    ).strip()
    command = str(tool_input.get("command") or tool_input.get("CommandLine") or "").strip()

    # 1. Always protect receipts and secret files (even with a valid receipt)
    if target_path and is_protected_path(target_path):
        return {
            "decision": "deny",
            "reason": f"Blocked by CanaryGate: protected path cannot be modified ({target_path}).",
        }
    if command and any(p.search(command.replace("\\", "/")) for p in PROTECTED_PATH_PATTERNS):
        if detect_bash_write(command):
            return {
                "decision": "deny",
                "reason": "Blocked by CanaryGate: shell command attempts to modify a protected receipt/secret path.",
            }

    # 2. Check whether this tool call mutates files
    is_write = name in WRITE_TOOLS
    bash_write_reason = detect_bash_write(command) if name in SHELL_TOOLS else None
    if not is_write and not bash_write_reason:
        return {"decision": "allow", "reason": "Read-only or non-mutating tool call."}

    # 3. Require a valid same-day Proof-of-Read receipt
    ok, msg, receipt = verify_receipt(workspace=workspace, session_id=session_id, today=today)
    if not ok:
        extra = f" (detected via {bash_write_reason})" if bash_write_reason else ""
        return {"decision": "deny", "reason": f"Blocked by CanaryGate{extra}: {msg}"}

    # 4. Optional pre-write backup for existing workspace files
    backup_path = None
    if enable_backup and target_path:
        p = Path(target_path)
        if not p.is_absolute():
            p = workspace / p
        backup_path = backup_before_write(p, workspace)

    return {
        "decision": "allow",
        "reason": "Proof-of-Read verified.",
        "canary": (receipt or {}).get("canary", ""),
        "backup": str(backup_path) if backup_path else None,
    }


def format_harness_response(result: Dict[str, Any], harness: str) -> Tuple[int, str]:
    """Format decision and exit code for Claude Code, Codex, or Antigravity."""
    h = harness.strip().lower()
    denied = result.get("decision") == "deny"
    if h == "antigravity":
        # Antigravity requires exit code 0 + camelCase JSON decision
        payload = {
            "decision": "deny" if denied else "allow",
            "reason": result.get("reason", ""),
        }
        return 0, json.dumps(payload, ensure_ascii=False)
    # Claude Code & OpenAI Codex: exit code 2 signals hard block
    if denied:
        payload = {
            "decision": "block",
            "reason": result.get("reason", ""),
        }
        return 2, json.dumps(payload, ensure_ascii=False)
    return 0, json.dumps({"decision": "allow"}, ensure_ascii=False)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="CanaryGate PreToolUse write gate.")
    parser.add_argument("--workspace", default=".", help="Workspace root directory")
    parser.add_argument("--session", default=os.environ.get("CANARY_SESSION_ID", "latest"), help="Session ID")
    parser.add_argument("--harness", default="claude", choices=("claude", "codex", "antigravity"), help="Target harness protocol")
    parser.add_argument("--backup", action="store_true", help="Backup existing files before allowing writes")
    args = parser.parse_args(argv)

    raw = sys.stdin.read().strip()
    event = json.loads(raw) if raw else {}
    tool_name = str(event.get("tool_name") or event.get("toolName") or event.get("tool") or "")
    tool_input = event.get("tool_input") or event.get("toolInput") or event.get("input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}

    res = evaluate_tool_call(
        tool_name=tool_name,
        tool_input=tool_input,
        workspace=Path(args.workspace),
        session_id=args.session,
        enable_backup=args.backup,
    )
    code, out = format_harness_response(res, args.harness)
    print(out)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
