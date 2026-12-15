#!/usr/bin/env python3
"""CanaryGate Stop hook (exit-door verification).

Prevents "finish-line laziness": before an agent declares a task complete,
verifies that:
  1. Any claimed output/modified file paths actually exist and are non-empty.
  2. No claimed paths escape the workspace or touch protected directories.
  3. Respects `stop_hook_active` to avoid infinite retry loops (blocks at most once).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional

from canarygate.guard import format_harness_response, is_protected_path

_CLAIMED_PATH_RE = re.compile(
    r"(?:created|modified|updated|wrote|saved|output|deliverable|新增|修改|写入|产出)\s*[:：]?\s*[`\"']?([A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8})[`\"']?",
    re.IGNORECASE,
)


def extract_claimed_files(text: str) -> List[str]:
    """Extract relative file paths that the agent claims to have created/modified."""
    found: List[str] = []
    for match in _CLAIMED_PATH_RE.finditer(text or ""):
        rel = match.group(1).strip().lstrip("./")
        if rel and "://" not in rel and rel not in found:
            found.append(rel)
    return found


def verify_stop(
    message: str,
    workspace: Path,
    claimed_files: Optional[List[str]] = None,
    stop_hook_active: bool = False,
) -> Dict[str, Any]:
    """Verify claimed deliverables exist and stay within workspace bounds."""
    if stop_hook_active:
        return {
            "decision": "allow",
            "reason": "Stop hook already triggered once; allowing exit to prevent loop.",
        }

    ws = workspace.resolve()
    paths = list(claimed_files) if claimed_files is not None else extract_claimed_files(message)
    missing: List[str] = []
    empty: List[str] = []
    forbidden: List[str] = []

    for raw in paths:
        if is_protected_path(raw) or ".." in Path(raw).parts:
            forbidden.append(raw)
            continue
        p = (ws / raw).resolve()
        if not p.is_relative_to(ws):
            forbidden.append(raw)
            continue
        if not p.is_file():
            missing.append(raw)
        elif p.stat().st_size == 0:
            empty.append(raw)

    issues: List[str] = []
    if forbidden:
        issues.append("forbidden/escaped paths: " + ", ".join(forbidden[:5]))
    if missing:
        issues.append("claimed files do not exist: " + ", ".join(missing[:5]))
    if empty:
        issues.append("claimed files are empty (0 bytes): " + ", ".join(empty[:5]))

    if issues:
        return {
            "decision": "deny",
            "reason": "CanaryGate Stop check failed — " + "; ".join(issues) + ". Verify real files on disk before finishing.",
            "checked": paths,
        }
    return {
        "decision": "allow",
        "reason": f"Stop check passed ({len(paths)} claimed file(s) verified on disk).",
        "checked": paths,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="CanaryGate Stop hook exit-door verifier.")
    parser.add_argument("--workspace", default=".", help="Workspace root directory")
    parser.add_argument("--harness", default="claude", choices=("claude", "codex", "antigravity"))
    args = parser.parse_args(argv)

    raw = sys.stdin.read().strip()
    event = json.loads(raw) if raw else {}
    message = str(event.get("last_assistant_message") or event.get("message") or event.get("response") or "")
    stop_active = bool(event.get("stop_hook_active") or event.get("stopHookActive"))
    claimed = event.get("claimed_files") if isinstance(event.get("claimed_files"), list) else None

    res = verify_stop(
        message=message,
        workspace=Path(args.workspace),
        claimed_files=claimed,
        stop_hook_active=stop_active,
    )
    code, out = format_harness_response(res, args.harness)
    print(out)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
