#!/usr/bin/env python3
"""CanaryGate cross-harness hook generator and installer.

Generates native hook configurations for:
  - Claude Code (.claude/settings.json)
  - OpenAI Codex (.codex/hooks.json)
  - Google Antigravity (.agents/hooks.json)

Bridges the protocol differences between harnesses (exit code 2 vs exit code 0 +
camelCase JSON, SessionStart startup/clear/compact matching, Stop verification).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional


def _boot_cmd(python_exe: str, workspace: Path, project: str) -> str:
    return f'{python_exe} -m canarygate.boot --workspace "{workspace}" --project "{project}"'


def _guard_cmd(python_exe: str, workspace: Path, harness: str, backup: bool) -> str:
    extra = " --backup" if backup else ""
    return f'{python_exe} -m canarygate.guard --workspace "{workspace}" --harness {harness}{extra}'


def _stop_cmd(python_exe: str, workspace: Path, harness: str) -> str:
    return f'{python_exe} -m canarygate.stop_verify --workspace "{workspace}" --harness {harness}'


def build_hook_config(
    harness: str,
    workspace: Path,
    project: str = "default",
    python_exe: str = "python3",
    enable_backup: bool = True,
) -> Tuple_Config:
    """Build (relative_config_path, config_dict) for the requested harness."""
    h = harness.strip().lower()
    ws = workspace.resolve()
    boot = _boot_cmd(python_exe, ws, project)
    guard = _guard_cmd(python_exe, ws, h, enable_backup)
    stop = _stop_cmd(python_exe, ws, h)

    if h == "claude":
        cfg: Dict[str, Any] = {
            "hooks": {
                "SessionStart": [
                    {
                        "matcher": "startup|clear|compact",
                        "hooks": [{"type": "command", "command": boot}],
                    }
                ],
                "PreToolUse": [
                    {
                        "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash",
                        "hooks": [{"type": "command", "command": guard, "onFailure": "block"}],
                    }
                ],
                "Stop": [
                    {
                        "hooks": [{"type": "command", "command": stop}],
                    }
                ],
            }
        }
        return ".claude/settings.json", cfg

    if h == "codex":
        cfg = {
            "hooks": {
                "SessionStart": [
                    {
                        "matcher": "startup|clear|compact",
                        "hooks": [{"type": "command", "command": boot}],
                    }
                ],
                "PreToolUse": [
                    {
                        "matcher": "Write|Edit|Bash|apply_patch|shell",
                        "hooks": [{"type": "command", "command": guard, "onFailure": "block"}],
                    }
                ],
                "Stop": [
                    {
                        "hooks": [{"type": "command", "command": stop}],
                    }
                ],
            }
        }
        return ".codex/hooks.json", cfg

    if h == "antigravity":
        cfg = {
            "hooks": {
                "PreInvocation": [
                    {
                        "hooks": [{"type": "command", "command": boot}],
                    }
                ],
                "PreToolUse": [
                    {
                        "matcher": "write_file|edit_file|run_command",
                        "hooks": [{"type": "command", "command": guard}],
                    }
                ],
                "Stop": [
                    {
                        "hooks": [{"type": "command", "command": stop}],
                    }
                ],
            }
        }
        return ".agents/hooks.json", cfg

    raise ValueError(f"Unsupported harness: {harness} (expected claude, codex, or antigravity)")


Tuple_Config = tuple[str, Dict[str, Any]]


def install_hooks(
    harness: str,
    workspace: Path,
    project: str = "default",
    python_exe: str = "python3",
    enable_backup: bool = True,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Write (or preview) the hook config file inside the workspace."""
    rel, cfg = build_hook_config(
        harness=harness,
        workspace=workspace,
        project=project,
        python_exe=python_exe,
        enable_backup=enable_backup,
    )
    dest = workspace.resolve() / rel
    if not dry_run:
        dest.parent.mkdir(parents=True, exist_ok=True)
        existing: Dict[str, Any] = {}
        if dest.is_file():
            try:
                existing = json.loads(dest.read_text(encoding="utf-8"))
            except Exception:
                existing = {}
        existing["hooks"] = cfg["hooks"]
        dest.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"ok": True, "harness": harness, "path": str(dest), "dry_run": dry_run, "config": cfg}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Install CanaryGate hooks for Claude Code, Codex, or Antigravity.")
    parser.add_argument("--harness", required=True, choices=("claude", "codex", "antigravity", "all"))
    parser.add_argument("--workspace", default=".", help="Workspace root directory")
    parser.add_argument("--project", default="default", help="Project name for dynamic boot context")
    parser.add_argument("--python", default="python3", help="Python executable path")
    parser.add_argument("--no-backup", action="store_true", help="Disable pre-write backups")
    parser.add_argument("--dry-run", action="store_true", help="Preview generated config without writing files")
    args = parser.parse_args(argv)

    targets = ("claude", "codex", "antigravity") if args.harness == "all" else (args.harness,)
    results = [
        install_hooks(
            harness=h,
            workspace=Path(args.workspace),
            project=args.project,
            python_exe=args.python,
            enable_backup=not args.no_backup,
            dry_run=args.dry_run,
        )
        for h in targets
    ]
    print(json.dumps({"ok": True, "installed": results}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
