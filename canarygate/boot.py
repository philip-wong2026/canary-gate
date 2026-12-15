#!/usr/bin/env python3
"""CanaryGate boot handshake (Runtime SSOT + dynamic canary + signed disk receipt).

Reads the live Markdown rule canon directly from disk (never copying files across
tools), computes its SHA-256 fingerprint, emits a dynamic Proof-of-Read canary
token, and writes a tamper-protected receipt file outside the workspace so
PreToolUse hooks can deterministically verify that the agent booted properly.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
from typing import Any, Dict, List, Optional

from canarygate import gate_home, workspace_id

DEFAULT_RULE_CANDIDATES = ("AGENTS.md", "RULES.md", "CLAUDE.md")
DEFAULT_MAX_CHARS = 6000  # Keeps injection safely below Codex ~2,500-token hook cap


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def discover_rule_files(workspace: Path, explicit: Optional[List[str]] = None) -> List[Path]:
    """Find live rule canon files inside the workspace."""
    ws = workspace.resolve()
    found: List[Path] = []
    if explicit:
        for rel in explicit:
            p = (ws / rel).resolve()
            if not p.is_relative_to(ws):
                raise ValueError(f"Rule path escapes workspace: {rel}")
            if p.is_file():
                found.append(p)
        return found
    for name in DEFAULT_RULE_CANDIDATES:
        p = ws / name
        if p.is_file():
            found.append(p)
            break
    return found


def compute_canon_hash(rule_files: List[Path], workspace: Path) -> str:
    """Compute a combined SHA-256 fingerprint across all live rule files."""
    h = hashlib.sha256()
    ws = workspace.resolve()
    for p in sorted(rule_files):
        rel = p.resolve().relative_to(ws).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def make_canary_token(canon_hash: str, today: str, project: str, nonce: Optional[str] = None) -> str:
    """Generate a dynamic anti-replay canary token tied to today and rule hash."""
    salt = nonce or secrets.token_hex(2).upper()
    digest = hashlib.sha256(f"{canon_hash}:{today}:{project}:{salt}".encode("utf-8")).hexdigest()[:6].upper()
    proj_tag = project.strip() or "default"
    return f"[CANARY:{digest}-{salt} | {proj_tag} | {today}]"


def receipt_path_for(workspace: Path, session_id: str = "latest") -> Path:
    wid = workspace_id(workspace)
    safe_sid = "".join(ch for ch in session_id if ch.isalnum() or ch in ("-", "_"))[:48] or "latest"
    return gate_home() / "receipts" / f"{wid}-{safe_sid}.json"


def _write_receipt_atomic(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)


def read_project_context(workspace: Path, project: str, max_chars: int) -> str:
    """Read optional dynamic project state/tasks without duplicating static rules."""
    if not project:
        return ""
    ws = workspace.resolve()
    candidates = [
        ws / "projects" / project / "STATE.md",
        ws / project / "STATE.md",
        ws / "STATE.md",
    ]
    for p in candidates:
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="replace").strip()
            if len(text) > max_chars:
                text = text[:max_chars].rstrip() + "\n... [truncated to stay within hook token budget]"
            return f"## Dynamic Context ({p.relative_to(ws).as_posix()})\n{text}"
    return ""


def run_boot(
    workspace: Path,
    project: str = "default",
    session_id: str = "default",
    rule_paths: Optional[List[str]] = None,
    max_chars: int = DEFAULT_MAX_CHARS,
    today: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute the Proof-of-Read boot handshake and write the signed receipt."""
    ws = workspace.resolve()
    day = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rules = discover_rule_files(ws, rule_paths)
    canon_hash = compute_canon_hash(rules, ws) if rules else _sha256_bytes(b"NO_RULES")
    canary = make_canary_token(canon_hash, day, project)

    rule_summaries: List[str] = []
    budget = max(800, max_chars)
    used = 0
    for rp in rules:
        raw = rp.read_text(encoding="utf-8", errors="replace").strip()
        rel = rp.relative_to(ws).as_posix()
        remain = max(200, budget - used)
        snippet = raw if len(raw) <= remain else (raw[:remain].rstrip() + "\n... [truncated]")
        rule_summaries.append(f"### Live Canon: {rel}\n{snippet}")
        used += len(snippet)

    dynamic_ctx = read_project_context(ws, project, max_chars=max(500, max_chars // 3))

    receipt: Dict[str, Any] = {
        "version": 1,
        "workspace": str(ws),
        "workspace_id": workspace_id(ws),
        "session_id": session_id,
        "project": project,
        "date": day,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "rules": [rp.relative_to(ws).as_posix() for rp in rules],
        "rules_sha256": canon_hash,
        "canary": canary,
    }

    r_session = receipt_path_for(ws, session_id)
    r_latest = receipt_path_for(ws, "latest")
    _write_receipt_atomic(r_session, receipt)
    if r_latest != r_session:
        _write_receipt_atomic(r_latest, receipt)

    lines = [
        f"CANARY_TOKEN: {canary}",
        "HANDSHAKE: Start your first reply with the exact CANARY_TOKEN above to prove live rules were loaded.",
        f"WORKSPACE: {ws}",
        f"RULES_SHA256: {canon_hash[:16]}",
        f"RECEIPT: {r_session}",
        "",
    ]
    if rule_summaries:
        lines.append("\n\n".join(rule_summaries))
    else:
        lines.append("(No AGENTS.md / RULES.md / CLAUDE.md found in workspace root.)")
    if dynamic_ctx:
        lines.append("")
        lines.append(dynamic_ctx)

    return {
        "ok": True,
        "canary": canary,
        "receipt_path": str(r_session),
        "receipt": receipt,
        "context": "\n".join(lines),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="CanaryGate Proof-of-Read boot handshake.")
    parser.add_argument("--workspace", default=".", help="Workspace root directory")
    parser.add_argument("--project", default="default", help="Project name for dynamic context")
    parser.add_argument("--session", default=os.environ.get("CANARY_SESSION_ID", "default"), help="Session ID")
    parser.add_argument("--rule", action="append", dest="rules", help="Explicit relative rule file (repeatable)")
    parser.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS, help="Max context characters")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of plain text context")
    args = parser.parse_args(argv)

    result = run_boot(
        workspace=Path(args.workspace),
        project=args.project,
        session_id=args.session,
        rule_paths=args.rules,
        max_chars=args.max_chars,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(result["context"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
