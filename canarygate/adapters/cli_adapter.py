#!/usr/bin/env python3
"""Official CLI adapter templates and cooldown-aware provider failover.

Security rule:
    Invokes only installed official CLI binaries (`claude`, `codex`, `agy`).
    Never reads, stores, exports, or forwards OAuth tokens or API keys.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


OFFICIAL_CLI_TEMPLATES: Dict[str, List[str]] = {
    "codex": ["codex", "exec", "--sandbox", "workspace-write", "{prompt}"],
    "agy": ["agy", "--approval-mode", "accept-edits", "-p", "{prompt}"],
    "claude": ["claude", "-p", "{prompt}"],
}


def mark_cooldown(state_file: Path, provider: str, minutes: int, reason: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Record a temporary cooldown when a provider hits rate limit, auth failure, or suspension."""
    t0 = now or datetime.now(timezone.utc)
    until = t0 + timedelta(minutes=max(1, minutes))
    data: Dict[str, Any] = {"cooldowns": {}}
    if state_file.is_file():
        try:
            data = json.loads(state_file.read_text(encoding="utf-8"))
        except Exception:
            data = {"cooldowns": {}}
    data.setdefault("cooldowns", {})[provider] = {
        "since": t0.isoformat(),
        "until": until.isoformat(),
        "reason": reason[:200],
    }
    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(state_file)
    return data["cooldowns"][provider]


def is_in_cooldown(state_file: Path, provider: str, now: Optional[datetime] = None) -> Tuple[bool, str]:
    """Check whether a provider is currently cooling down."""
    if not state_file.is_file():
        return False, ""
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
    except Exception:
        return False, ""
    rec = (data.get("cooldowns") or {}).get(provider)
    if not isinstance(rec, dict) or not rec.get("until"):
        return False, ""
    t0 = now or datetime.now(timezone.utc)
    try:
        until = datetime.fromisoformat(str(rec["until"]))
    except ValueError:
        return False, ""
    if t0 < until:
        return True, f"{provider} cooling down until {until.isoformat()} ({rec.get('reason', '')})"
    return False, ""


def pick_next_provider(
    priority: List[str],
    state_file: Path,
    exclude: Optional[List[str]] = None,
    now: Optional[datetime] = None,
) -> Tuple[Optional[str], List[str]]:
    """Pick the first healthy provider not in cooldown and not excluded."""
    skip = {x.lower() for x in (exclude or [])}
    skipped_reasons: List[str] = []
    for provider in priority:
        p = provider.lower()
        if p in skip:
            skipped_reasons.append(f"{p}: excluded")
            continue
        cooling, reason = is_in_cooldown(state_file, p, now=now)
        if cooling:
            skipped_reasons.append(reason)
            continue
        return p, skipped_reasons
    return None, skipped_reasons
