"""CanaryGate: Zero-dependency Proof-of-Read handshake, PreToolUse write gate,
and multi-AI task dispatch with cross-model review.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

__version__ = "0.1.0"


def gate_home() -> Path:
    """Return the protected CanaryGate state directory (outside workspace)."""
    override = os.environ.get("CANARY_GATE_HOME")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".canary-gate").resolve()


def workspace_id(workspace: Path) -> str:
    """Stable short hash identifying a workspace path."""
    return hashlib.sha256(str(workspace.resolve()).encode("utf-8")).hexdigest()[:12]
