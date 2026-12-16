# CanaryGate

[![CI](https://github.com/philip-wong2026/canary-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/philip-wong2026/canary-gate/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**English** | [简体中文](README.zh-CN.md)

**Proof-of-Read for AI coding & office agents: dynamic startup handshake, PreToolUse write gate, and multi-AI task dispatch with cross-model review — in zero-dependency Python.**

<p align="center">
  <img src="assets/demo.gif" alt="CanaryGate 10-second zero-quota demo" width="820">
</p>

Stop trusting an AI agent when it says *"I read your `AGENTS.md`."*

CanaryGate turns your local Markdown rules into a **Runtime Single Source of Truth (SSOT)**:
1. **No static rule syncing**: Keep one live `AGENTS.md` / `RULES.md`. No copying across `.cursorrules`, `CLAUDE.md`, `GEMINI.md`.
2. **Proof-of-Read Handshake (`boot.py`)**: Every session runs a tiny local boot script that computes the SHA-256 hash of your live rules, emits a dynamic anti-replay canary token (e.g. `[CANARY:7F3A9C-4B | app | 2026-12-15]`), and writes a signed receipt outside the workspace (`~/.canary-gate/receipts/`).
3. **Hard Write Gate (`guard.py`)**: Blocks `Write`, `Edit`, and **Bash write-bypass tricks** (`>`, `sed -i`, `tee`, `python -c` file writes) until a valid same-day receipt matches the live rules. Protects `.env`, `secrets/`, and receipt paths unconditionally, with optional automatic pre-write backups.
4. **One Shim for 3 Harnesses (`hooks.py`)**: Generates native hook configs for **Claude Code** (`exit 2`), **OpenAI Codex** (`exit 2`, token-budget aware), and **Google Antigravity** (`exit 0` + camelCase JSON).
5. **Exit-Door Verification (`stop_verify.py`)**: Before the agent exits, checks that claimed created/modified files actually exist and are non-empty on disk.
6. **Multi-AI Dispatch & Cross-Model Review (`dispatch.py` + `cli_adapter.py`)**: Route tasks across official CLIs (`codex`, `agy`, `claude`), automatically fail over when one account hits rate limits or suspension, and enforce independent cross-model review.

---

## Quick Start (10-Second Zero-Quota Demo)

Requires **Python 3.10+** and zero third-party packages:

```bash
git clone https://github.com/philip-wong2026/canary-gate.git
cd canary-gate
python3 demo.py
```

Run the full test suite:

```bash
python3 -m unittest discover -s tests -v
```

Install hooks into any workspace:

```bash
python3 -m canarygate.hooks --harness claude --workspace /path/to/your/repo --project my-app
# Also supports: --harness codex | antigravity | all
```

---

## Cross-Harness Hook Protocol Differences (Handled Automatically)

| Harness | Config File | Block Mechanism | Compaction Reload |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/settings.json` | Exit code `2` + JSON `block` | `SessionStart` (`startup\|clear\|compact`) |
| **OpenAI Codex** | `.codex/hooks.json` | Exit code `2` + JSON `block` (kept under ~2,500-token cap) | `SessionStart` (`startup\|clear\|compact`) |
| **Google Antigravity** | `.agents/hooks.json` | Exit code `0` + camelCase JSON `{"decision":"deny"}` | `PreInvocation` + `PreToolUse` |

---

## Honest Limitations

- **Not an OS-level VM sandbox**: CanaryGate is a deterministic hook & workflow layer. It catches common `Bash` write-bypass patterns (`>`, `sed -i`, `tee`, inline `python -c`), but pattern matching cannot replace OS sandboxing (`sandbox-exec`, containers, or VMs) against adversarial code.
- **Proof-of-Read verifies loading, not perfect obedience**: Printing the dynamic canary token proves the agent loaded today's exact rule version; pair it with `guard.py` and `stop_verify.py` (or cross-model review in `dispatch.py`) to enforce compliance during execution.
- **No credential handling**: CanaryGate never reads, stores, or forwards API keys or OAuth tokens. Official CLI adapters rely exclusively on your local CLI login.
- **Antigravity hook fail-open behavior**: User hooks in Antigravity currently default to fail-open if a hook script crashes; always keep `tests/` green before deploying changes.

---

## Real-World Showcase

Want to see how this kernel powers a full personal AI workspace (coding + daily office work + multi-subscription failover on a home Mac mini)?

Check out our flagship showcase repository: **[Model 82](https://github.com/philip-wong2026/model-82)** ([m82.falmori.com](https://m82.falmori.com)).

## License

MIT — see [LICENSE](LICENSE).

---

Built by **Philip** ([@philipmodel82](https://x.com/philipmodel82) · [philwong2015@gmail.com](mailto:philwong2015@gmail.com)). Questions, feedback, and workflow discussions are welcome via GitHub Issues or X.
