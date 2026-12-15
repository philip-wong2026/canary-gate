# CanaryGate

[![CI](https://github.com/philip-wong2026/canary-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/philip-wong2026/canary-gate/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

[English](README.md) | **简体中文**

**零依赖纯 Python 的 AI 代理防偷懒握手协议（Proof-of-Read）、写前硬门禁与多 AI 派活跨家验收内核。**

<p align="center">
  <img src="assets/demo.gif" alt="CanaryGate 10秒零额度终端演示" width="820">
</p>

别再轻信 AI 嘴上说「我读过你的 `AGENTS.md` 了」。

CanaryGate 把你本地的 Markdown 规则变成**运行期单一事实来源（Runtime SSOT）**：
1. **告别静态规则复制粘贴**：本地只维护一份活的 `AGENTS.md` / `RULES.md`，不再用同步工具到处复制 `.cursorrules`、`CLAUDE.md`、`GEMINI.md` 制造版本漂移。
2. **已读证明握手（`boot.py`）**：每次新会话先跑极轻的本地启动脚本，现场计算规则正本的 SHA-256 哈希，吐出带日期的动态防重放校验暗号（如 `[CANARY:B8F455-B2C1 | demo-app | 2026-12-15]`），并在工作区外的受保护目录（`~/.canary-gate/receipts/`）落盘签名回执。
3. **写前硬门禁＋封堵 Bash 绕过（`guard.py`）**：没有查到当天与最新规则匹配的有效回执前，硬拦截所有 `Write`、`Edit` 以及 **Bash 写盘绕过手法**（`>`、`sed -i`、`tee`、`python -c` 写文件等）；无条件保护 `.env`、`secrets/` 与回执目录，并支持改写前自动备份。
4. **一套代码抹平三大平台钩子（`hooks.py`）**：一键生成 **Claude Code**（退出码 `2`）、**OpenAI Codex**（退出码 `2`，控制注入长度不撞 2,500-token 上限）与 **Google Antigravity**（退出码 `0` ＋ camelCase JSON）的原生钩子配置。
5. **出门交卷验货（`stop_verify.py`）**：代理结束前，用脚本核对它宣称创建/修改的文件是否真的存在于硬盘且非空，防止“嘴上说改完其实没写”。
6. **多 AI 轮用派活＋跨家独立验收（`dispatch.py` ＋ `cli_adapter.py`）**：统一调度官方命令行工具（`codex`、`agy`、`claude`），某家账号限额或风控封号时自动进入冷却并无缝切到备用线；程序硬拦“自己验收自己”，强制不同模型家族跨家验收。

---

## 10 秒零额度体验

只需 **Python 3.10+**，零第三方依赖、不消耗任何模型额度：

```bash
git clone https://github.com/philip-wong2026/canary-gate.git
cd canary-gate
python3 demo.py
```

运行全套单元测试（26 项）：

```bash
python3 -m unittest discover -s tests -v
```

为任意项目一键安装钩子：

```bash
python3 -m canarygate.hooks --harness claude --workspace /path/to/your/repo --project my-app
# 也支持：--harness codex | antigravity | all
```

---

## 三大平台钩子协议差异（自动抹平）

| 平台 | 钩子配置路径 | 拦截机制 | 上下文压缩后重注 |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/settings.json` | 退出码 `2` ＋ JSON `block` | `SessionStart`（`startup\|clear\|compact`） |
| **OpenAI Codex** | `.codex/hooks.json` | 退出码 `2` ＋ JSON `block`（控长防撞 ~2,500-token 上限） | `SessionStart`（`startup\|clear\|compact`） |
| **Google Antigravity** | `.agents/hooks.json` | 退出码 `0` ＋ camelCase JSON `{"decision":"deny"}` | `PreInvocation` ＋ `PreToolUse` |

---

## 坦诚局限（Honest Limitations）

- **不是操作系统级虚拟机沙箱**：CanaryGate 是确定性的钩子与工作流治理层。它能拦住常见的 `Bash` 写盘绕过（`>`、`sed -i`、`tee`、内联 `python -c`），但规则匹配不能替代系统级沙箱（`sandbox-exec`、容器或虚拟机）去防御恶意代码。
- **已读证明验证“真读了”，不保证 100% 绝对服从**：报出动态校验暗号证明代理加载了今天最新的规则正本；需要配合 `guard.py`、`stop_verify.py` 以及 `dispatch.py` 的跨家独立验收一起兜住执行质量。
- **绝不碰任何凭据**：CanaryGate 从不读取、存储或转发 API Key 或 OAuth 令牌，官方 CLI 适配器只调用你本机已登录的官方命令行。
- **Antigravity 用户钩子默认 fail-open**：如果钩子脚本自身崩溃，Antigravity 会默认放行；修改钩子前请务必先跑通 `tests/`。

---

## 真实实战样板间

想看这套内核如何在家里一台常开的 Mac mini 上同时驱动编程、日常办公与多订阅轮用？欢迎查看旗舰样板仓库：**[Model 82](https://github.com/philip-wong2026/model-82)**（[m82.falmori.com](https://m82.falmori.com)）。

## 开源协议

MIT — 见 [LICENSE](LICENSE)。
