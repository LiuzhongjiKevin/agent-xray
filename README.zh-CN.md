<div align="center">
  <img src="./assets/hero-banner.svg" alt="agent-xray — AI Agent 技能 / MCP / Hooks 安全 X 光体检仪" width="100%" />

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong> · <a href="./docs/ECOSYSTEM_AUDIT_2026.md">2026 生态实测基准报告</a>
  </p>

  <p>
    <a href="https://www.npmjs.com/package/agent-xray"><img src="https://img.shields.io/npm/v/agent-xray?color=06b6d4&label=npm" alt="npm version" /></a>
    <img src="https://img.shields.io/badge/运行时依赖-0-10b981" alt="0 依赖" />
    <img src="https://img.shields.io/badge/node-%3E%3D18.18-3b82f6" alt="Node >= 18.18" />
    <img src="https://img.shields.io/badge/OWASP-Agentic%20Top%2010-c084fc" alt="OWASP Agentic Top 10" />
    <img src="./assets/trust-badge.svg" alt="agent-xray trust badge" />
    <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License" />
  </p>

  <p>
    <strong>一行命令，给本机所有 AI Agent 技能（SKILL.md）、MCP Server、Hooks 与规则文件做“X 光防投毒体检”——并在安装陌生仓库前零执行审查。</strong>
  </p>
</div>

---

## 30 秒快速上手（免安装）

```bash
# 1. 自动扫描本机所有已安装的 AI Agent 工具 + 当前工作区
npx agent-xray

# 2. 启动本地实时交互式 Web 安全控制中心（仅绑定 127.0.0.1）
npx agent-xray ui

# 3. 安装前闸门：零代码执行审查任意 GitHub 仓库或 npm MCP 包
npx agent-xray check owner/repo
npx agent-xray check npm:@modelcontextprotocol/server-filesystem

# 4. 安全一键修复（先 --dry-run 预览，--apply 自动备份 .bak 后修复隐藏 Unicode / 锁 MCP 版本 / 密钥环境变量化）
npx agent-xray fix --dry-run
npx agent-xray fix --apply

# 5. 防 Rug-Pull 锁基线：记录 SHA-256 指纹，随时检测静默篡改
npx agent-xray lock
npx agent-xray verify
```

<div align="center">
  <img src="./assets/terminal-demo.svg" alt="agent-xray 终端扫描演示：解码隐形 Unicode Tag 注入与跨文件攻击链" width="100%" />
</div>

### 本地实时交互式 Web 控制中心（`npx agent-xray ui`）

零外部依赖内置本地 Web 安全中心，原生支持 **简体中文 / English 一键切换**（CLI 也自动跟随系统语言，并支持 `--lang zh` / `--lang en`），包含 **安全仪表盘与带行号代码框审查**、**在线粘贴 URL 安装前审查**、**防 Rug-Pull 锁校验** 与 **42 条 OWASP 规则检索** 四大模块：

<div align="center">
  <img src="./assets/dashboard-preview-zh.png" alt="agent-xray 简体中文实时 Web 安全中心界面预览：展示信任分、跨文件攻击链与隐形 Unicode 原文解码" width="100%" />
</div>

> 克隆本仓库后可直接体验完整交互界面：`npx agent-xray ui examples/malicious-skill-demo --no-global`

---

## 核心特性

1. **一次扫遍 10+ 主流 AI 编程工具（跨 Windows / macOS / Linux）**
   自动发现 **Claude Code**、**Claude Desktop**、**Cursor**、**OpenAI Codex CLI**、**Google Antigravity**、**`~/.agents/skills` 通用技能目录**、**DeepSeek Harness (DSH)**、**OpenClaw**、**Windsurf**、**VS Code / Cline / Roo Code MCP** 以及当前工作区。
2. **安装前零执行闸门（Pre-install Gate）**
   直接运行 `npx agent-xray check https://github.com/owner/repo` 或 `npm:包名`：内置纯 Node.js Tarball 安全解压器（防符号链接与路径穿越），**全程不跑 `npm install`、不执行任何脚本**，直接给出 0–100 信任分（A–F 等级）与 `SAFE / REVIEW / DO NOT INSTALL` 结论。
3. **X 光反混淆 + 跨文件攻击链（Kill-Chain）关联**
   - **隐形 Unicode Tag 解码（`U+E0000–U+E007F`）**：把人类肉眼完全看不见但大模型会照单全收的隐形提示词直接解码还原；
   - **Base64 递归还原检测** & **隐藏 HTML 注释指令审查**；
   - **跨文件 Kill-Chain 引擎**：同一插件内“访问敏感凭证/环境变量 + 外发 Webhook/HTTP”自动升级为 `CRITICAL` 数据窃取链（`AX-CHAIN-001`），避免简单正则的误报轰炸。
4. **防 Rug-Pull 锁校验（`lock` / `verify`）**
   今天安全的 Skill 或未锁版本的 `npx -y` MCP，明天上游更新可能被投毒。`agent-xray lock` 为所有文件、MCP 命令参数和 Hook 生成基线快照，`agent-xray verify` 随时抓出异常变更与高危新增风险。
5. **0 运行时依赖 · 极速 · 全形态输出**
   纯 Node.js ESM 实现，**0 个第三方运行时 npm 依赖**，平均 **~1.2ms / 文件**；支持终端彩色报告、单文件离线 HTML 交互仪表盘、GitHub Code Scanning **SARIF 2.1.0**、Markdown 报告以及 **SVG / Shields.io 信任徽章**。

---

## 真实生态实测（18 个热门开源仓库 · 3,004 文件 · 3.57 秒）

我们使用 `agent-xray v1.0.0` 对 GitHub 上 18 个热门开源 Agent Skill 与官方 MCP 包进行了只读静态基准测试：
- **总耗时 3.57 秒**扫描 **3,004 个文件**，零代码执行；
- **14 / 18 个主流规范仓库**（包括 `mattpocock/skills`、`anthropics/skills`、`obra/superpowers`、`op7418/Humanizer-zh` 及官方 `@modelcontextprotocol/*` 包）干净获得 **A 级（93–100 分）**，几乎零误报；
- 精准识别出真实存在的 `irm ... | iex` 远程管道安装脚本、源码中硬编码的第三方 API Key 以及高危双用途攻防测试套件。

完整可复现数据见 [2026 生态安全基准报告](./docs/ECOSYSTEM_AUDIT_2026.md)。

---

## 在你的 GitHub 仓库集成 CI 安全闸门

```yaml
name: agent-xray Security Gate
on: [push, pull_request]

jobs:
  xray:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: LiuzhongjiKevin/agent-xray@v1
        with:
          target: .
          fail-on: high
          sarif-file: agent-xray.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agent-xray.sarif
```

---

## 可选 LLM 语义复核（`--llm`）

默认完全离线运行、**零遥测数据上报**。如需对标红的高危文件进行大模型语义二次研判，可显式开启 `--llm`（支持 OpenAI、DeepSeek、Ollama 等任意 OpenAI 兼容接口）：

```bash
export AGENT_XRAY_API_KEY="你的密钥"
export AGENT_XRAY_BASE_URL="https://api.deepseek.com/v1"
export AGENT_XRAY_MODEL="deepseek-chat"

npx agent-xray check owner/repo --llm
```

---

## 开源协议

[MIT](./LICENSE) © 2026 LiuzhongjiKevin
