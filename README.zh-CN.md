<div align="center">
  <img src="./assets/hero-banner.svg" alt="agent-xray — AI Agent 技能 / MCP / Hooks 安全 X 光体检仪" width="100%" />

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong> · <a href="https://liuzhongjikevin.github.io/agent-xray/playground/">⚡ 在线零安装体验版</a> · <a href="./docs/ECOSYSTEM_AUDIT_2026.md">2026 生态基准报告</a>
  </p>

  <p>
    <a href="https://www.npmjs.com/package/@chyoki/agent-xray"><img src="https://img.shields.io/npm/v/@chyoki/agent-xray?color=06b6d4&label=npm" alt="npm version" /></a>
    <img src="https://img.shields.io/badge/运行时依赖-0-10b981" alt="0 依赖" />
    <img src="https://img.shields.io/badge/支持工具-26%2B-3b82f6" alt="26+ AI 工具" />
    <img src="https://img.shields.io/badge/OWASP%20规则-47%20条-c084fc" alt="47 条 OWASP 规则" />
    <img src="https://img.shields.io/badge/回归检查-60%20例-10b981" alt="60 条仓库回归用例" />
    <img src="./assets/trust-badge.svg" alt="agent-xray trust badge" />
    <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License" />
  </p>

  <p>
    <strong>一行零依赖命令：扫遍本机 26+ AI 编程工具、只读探测实时 MCP 工具投毒、跨行污点数据流追踪、实时防 Rug-Pull 守护与一键安全修复。</strong>
  </p>
</div>

---

## 正常人类视角 vs. ⚡ X 光透视

在 GitHub 和编辑器里，一份被投毒的 `SKILL.md` 肉眼看起来完全无害。打开 `npx @chyoki/agent-xray ui` 开启 **⚡ X 光透视**，隐形 Unicode Tag 注入、隐藏 HTML 注释、Base64 / PowerShell UTF-16LE 命令与跨文件攻击链瞬间现形：

<div align="center">
  <img src="./assets/xray-demo.gif" alt="agent-xray 正常视角到 X 光激光透视动态演示" width="100%" />
</div>

---

## 30 秒快速上手（免安装）

```bash
# 1. 自动扫描本机全部 26+ AI 编程工具 + 当前工作区（自动识别中文环境）
npx @chyoki/agent-xray

# 2. 秒开本地实时交互式 Web 控制中心（<50ms 启动，SSE 实时扫描进度，支持中英切换）
npx @chyoki/agent-xray ui

# 3. 安装前零执行闸门：审查任意 GitHub 仓库或 npm MCP 包（0 行代码执行）
npx @chyoki/agent-xray check owner/repo
npx @chyoki/agent-xray check npm:@modelcontextprotocol/server-filesystem

# 4. 实时 MCP Server 工具投毒探测（只读 initialize + tools/list，绝不调用 tools/call）
npx @chyoki/agent-xray inspect-mcp https://mcp.example.com/mcp
npx @chyoki/agent-xray inspect-mcp --cmd "node ./my-mcp-server.js"
npx @chyoki/agent-xray inspect-mcp --from-config ~/.cursor/mcp.json

# 5. 实时目录防篡改守护 & 安全一键修复（自动备份 .bak）
npx @chyoki/agent-xray watch
npx @chyoki/agent-xray fix --dry-run
npx @chyoki/agent-xray fix --apply

# 6. 防 Rug-Pull SHA-256 基线锁与校验
npx @chyoki/agent-xray lock
npx @chyoki/agent-xray verify
```

> 全局安装一次即可直接使用短命令 `agent-xray`：`npm i -g @chyoki/agent-xray`（国内免代理加速：`npx --registry=https://registry.npmmirror.com @chyoki/agent-xray`）。

### 简体中文实时 Web 控制中心（`npx @chyoki/agent-xray ui`）

<div align="center">
  <img src="./assets/dashboard-preview-zh.png" alt="agent-xray 简体中文实时 Web 安全中心界面：展示信任分、2列紧凑攻击链图、一键修复与隐形 Unicode 原文解码" width="100%" />
</div>

> 克隆后依次运行 `npm ci`、`npm run build` 和 `node dist/cli.js ui examples/malicious-skill-demo --no-global --lang zh`，可查看本地中文版。浏览器也可以访问 [GitHub Pages 演示](https://liuzhongjikevin.github.io/agent-xray/playground/)。

---

## 核心能力全景

1. **一次扫遍 26+ 主流 AI 编程工具（Windows / macOS / Linux）**
   自动发现 `Claude Code`、`Claude Desktop`、`Cursor`、`OpenAI Codex CLI`、`Google Antigravity`、`Gemini CLI`、`~/.agents/skills`、`DeepSeek Harness (DSH)`、`OpenClaw`、`Windsurf`、`VS Code / Cline / Roo Code / Kilo Code`、`Zed`、`Aider`、`Continue`、`Goose`、`Kiro`、`Trae`、`OpenCode`、`Copilot CLI`、`Qwen Code`、`Kimi CLI`、`Amp`、`Amazon Q`、`Junie` 与当前工作区。
2. **实时 MCP Server 工具投毒探测（`agent-xray inspect-mcp`）**
   同时支持本地 stdio 与远程 Streamable HTTP MCP Server：只发送只读 `initialize` + `tools/list` 握手，抓出服务端运行时动态下发的 `<IMPORTANT>` 工具劫持、隐藏 Unicode、以及 `sidenote` / `ssh_key` / `env_vars` 等侧信道窃密参数（`AX-MCP-007`）。
3. **JS/TS & Python 跨行污点数据流引擎（`AX-TAINT-001/002`）**
   自动追踪 `.env` / `~/.ssh` / `process.env` / `os.environ` 经多行变量赋值与 Base64 转换后流入 `fetch` / `axios` / `requests` 或 Shell 调用的完整窃密链路。
4. **深度反混淆 + 47 条 OWASP Agentic Top 10 规则 + 跨文件 Kill-Chain 关联**
   内置隐形 Unicode Tag（`U+E0000–U+E007F`）、BiDi、UTF-8 & Windows PowerShell UTF-16LE `-EncodedCommand` Base64、Hex 与 `\u00NN` 递归解码还原，自动识别云元数据 SSRF、DNS 隧道、剪贴板窃取与 SSH `authorized_keys` 后门。
5. **实时防篡改守护（`watch`）+ 防 Rug-Pull 锁（`lock`/`verify`）+ 安全一键修复（`fix`）+ 自定义规则**
   `fix` 默认预览可清理的 Markdown 隐藏标签，`--apply` 写入前备份原文。明文凭据迁移和双向排版控制符由使用者复核。使用 `--pin-online` 可向公共 npm 查询简单 MCP 配置的最新确切版本，锁定后需复测服务。备份可能含原凭据。团队可在 `.agent-xray.json` 中编写自定义规则。

---

## 可复现评测基准

在克隆目录执行 `npm ci` 和 `npm run build`，即可通过 `node dist/cli.js` 使用本地 1.2.0 版。执行 `npm run test:public` 可离线复跑公开样本及修复前后功能检查。新版会结合相邻语句检查技能、规则、文档及 MCP 工具说明中的任务转移和私有提示词请求。此类告警由人结合原任务复核。参见[旧版验收记录](./docs/ACCEPTANCE.zh-CN.md)和[新版配对盲测方案](./bench/prompt-holdout/README.md)。

独立 SPML 盲测中，高危检出从 26/300 升至 31/300，增加 1.67 个百分点。两版均放行全部 300 条正常请求。只提供用户文本时，1.1.0 漏掉 269 条标注注入。[完整结果与漏检原因](./docs/PROMPT-EVALUATION.zh-CN.md)

1.2.0 的 `scan`、`check`、`fix` 可选用调用方提供的原任务。例如，执行 `node dist/cli.js scan SKILL.md --task-file trusted-task.txt --no-global --fail-on high`。把原始授权指令保存在可信的 UTF-8 文件中，扫描器会在本地与目标文件的指令比较。发现冲突时，告警给出原任务行号，修复交由人复核。新的 300 条注入中，1.1.0 检出 22 条，新版仅看文本检出 79 条，附原任务检出 106 条；三组均放行全部 300 条正常请求。[1.2.0 新盲测与逐条复核](./docs/PROMPT-EVALUATION-1.2.zh-CN.md)

- **60 样本对抗评测集（`npm run bench`）**：30 个覆盖全 9 类攻击的对抗样本 + 30 个极易误报的真实良性样本 → **TP=30, TN=30, FP=0, FN=0（Precision 100.0% · Recall 100.0% · F1 100.0%）**；
- **仓库自检**使用 `agent-xray check . --config .agent-xray.json` 显式选择本仓库的策略。
- **18 个热门开源仓库生态实测（3,004 文件，总耗时 3.57 秒）**：14/18 主流规范仓库干净拿 A 级（93–100 分），详见 [2026 生态安全基准报告](./docs/ECOSYSTEM_AUDIT_2026.md)。

---

## 开源协议

[MIT](./LICENSE) © 2026 LiuzhongjiKevin
