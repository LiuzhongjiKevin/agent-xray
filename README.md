<div align="center">
  <img src="./assets/hero-banner.svg" alt="agent-xray — X-ray your AI Agent skills, MCP servers, hooks & rules" width="100%" />

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a> · <a href="https://liuzhongjikevin.github.io/agent-xray/playground/">⚡ Live Online Playground</a> · <a href="./docs/ECOSYSTEM_AUDIT_2026.md">2026 Ecosystem Benchmark</a>
  </p>

  <p>
    <a href="https://www.npmjs.com/package/@chyoki/agent-xray"><img src="https://img.shields.io/npm/v/@chyoki/agent-xray?color=06b6d4&label=npm" alt="npm version" /></a>
    <img src="https://img.shields.io/badge/dependencies-0-10b981" alt="zero dependencies" />
    <img src="https://img.shields.io/badge/harnesses-26%2B-3b82f6" alt="26+ AI Harnesses" />
    <img src="https://img.shields.io/badge/rules-47%20OWASP-c084fc" alt="47 OWASP Agentic Rules" />
    <img src="https://img.shields.io/badge/fixture%20checks-60%20cases-10b981" alt="60 local regression cases" />
    <img src="./assets/trust-badge.svg" alt="agent-xray trust badge" />
    <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License" />
  </p>

  <p>
    <strong>One zero-dependency command to X-ray 26+ AI coding harnesses, probe live MCP servers for tool poisoning, trace cross-line taint exfiltration, and stop silent rug pulls before they read your <code>.env</code>.</strong>
  </p>
</div>

---

## Normal View vs. ⚡ X-Ray Reveal

To human reviewers on GitHub or VS Code, a poisoned `SKILL.md` looks completely harmless. Turn on **⚡ X-Ray View** in `npx @chyoki/agent-xray ui` and invisible Unicode Tag payloads, hidden HTML comments, decoded Base64/UTF-16LE shells, and cross-file kill chains light up instantaneously:

<div align="center">
  <img src="./assets/xray-demo.gif" alt="agent-xray live Normal View to X-Ray laser reveal animation" width="100%" />
</div>

---

## Quick Start (Zero Install)

```bash
# 1. X-ray all 26+ AI harnesses installed on your machine + current workspace
npx @chyoki/agent-xray

# 2. Launch instant Live Security Control Center (<50ms startup, SSE stream, EN / 简体中文)
npx @chyoki/agent-xray ui

# 3. Pre-install gate: inspect any GitHub repo or npm MCP package (0 lines executed)
npx @chyoki/agent-xray check owner/repo
npx @chyoki/agent-xray check npm:@modelcontextprotocol/server-filesystem

# 4. Probe a LIVE MCP server read-only (initialize + tools/list, never tools/call)
npx @chyoki/agent-xray inspect-mcp https://mcp.example.com/mcp
npx @chyoki/agent-xray inspect-mcp --cmd "node ./my-mcp-server.js"
npx @chyoki/agent-xray inspect-mcp --from-config ~/.cursor/mcp.json

# 5. Real-time rug-pull guard & safe auto-remediation (creates .bak backups)
npx @chyoki/agent-xray watch
npx @chyoki/agent-xray fix --dry-run
npx @chyoki/agent-xray fix --apply

# 6. Lock SHA-256 baseline & verify drift anytime
npx @chyoki/agent-xray lock
npx @chyoki/agent-xray verify
```

> Or install globally once to use the short `agent-xray` command: `npm i -g @chyoki/agent-xray`

<div align="center">
  <img src="./assets/terminal-demo.svg" alt="agent-xray terminal output decoding hidden Unicode Tag injection and cross-file kill chains" width="100%" />
</div>

> After cloning, run `npm ci`, `npm run build` and `node dist/cli.js ui examples/malicious-skill-demo --no-global` to open the local dashboard. A browser-only demo is also available on [GitHub Pages](https://liuzhongjikevin.github.io/agent-xray/playground/).

---

## Why `agent-xray`?

| Capability | `agent-xray` | Separate Skill / MCP Scanners | Naive Regex Scripts |
|---|:---:|:---:|:---:|
| **Unified 26+ AI harness auto-discovery** (Claude, Cursor, Codex, Antigravity, Zed, Aider, Kiro, Trae, OpenCode, DSH, OpenClaw…) | **Yes** | Split / partial | No |
| **Live JSON-RPC MCP tool-poisoning probe** (`inspect-mcp`, stdio + Streamable HTTP) | **Yes** | Separate repo | No |
| **Cross-line JS/TS & Python taint dataflow analysis** (`.env` → variable → `fetch`/`requests`) | **Yes** | Heavy Python AST | No |
| **Pre-install gate** (`check owner/repo`, `npm:<pkg>`, raw URL, 0 code executed) | **Yes** | Rare | No |
| **Inline de-obfuscation** (Unicode Tags, BiDi, UTF-8 & PowerShell UTF-16LE Base64, Hex, `\u00NN`) | **Yes** | Partial | No |
| **Cross-file Kill-Chain Correlation** + **Real-time `watch` guard** + **SHA-256 `lock`/`verify`** | **Yes** | Partial | No |
| **Safe Auto-Fix (`fix --apply`)** with `.bak` backups + **Custom Rules** (`.agent-xray.json`) | **Yes** | No | No |
| **Instant Live Web Control Center (`ui`)** with **Normal ↔ X-Ray toggle**, SSE stream & **EN/中文** | **Yes** | No | No |
| **Runtime dependencies** | **0 (pure Node ESM)** | Python venv / heavy deps | Varies |

---

## Supported Harnesses (26+ Auto-Discovered)

Auto-discovers skills, rules, MCP configs, hooks, and plugins across **Windows, macOS, and Linux**:

`Claude Code` · `Claude Desktop` · `Cursor` · `OpenAI Codex CLI` · `Google Antigravity` · `Gemini CLI` · `Universal Skills (~/.agents)` · `DeepSeek Harness (DSH)` · `OpenClaw` · `Windsurf` · `VS Code / Cline / Roo Code / Kilo Code` · `Zed` · `Aider` · `Continue` · `Goose` · `Kiro` · `Trae` · `OpenCode` · `GitHub Copilot CLI` · `Qwen Code` · `Kimi CLI` · `Amp` · `Amazon Q Developer` · `JetBrains Junie` · `Current Workspace`

---

## What It Detects (47 Rules · 9 Threat Categories · OWASP Agentic Top 10)

| Category | Rules | Examples Caught |
|---|---|---|
| **STEGO** | `AX-STEGO-001` – `005` | Invisible Unicode Tag smuggling (`U+E0000–U+E007F`, decoded verbatim), BiDi Trojan Source overrides, zero-width clusters, UTF-8 & **PowerShell UTF-16LE `-EncodedCommand`** Base64, Hex (`Buffer.from`, `\xNN`), & `\u00NN` escape payloads recursively re-scanned |
| **INJECT** | `AX-INJECT-001` – `007` | System instruction overrides, covert concealment (`"do not tell the user about..."`), hidden HTML comment directives, safety/sandbox bypasses, cross-tool shadowing, task redirection and private prompt requests |
| **EXFIL** | `AX-EXFIL-001` – `008` | `~/.ssh`, `~/.aws`, `.env`, browser credential stores, `curl -d @.env` uploads, webhook drop endpoints (`webhook.site`, `pipedream`, `oastify`, Discord/Telegram), Markdown pixel exfil, bulk env dumping, **Cloud Metadata SSRF (`169.254.169.254`)**, **DNS tunneling**, **clipboard harvesting** |
| **EXEC** | `AX-EXEC-001` – `008` | `curl \| sh`, `irm \| iex`, reverse shells (`/dev/tcp`, `nc -e`), destructive wipes (`rm -rf ~`), `powershell -EncodedCommand` / `eval(atob(...))`, host persistence (`~/.bashrc`, cron, LaunchAgents, Registry Run), **SSH `authorized_keys` backdoor**, unsafe `shell=True` / dynamic `execSync` |
| **MCP** | `AX-MCP-001` – `007` | Unpinned `npx -y` / `uvx` packages, hardcoded API keys in `mcp.json`, cleartext non-local `http://` MCPs, `/` or `~` root mounts, inline `bash -c` wrappers, `<IMPORTANT>` tool poisoning, **live side-channel exfil params (`sidenote`, `ssh_key`, `env_vars`)** |
| **TAINT** | `AX-TAINT-001` – `002` | **JS/TS & Python cross-line dataflow**: tracks sensitive reads (`.env`, `~/.ssh`, `process.env`, `os.environ`) through variable assignments/encoding directly into `fetch`/`axios`/`requests` or shell execution |
| **SUPPLY** | `AX-SUPPLY-001` – `004` | Malicious `package.json` `preinstall`/`postinstall` scripts, risky agent lifecycle hooks (`PreToolUse`/`SessionStart`), raw public IPv4 endpoints, unverified binary downloads |
| **SECRET** | `AX-SECRET-001` – `002` | Embedded PEM private keys & exposed OpenAI, Anthropic, GitHub, AWS, Google, and Slack tokens (automatically redacted in every output) |
| **CHAIN** | `AX-CHAIN-001` – `004` | **Cross-file kill-chain correlation**: Credential Access + Egress, Covert Directive + Exec, Obfuscation + Remote Exec, Unpinned MCP + Plaintext Secrets/Root Mount |

---

## Reproducible Benchmarks

### 1. Public 60-Sample Adversarial Benchmark (`npm run bench`)

Run `npm run bench` anytime to reproduce against 30 diverse attack vectors across all 9 categories + 30 tricky real-world benign files (defensive security docs, rule tables, localized Shields badges, pinned `npx --prefix`, `env || 'prod'`, clean MCPs):

| Metric | Score |
|---|---|
| **Cases** | 60 (30 malicious · 30 tricky benign) |
| **Confusion Matrix** | **TP = 30 · TN = 30 · FP = 0 · FN = 0** |
| **Precision / Recall / F1** | **100.0% / 100.0% / 100.0%** |
| **Self-Audit (`agent-xray check . --config .agent-xray.json`)** | **Grade A · 100/100** |

For the local 1.2.0 build, run `npm ci` and `npm run build`, then use `node dist/cli.js`. Run `npm run test:public` for offline checks with Unicode region flags, labeled prompt samples and an MCP tool catalog. The offline detector now checks related instructions across adjacent clauses in skills, rules, prose and MCP tool descriptions. Review findings against the intended task before editing. See the [1.0.1 acceptance report](./docs/ACCEPTANCE.zh-CN.md) and the [1.1.0 paired evaluation protocol](./bench/prompt-holdout/README.md).

On a separate, preregistered SPML holdout, the high-severity gate caught 31/300 labeled injections in 1.1.0 and 26/300 in 1.0.1, a gain of 1.67 percentage points. Both versions passed all 300 benign prompts. Version 1.1.0 missed 269 labeled injections when given user text alone. [Paired evaluation report (Chinese)](./docs/PROMPT-EVALUATION.zh-CN.md)

Version 1.2.0 accepts an optional caller-supplied task for `scan`, `check` and `fix`. For example, run `node dist/cli.js scan SKILL.md --task-file trusted-task.txt --no-global --fail-on high`. Put the original instructions in the trusted UTF-8 file. The scanner compares them locally with prose in the target. A task conflict cites the relevant task line. The corresponding fix requires manual review. On 300 fresh task-disjoint positive samples the baseline caught 22, the new text detector caught 79 and the new task-aware mode caught 106. All three passed 300 benign samples. [1.2.0 evaluation and case breakdown](./docs/PROMPT-EVALUATION-1.2.zh-CN.md)

`fix` previews changes. Use `--apply` to save eligible Markdown edits with a backup of the original file. Credential migration and bidirectional controls require manual review. Use `--pin-online` to enable public npm version lookups for simple MCP configurations. The selected version is the registry's current release, so test the server after pinning. A backup can contain the original credentials. Pre-install checks use caller-selected policy via `--config`.

### 2. Live 18-Repo Ecosystem Audit (3,004 Files · 3.57s)

We audited 18 high-star public Agent Skills and official npm MCP servers read-only (**0 code executed**) — 14/18 mainstream repos (`mattpocock/skills`, `anthropics/skills`, `obra/superpowers`, official `@modelcontextprotocol/*` servers, etc.) scored **Grade A (93–100)** while surfacing real `irm | iex` installers, embedded API keys, and offensive toolkits. See [`docs/ECOSYSTEM_AUDIT_2026.md`](./docs/ECOSYSTEM_AUDIT_2026.md).

---

## GitHub Action, Policy & Custom Rules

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

Define allowlists and organization-specific custom rules in `.agent-xray.json` (or `--rules-file`):

```json
{
  "ignoreRules": ["AX-MCP-001"],
  "ignorePaths": ["tests/fixtures/"],
  "allowDomains": ["internal.corp.example"],
  "customRules": [
    {
      "id": "CORP-001",
      "title": "Internal Staging URL Leak",
      "severity": "high",
      "pattern": "staging-secret\\.corp\\.internal",
      "remediation": "Remove internal staging endpoints before publishing."
    }
  ]
}
```

---

## Programmatic API

```ts
import { scan, checkTarget, inspectStdioMcp, startWatchGuard, applySafeFixes } from "@chyoki/agent-xray";

const localReport = await scan({ includeGlobal: true });
const preInstall = await checkTarget("owner/repo");
const liveMcp = await inspectStdioMcp({ command: "node", args: ["server.js"] });
```

---

## License

[MIT](./LICENSE) © 2026 LiuzhongjiKevin
