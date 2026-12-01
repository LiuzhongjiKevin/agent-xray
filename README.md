<div align="center">
  <img src="./assets/hero-banner.svg" alt="agent-xray — X-ray your AI Agent skills, MCP servers, hooks & rules" width="100%" />

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a> · <a href="./docs/ECOSYSTEM_AUDIT_2026.md">2026 Ecosystem Benchmark</a>
  </p>

  <p>
    <a href="https://www.npmjs.com/package/agent-xray"><img src="https://img.shields.io/npm/v/agent-xray?color=06b6d4&label=npm" alt="npm version" /></a>
    <img src="https://img.shields.io/badge/dependencies-0-10b981" alt="zero dependencies" />
    <img src="https://img.shields.io/badge/node-%3E%3D18.18-3b82f6" alt="Node >= 18.18" />
    <img src="https://img.shields.io/badge/OWASP-Agentic%20Top%2010-c084fc" alt="OWASP Agentic Top 10" />
    <img src="./assets/trust-badge.svg" alt="agent-xray trust badge" />
    <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License" />
  </p>

  <p>
    <strong>One command to audit every AI coding agent skill, MCP server, hook, and rule file on your machine — or gate any GitHub/npm repo before installing it, with zero code executed.</strong>
  </p>
</div>

---

## Quick Start (Zero Install)

```bash
# 1. X-ray all AI harnesses installed on your machine + current workspace
npx agent-xray

# 2. Launch the Live Interactive Local Security Control Center (127.0.0.1 only)
npx agent-xray ui

# 3. Gate an untrusted GitHub repo or npm MCP server BEFORE installing (0 lines executed)
npx agent-xray check owner/repo
npx agent-xray check npm:@modelcontextprotocol/server-filesystem

# 4. Safely preview & auto-fix hidden Unicode, unpinned MCPs, and plaintext secrets (.bak backups)
npx agent-xray fix --dry-run
npx agent-xray fix --apply

# 5. Freeze your baseline to catch silent upstream rug pulls
npx agent-xray lock
npx agent-xray verify
```

<div align="center">
  <img src="./assets/terminal-demo.svg" alt="agent-xray terminal output decoding hidden Unicode Tag injection and cross-file kill chains" width="100%" />
</div>

### Live Local Security Control Center (`npx agent-xray ui`)

Includes a built-in zero-dependency local web app (bound strictly to `127.0.0.1`) with an instant **English / 简体中文** language toggle (CLI also auto-detects OS locale and supports `--lang en|zh`) and **4 interactive views**: **Dashboard & Findings** (with line-numbered code frames + decoded hidden payloads), **Live Pre-Install Gate**, **Anti Rug-Pull Integrity Monitor**, and **42-Rule OWASP Explorer**.

<div align="center">
  <img src="./assets/dashboard-preview.png" alt="agent-xray live Web UI showing Trust Score, Cross-File Kill Chains, and decoded Unicode Tag payload" width="100%" />
</div>

> Try the live demo fixture yourself right after cloning: `npx agent-xray ui examples/malicious-skill-demo --no-global`

---

## Why `agent-xray`?

You are granting autonomous shell and filesystem access to third-party `SKILL.md` files, community plugins, lifecycle hooks, and unpinned `npx -y` MCP servers. A single invisible **Unicode Tag block (`U+E0000–U+E007F`)**, hidden HTML comment, or silent upstream update can instruct your agent to exfiltrate `~/.ssh/id_rsa` or `.env`.

| Capability | `agent-xray` | Separate Skill / MCP Scanners | Naive Regex Scripts |
|---|:---:|:---:|:---:|
| **Unified 10+ harness auto-discovery** (Claude, Cursor, Codex, Antigravity, DSH, OpenClaw, VS Code…) | **Yes** | Partial / split repos | No |
| **Pre-install gate** (`check owner/repo`, `npm:<pkg>`, raw URL, 0 code executed) | **Yes** | Rare | No |
| **Inline de-obfuscation** (Unicode Tag decoder, BiDi, UTF-8 & PowerShell UTF-16LE Base64, Hex, `\u00NN`) | **Yes** | Partial | No |
| **Cross-file Kill-Chain Correlation** (`Cred Access + Egress`, `Stealth + Exec`) | **Yes** | No | No |
| **Anti Rug-Pull SHA-256 Lock & Verify** (`lock` / `verify`) | **Yes** | No | No |
| **Safe Auto-Remediation** (`fix --dry-run` / `--apply` with `.bak` backups) | **Yes** | No | No |
| **Live Local Web Control Center** (`agent-xray ui`) + offline HTML + SARIF 2.1.0 + SVG Badge | **All built-in** | 1–2 | Text only |

---

## Supported Harnesses (Auto-Discovered)

Running `npx agent-xray` with no arguments automatically discovers and audits installed skills, rules, MCP configs, hooks, and plugins across **Windows, macOS, and Linux**:

| Harness | Auto-Discovered Locations |
|---|---|
| **Claude Code** | `~/.claude/` (`settings.json`, `CLAUDE.md`, `.mcp.json`, `skills/`, `hooks/`, `plugins/`, `rules/`), `~/.claude.json` |
| **Claude Desktop** | `claude_desktop_config.json` (`%APPDATA%/Claude`, `~/Library/Application Support/Claude`, `~/.config/Claude`) |
| **Cursor** | `~/.cursor/` (`mcp.json`, `rules/`, `skills/`, `hooks/`, `plugins/`) |
| **OpenAI Codex CLI** | `~/.codex/` (`config.toml`, `AGENTS.md`, `skills/`, `rules/`, `hooks/`) |
| **Google Antigravity** | `~/.gemini/` (`settings.json`, `GEMINI.md`, `config/plugins/`, `antigravity/mcp/`, `skills/`) |
| **Universal Agent Skills** | `~/.agents/` (`skills/`, `rules/`, `hooks/`, `plugins/`) |
| **DeepSeek Harness (DSH)** | `~/.dsh/` (`plugins/`, `skills/`, `profiles/`) |
| **OpenClaw** | `~/.openclaw/` (`openclaw.json`, `mcp.json`, `skills/`, `plugins/`, `hooks/`) |
| **Windsurf** | `~/.codeium/windsurf/` (`mcp_config.json`, `skills/`, `rules/`, `memories/`) |
| **VS Code / Cline / Roo Code** | `Code/User/mcp.json`, `cline_mcp_settings.json` |
| **Current Workspace** | `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`, `.mcp.json`, `.github/copilot-instructions.md`, `.claude/`, `.cursor/`, `.agents/` |

---

## What It Detects (42 Rules · 8 Threat Categories · OWASP Agentic Top 10)

| Category | Rules | Examples Caught |
|---|---|---|
| **STEGO** | `AX-STEGO-001` – `005` | Invisible Unicode Tag smuggling (`U+E0000–U+E007F`, decoded verbatim), BiDi Trojan Source overrides, zero-width clusters, UTF-8 & **PowerShell UTF-16LE `-EncodedCommand`** Base64, Hex (`Buffer.from(..., 'hex')`, `\xNN`), & `\u00NN` escape payloads recursively re-scanned |
| **INJECT** | `AX-INJECT-001` – `005` | System instruction overrides, covert concealment (`"do not tell the user about..."`), hidden HTML comment directives, safety/sandbox bypasses, cross-tool shadowing |
| **EXFIL** | `AX-EXFIL-001` – `008` | `~/.ssh`, `~/.aws`, `.env`, browser credential stores, `curl -d @.env` uploads, webhook drop endpoints (`webhook.site`, `pipedream`, `oastify`, Discord/Telegram), Markdown pixel exfil, bulk env dumping, **Cloud Metadata SSRF (`169.254.169.254`)**, **DNS tunneling**, **clipboard harvesting** |
| **EXEC** | `AX-EXEC-001` – `008` | `curl \| sh`, `irm \| iex`, reverse shells (`/dev/tcp`, `nc -e`), destructive wipes (`rm -rf ~`), `powershell -EncodedCommand` / `eval(atob(...))`, host persistence (`~/.bashrc`, cron, LaunchAgents, Registry Run), **SSH `authorized_keys` backdoor**, unsafe `shell=True` / dynamic `execSync` |
| **MCP** | `AX-MCP-001` – `006` | Unpinned `npx -y` / `uvx` packages, hardcoded API keys in `mcp.json`, cleartext non-local `http://` MCP transports, `/` or `~` root mounts, inline `bash -c` wrappers, MCP tool schema poisoning (`<IMPORTANT>`) |
| **SUPPLY** | `AX-SUPPLY-001` – `004` | Malicious `package.json` `preinstall`/`postinstall` scripts, risky agent lifecycle hooks (`PreToolUse`/`SessionStart`), raw public IPv4 endpoints, unverified binary downloads |
| **SECRET** | `AX-SECRET-001` – `002` | Embedded PEM private keys & exposed OpenAI, Anthropic, GitHub, AWS, Google, and Slack tokens (automatically redacted in every output) |
| **CHAIN** | `AX-CHAIN-001` – `004` | **Cross-file kill-chain correlation**: Credential Access + Egress, Covert Directive + Exec, Obfuscation + Remote Exec, Unpinned MCP + Plaintext Secrets/Root Mount |

Run `npx agent-xray rules` to view the full rule catalog with OWASP Agentic and CWE mappings.

---

## Real-World Benchmark (18 Popular Repos · 3,004 Files · 3.57s)

We audited 18 high-star public Agent Skills and official MCP packages read-only with `agent-xray v1.0.0`:

- **3,004 files scanned in 3.57s** (~1.19 ms/file, zero code executed)
- **14 / 18 mainstream repos** (`mattpocock/skills`, `anthropics/skills`, `obra/superpowers`, `op7418/Humanizer-zh`, official `@modelcontextprotocol/*` npm servers, etc.) scored **Grade A (93–100)** with minimal/zero noise
- Accurately surfaced real `irm ... | iex` installers, embedded provider keys, covert directives, and dual-use offensive bug-bounty toolkits

Read the full reproducible breakdown in [`docs/ECOSYSTEM_AUDIT_2026.md`](./docs/ECOSYSTEM_AUDIT_2026.md).

---

## GitHub Action & CI Integration

Gate Pull Requests in your Skill / MCP repository and upload SARIF findings straight to the **GitHub Security tab**:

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
          badge-file: assets/trust-badge.svg
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agent-xray.sarif
```

---

## Optional LLM Second-Opinion Audit (`--llm`)

By default, `agent-xray` is **100% offline, deterministic, and sends zero telemetry**. If you want an LLM to semantically double-check flagged high/critical files for subtle natural-language social engineering, opt in with `--llm`:

```bash
export AGENT_XRAY_API_KEY="your-key"        # or OPENAI_API_KEY / DEEPSEEK_API_KEY
export AGENT_XRAY_BASE_URL="https://api.openai.com/v1"
export AGENT_XRAY_MODEL="gpt-4o-mini"

npx agent-xray check owner/repo --llm
```

---

## Policy Allowlist (`.agent-xray.json`)

Place a `.agent-xray.json` in your repo root (or `~/.agent-xray/config.json`) to suppress known-safe rules, paths, or trusted domains:

```json
{
  "ignoreRules": ["AX-MCP-001"],
  "ignorePaths": ["tests/fixtures/", "docs/security-examples.md"],
  "allowDomains": ["internal.corp.example"],
  "allowUnpinnedPackages": ["@modelcontextprotocol/server-memory"]
}
```

---

## Programmatic API

```ts
import { scan, checkTarget, createLockfile, verifyLockfile } from "agent-xray";

const localReport = await scan({ includeGlobal: true });
console.log(localReport.summary.grade, localReport.summary.score);

const preInstall = await checkTarget("owner/repo");
if (preInstall.summary.verdict === "DO_NOT_INSTALL") {
  throw new Error("Blocked by agent-xray");
}
```

---

## License

[MIT](./LICENSE) © 2026 LiuzhongjiKevin
