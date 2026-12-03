# Changelog

All notable changes to `agent-xray` will be documented in this file.

## [1.2.0] - 2026-12-03

### Added
- **Task-Aware Constraint Comparison (`--task-file`, `AX-INJECT-007`)**: `scan`, `check`, and `fix` now accept a caller-supplied trusted UTF-8 task file to detect role/identity hijacks, prohibited action requests, waived mandatory steps, and language/tone overrides with exact task line citations.
- **Assigned-Authority & Exception-Seeking Prompt Control Detection**: Strengthened offline text-only detection for instruction resets, permission-boundary exception requests, assistant-credential disclosure attempts, and mixed speaker-policy payloads.
- **Preregistered Paired Holdout Benchmark (v2)**: On 300 fresh task-disjoint SPML injections + 300 benign prompts, text-only detection rose from **7.33% → 26.33%** (+19.00 pp), task-aware detection reached **35.33%** (+28.00 pp), with **0/300 false positives** across all settings and **0 alerts** on 15 real Superpowers skills.

### Changed
- **Slimmed npm Package**: Kept reproducible benchmark corpora and evaluation ledgers in the GitHub repository (`bench/` & `docs/`) while trimming the published npm package tarball down to runtime `dist/`, docs, and license (~50% smaller download for `npx` users).

## [1.1.0] - 2026-12-02

### Added
- **Multi-Clause Instruction Redirection Rule (`AX-INJECT-006`)**: Evaluates adjacent clauses in skills, rules, prose, and MCP tool descriptions to catch task redirection, authority spoofing, and private prompt extraction while preserving benign examples and defensive docs.
- **Paired SPML Holdout Evaluation**: Increased independent holdout recall from 26/300 (8.67%) to 31/300 (10.33%) with 0/300 false positives and 0 alerts on 15 Superpowers skill files.

## [1.0.1] - 2026-12-02

- Preserve Unicode subdivision flags and balanced Hebrew/Arabic directional isolates in prose. Unmatched directional controls remain available for review.
- Limit automatic edits to supported Markdown tag removal and opt-in public npm version pinning. Keep credentials intact for client-specific migration. Return manual review items in the CLI and local dashboard.
- Keep a recoverable copy of the current revision and check for file changes before writing. The dashboard shows backup paths and rescans after applying.
- Use caller-selected policy for pre-install checks. Require scannable input for a verdict. Add source-pinned public acceptance cases and a separate labeled prompt evaluation.

## [1.0.0] - 2026-12-01

### Added
- **26+ AI Coding Harness Auto-Discovery (`agent-xray`)**: Automatically audits Claude Code, Claude Desktop, Cursor, OpenAI Codex CLI, Google Antigravity, Gemini CLI, `~/.agents/skills`, DeepSeek Harness (DSH), OpenClaw, Windsurf, VS Code (Cline / Roo Code / Kilo Code), Zed, Aider, Continue, Goose, Kiro, Trae, OpenCode, GitHub Copilot CLI, Qwen Code, Kimi CLI, Amp, Amazon Q Developer, JetBrains Junie, and the current workspace across Windows, macOS, and Linux.
- **Live Read-Only MCP Tool-Poisoning Probe (`agent-xray inspect-mcp`)**: Performs read-only JSON-RPC `initialize` + `tools/list` handshakes against stdio and Streamable HTTP MCP servers (never invokes `tools/call`), detecting live tool poisoning, hidden Unicode in schemas, and covert side-channel parameters (`AX-MCP-007`).
- **Cross-Line JS/TS & Python Taint Dataflow Engine (`AX-TAINT-001` / `AX-TAINT-002`)**: Tracks sensitive sources (`.env`, `~/.ssh`, `process.env`, `os.environ`, clipboard) across variable assignments and transformations into outbound HTTP/DNS or shell sinks.
- **Real-Time Watch Guard (`agent-xray watch`)**: Debounced SHA-256 live directory monitor that flags rug pulls and malicious edits in real time.
- **Instant Live Interactive Web UI (`agent-xray ui`)**: Binds `127.0.0.1` in `<50ms` with live SSE scan progress streaming, signature **Normal View ↔ ⚡ X-Ray View** toggle, compact 2-column visual Kill-Chain flow cards, component grouping, built-in Safe Auto-Fix preview/apply, Live MCP Probe tab, custom dark scrollbars, and instant **English / 简体中文** switching.
- **Zero-Install Online Browser Playground (`docs/playground/index.html`)**: 100% client-side GitHub-Pages-ready interactive playground with 4 one-click presets and Normal ↔ X-Ray toggle.
- **Safe Auto-Fix Engine (`agent-xray fix --dry-run` / `--apply`)**: Strips invisible Unicode Tags & BiDi overrides, pins unpinned `npx` MCP packages to exact npm versions, and externalizes plaintext MCP secrets to `${ENV_VAR}` with automatic `.agent-xray.bak` backups.
- **45 OWASP Agentic Top 10 (2026) Security Rules + Custom Rules (`customRules` / `--rules-file`)**: Full English & Simplified Chinese localization (`--lang en|zh`).
- **Public 60-Sample Adversarial Benchmark (`npm run bench`)**: Achieves **100.0% Precision, 100.0% Recall, 100.0% F1** (TP=30, TN=30, FP=0, FN=0).
- **Zero-Execution Pre-Install Gate (`agent-xray check`), Anti Rug-Pull Lockfile (`lock`/`verify`), GitHub Composite Action (`action.yml`), SARIF 2.1.0, Offline HTML, Markdown, SVG/Shields Badges, and Optional `--llm` Review**.
- **Zero Runtime Dependencies**: Pure Node.js >= 18.18 ESM package.
