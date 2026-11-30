# Changelog

All notable changes to `agent-xray` will be documented in this file.

## [1.0.0] - 2026-11-30

### Added
- **Multi-Harness Auto-Discovery (`agent-xray`)**: Automatically scans Claude Code, Claude Desktop, Cursor, OpenAI Codex CLI, Google Antigravity, `~/.agents/skills`, DeepSeek Harness (DSH), OpenClaw, Windsurf, VS Code / Cline / Roo Code MCP configs, and the current workspace across Windows, macOS, and Linux.
- **Zero-Execution Pre-Install Gate (`agent-xray check`)**: Safely fetches and inspects GitHub repos (`owner/repo`, HTTPS URLs, `github:` specs), npm packages (`npm:<pkg>`), raw file URLs, and local directories via a pure-Node `node:zlib` tar-slip-safe extractor with zero script execution.
- **36 OWASP Agentic Top 10 (2026) Security Rules across 8 Categories**:
  - `STEGO`: Invisible Unicode Tag (`U+E0000–U+E007F`) decoder, BiDi Trojan Source override detector, zero-width cluster detector, recursive Base64 payload decoder.
  - `INJECT`: System prompt override, covert concealment directives, hidden HTML comment directives, safety gate bypass, cross-tool shadowing.
  - `EXFIL`, `EXEC`, `MCP`, `SUPPLY`, `SECRET`: Context-aware static & structural JSON/TOML/package.json/hook analyzers with automatic secret redaction.
  - `CHAIN`: Cross-file Kill-Chain Correlation Engine (`AX-CHAIN-001` through `AX-CHAIN-004`).
- **Anti Rug-Pull Lock & Verify (`agent-xray lock` / `agent-xray verify`)**: SHA-256 baseline snapshots with structural MCP server and hook command diffing.
- **5 Output Formats + GitHub Action**: Crisp ANSI terminal UI, offline self-contained Interactive HTML Dashboard (`--html`), SARIF 2.1.0 (`--format sarif`), Markdown (`--format markdown`), SVG & Shields.io Trust Badges (`agent-xray badge`), plus composite `action.yml`.
- **Optional `--llm` Semantic Audit**: Opt-in OpenAI-compatible second-opinion review for high/critical findings.
- **Zero Runtime Dependencies**: Pure Node.js >= 18.18 ESM package.
