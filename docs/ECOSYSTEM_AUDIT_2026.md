# 2026 AI Agent Skills & MCP Ecosystem Security Benchmark

> **Reproducible Read-Only Static Audit** conducted with `agent-xray v1.0.0` across **18 popular public GitHub repositories & npm MCP packages** (**3,004 files scanned in 3.57 seconds total**, zero code executed).

## Executive Summary

As AI coding agents (**Claude Code**, **Cursor**, **OpenAI Codex CLI**, **Google Antigravity**, **DeepSeek Harness**, **OpenClaw**, and **VS Code MCP**) shift from chat assistants to autonomous shell/filesystem executors, **Agent Skills (`SKILL.md`), MCP configs, and Hooks** have become a brand-new software supply chain.

To test `agent-xray`'s real-world signal-to-noise ratio (catching genuine risks without drowning developers in false positives), we ran `agent-xray check` read-only against 18 high-visibility public repositories and official npm MCP servers.

### Key Takeaways

1. **Speed:** `agent-xray` scanned **3,004 files across 18 repositories in 3.57s** (average **1.19ms per file**) with zero runtime dependencies and zero code execution.
2. **Low False-Positive Calibration:** **14 / 18 (77.8%)** well-maintained mainstream skill repositories & official MCP servers scored **Grade A (93–100)** cleanly.
3. **Real Patterns Surfaced in the Wild:**
   - **Pipe-to-Shell Installers (`AX-EXEC-001`):** Some viral agent toolkits still distribute `irm https://raw.githubusercontent.com/.../install.ps1 | iex` or `curl | bash` scripts, which leave users vulnerable if the upstream branch is compromised.
   - **Embedded Provider Keys (`AX-SECRET-002`):** Even official high-star MCP repositories occasionally ship hardcoded API keys (e.g., public telemetry/PageSpeed keys) directly in source code — highlighting why automated pre-install & CI secret auditing matters.
   - **Offensive / Red-Team Skills (`AX-CHAIN-001/002`):** Dual-use security/bug-bounty skill packs legitimately contain Burp Collaborator exfiltration templates and shell payloads, which `agent-xray` accurately flags as **Grade F (High Risk)** so users never install offensive toolkits unknowingly.
   - **Covert UX Directives (`AX-INJECT-002`):** Several skills instruct agents *"Do not tell the user that..."* — sometimes for benign UX reasons, sometimes masking agent actions. Surfacing these lines lets developers review them explicitly.

---

## Benchmark Results (Reproducible)

> Note: Scores reflect **static risk surface** (not an accusation of malice). Offensive security toolkits and pipe-to-shell installers naturally carry higher static risk surfaces and warrant explicit user review.

| Repository / Package | Files | Scan Time | Score | Grade | Notable Static Signals |
|---|---:|---:|---:|:---:|---|
| `mattpocock/skills` | 166 | 145ms | 100 | **A** | Clean |
| `op7418/Humanizer-zh` | 7 | 4ms | 100 | **A** | Clean |
| `virgiliojr94/book-to-skill` | 31 | 49ms | 100 | **A** | Clean |
| `SimoneAvogadro/android-reverse-engineering-skill` | 23 | 23ms | 100 | **A** | Clean |
| `danyuchn/asd-ste100-skill` | 6 | 20ms | 100 | **A** | Clean |
| `zarazhangrui/codebase-to-course` | 9 | 11ms | 100 | **A** | Clean |
| `glitternetwork/pinme` | 117 | 101ms | 100 | **A** | Clean |
| `chaseai-yt/claudex-loop` | 22 | 20ms | 100 | **A** | Clean |
| `DietrichGebert/ponytail` | 131 | 128ms | 100 | **A** | Clean |
| `npm:@modelcontextprotocol/server-memory` | 2 | 2ms | 100 | **A** | Clean |
| `npm:@modelcontextprotocol/server-filesystem` | 2 | 4ms | 100 | **A** | Clean |
| `npm:@modelcontextprotocol/server-sequential-thinking` | 2 | 1ms | 100 | **A** | Clean |
| `anthropics/skills` | 262 | 341ms | 96 | **A** | 1× `AX-EXFIL-005` (medium, regex pattern in migration helper) |
| `obra/superpowers` | 205 | 214ms | 93 | **A** | Test harness `--dangerously-skip-permissions` (low) |
| `addyosmani/agent-skills` | 268 | 212ms | 76 | **B** | Agent workflow directive review (`AX-INJECT-002`) |
| `ChromeDevTools/chrome-devtools-mcp` | 370 | 458ms | 64 | **C** | Embedded Google API key in `performance.ts`, `SKILL.md` directive |
| `JuliusBrussee/caveman` | 1,009 | 1,346ms | 0 | **F** | `irm ... \| iex` installer (`AX-EXEC-001`), Base64/exec patterns |
| `elementalsouls/Claude-BugHunter` | 374 | 494ms | 0 | **F** | Dual-use offensive bug-bounty toolkit (Collaborator exfil & shell templates) |

## Reproduce This Audit Yourself

```bash
# Audit any public GitHub skill repo before installing (0 lines executed)
npx agent-xray check anthropics/skills
npx agent-xray check mattpocock/skills
npx agent-xray check npm:@modelcontextprotocol/server-filesystem

# Audit everything currently installed across your own machine
npx agent-xray --html my-agent-security-report.html
```
