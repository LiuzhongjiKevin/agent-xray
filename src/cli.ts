#!/usr/bin/env node
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { applySafeFixes } from "./fix.js";
import { formatShieldsJson, formatSvgBadge } from "./formatters/badge.js";
import { formatHtmlReport } from "./formatters/html.js";
import { formatMarkdownReport } from "./formatters/markdown.js";
import { formatSarifReport } from "./formatters/sarif.js";
import { formatTerminalReport, formatVerifyReport } from "./formatters/terminal.js";
import { createLockfile, getDefaultLockPath, verifyLockfile } from "./lock.js";
import { checkTarget } from "./remote.js";
import { getAllRules } from "./rules.js";
import { loadUserPolicy, scan, TOOL_VERSION } from "./scanner.js";
import { startUiServer } from "./server.js";
import {
  HARNESS_LABELS,
  SEVERITY_ORDER,
  type HarnessId,
  type ScanReport,
  type Severity,
} from "./types.js";

interface ParsedCli {
  command: "scan" | "check" | "lock" | "verify" | "fix" | "ui" | "rules" | "badge" | "help" | "version";
  positional: string[];
  format: "pretty" | "json" | "sarif" | "markdown";
  htmlOut?: string;
  badgeOut?: string;
  lockFile?: string;
  outFile?: string;
  configPath?: string;
  cwd?: string;
  includeGlobal: boolean;
  harnesses?: HarnessId[];
  minSeverity?: Severity;
  failOn?: Severity;
  ignoreRules: string[];
  llm: boolean;
  verbose: boolean;
  noColor: boolean;
  apply: boolean;
  offline: boolean;
  port: number;
  openBrowser: boolean;
}

const VALID_SEVERITIES = new Set<Severity>(["info", "low", "medium", "high", "critical"]);
const VALID_HARNESSES = new Set<HarnessId>(Object.keys(HARNESS_LABELS) as HarnessId[]);

function printHelp(): void {
  console.log(`
⚡ agent-xray v${TOOL_VERSION}
   X-ray your AI Agent skills, MCP servers, hooks, and rules before they read your .env.

USAGE
  agent-xray [scan] [paths...] [options]     Scan installed harnesses + workspace (or given paths)
  agent-xray check <target> [options]        Pre-install gate for GitHub repo, npm pkg, URL, or folder
  agent-xray ui [paths...] [--port 4319]     Launch live local Web Security Control Center
  agent-xray fix [paths...] [--apply]        Safely strip hidden Unicode, pin MCPs, externalize secrets
  agent-xray lock [paths...] [--out <file>]  Create SHA-256 baseline to catch silent rug pulls
  agent-xray verify [--lock <file>]          Verify current setup against baseline lockfile
  agent-xray badge [path] [--out <file>]     Generate SVG / Shields.io Trust Badge
  agent-xray rules                           List all 42 built-in security rules (OWASP Agentic aligned)

PRE-INSTALL CHECK TARGETS
  agent-xray check https://github.com/owner/repo
  agent-xray check owner/repo
  agent-xray check npm:@modelcontextprotocol/server-filesystem
  agent-xray check https://raw.githubusercontent.com/.../SKILL.md
  agent-xray check ./my-skill

OPTIONS
  --format <pretty|json|sarif|markdown>  Output format (default: pretty)
  --html <file>                          Write self-contained interactive HTML dashboard
  --badge <file>                         Also write SVG (.svg) or Shields.io JSON (.json) badge
  --out <file>                           Write report / lockfile / badge to file
  --harness <list>                       Comma-separated harnesses: claude-code,cursor,codex,
                                         antigravity,agents-universal,dsh,openclaw,windsurf,vscode,project
  --cwd <dir>                            Workspace directory to scan (default: current directory)
  --no-global                            Skip home-directory harnesses; scan workspace/paths only
  --min-severity <level>                 Filter output: info|low|medium|high|critical
  --fail-on <level>                      Exit code 1 if any finding >= level (ideal for CI/CD)
  --ignore-rule <ids>                    Comma-separated rule IDs to suppress (e.g. AX-MCP-001)
  --config <file>                        Path to .agent-xray.json policy file
  --apply                                Apply safe remediations in \`fix\` (default is --dry-run)
  --offline                              Skip npm version lookups during \`fix\`
  --port <num>                           Port for \`ui\` server (default: 4319, binds 127.0.0.1 only)
  --no-open                              Do not auto-open browser when starting \`ui\`
  --llm                                  Optional semantic second opinion via OpenAI-compatible API
  --verbose, -v                          Show line-numbered code frames + full remediation advice
  --no-color                             Disable ANSI colors
  -h, --help                             Show this help message
  -V, --version                          Show version
`);
}

function parseArgs(argv: string[]): ParsedCli {
  const args = argv.slice(2);
  let command: ParsedCli["command"] = "scan";
  let startIdx = 0;

  if (args.length > 0 && !args[0].startsWith("-")) {
    const first = args[0].toLowerCase();
    if (["scan", "check", "lock", "verify", "fix", "ui", "serve", "rules", "badge", "help", "version"].includes(first)) {
      command = (first === "serve" ? "ui" : first) as ParsedCli["command"];
      startIdx = 1;
    }
  }

  const parsed: ParsedCli = {
    command,
    positional: [],
    format: "pretty",
    includeGlobal: true,
    ignoreRules: [],
    llm: false,
    verbose: false,
    noColor: false,
    apply: false,
    offline: false,
    port: 4319,
    openBrowser: true,
  };

  for (let i = startIdx; i < args.length; i++) {
    const arg = args[i];
    const next = () => {
      if (i + 1 >= args.length) throw new Error(`Option ${arg} requires a value.`);
      return args[++i];
    };

    switch (arg) {
      case "-h":
      case "--help":
        parsed.command = "help";
        break;
      case "-V":
      case "--version":
        parsed.command = "version";
        break;
      case "--format":
      case "-f": {
        const val = next().toLowerCase();
        if (!["pretty", "json", "sarif", "markdown"].includes(val)) {
          throw new Error(`Invalid --format "${val}". Use pretty, json, sarif, or markdown.`);
        }
        parsed.format = val as ParsedCli["format"];
        break;
      }
      case "--html":
        parsed.htmlOut = next();
        break;
      case "--badge":
        parsed.badgeOut = next();
        break;
      case "--out":
      case "-o":
        parsed.outFile = next();
        break;
      case "--lock":
        parsed.lockFile = next();
        break;
      case "--config":
        parsed.configPath = next();
        break;
      case "--cwd":
        parsed.cwd = next();
        break;
      case "--no-global":
        parsed.includeGlobal = false;
        break;
      case "--harness": {
        const list = next()
          .split(",")
          .map((s) => s.trim().toLowerCase() as HarnessId)
          .filter(Boolean);
        for (const h of list) {
          if (!VALID_HARNESSES.has(h)) {
            throw new Error(`Unknown harness "${h}". Valid values: ${Array.from(VALID_HARNESSES).join(", ")}`);
          }
        }
        parsed.harnesses = list;
        break;
      }
      case "--min-severity": {
        const v = next().toLowerCase() as Severity;
        if (!VALID_SEVERITIES.has(v)) throw new Error(`Invalid --min-severity "${v}".`);
        parsed.minSeverity = v;
        break;
      }
      case "--fail-on": {
        const v = next().toLowerCase() as Severity;
        if (!VALID_SEVERITIES.has(v)) throw new Error(`Invalid --fail-on "${v}".`);
        parsed.failOn = v;
        break;
      }
      case "--ignore-rule":
        parsed.ignoreRules.push(
          ...next()
            .split(",")
            .map((s) => s.trim().toUpperCase())
            .filter(Boolean),
        );
        break;
      case "--apply":
        parsed.apply = true;
        break;
      case "--dry-run":
        parsed.apply = false;
        break;
      case "--offline":
        parsed.offline = true;
        break;
      case "--port": {
        const p = Number(next());
        if (!Number.isInteger(p) || p < 0 || p > 65535) {
          throw new Error("Invalid --port value (must be 0-65535).");
        }
        parsed.port = p;
        break;
      }
      case "--no-open":
        parsed.openBrowser = false;
        break;
      case "--llm":
        parsed.llm = true;
        break;
      case "--verbose":
      case "-v":
        parsed.verbose = true;
        break;
      case "--no-color":
        parsed.noColor = true;
        break;
      default:
        if (arg.startsWith("-")) {
          throw new Error(`Unknown option: ${arg}. Run \`agent-xray --help\` for usage.`);
        }
        parsed.positional.push(arg);
    }
  }

  return parsed;
}

function writeBadgeFile(filePath: string, report: ScanReport): void {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const content = resolved.toLowerCase().endsWith(".json")
    ? formatShieldsJson(report)
    : formatSvgBadge(report);
  fs.writeFileSync(resolved, content, "utf8");
}

function emitReport(report: ScanReport, cli: ParsedCli): void {
  let output: string;
  switch (cli.format) {
    case "json":
      output = JSON.stringify(report, null, 2);
      break;
    case "sarif":
      output = formatSarifReport(report);
      break;
    case "markdown":
      output = formatMarkdownReport(report);
      break;
    default:
      output = formatTerminalReport(report, {
        color: cli.noColor ? false : undefined,
        verbose: cli.verbose,
      });
  }

  if (cli.outFile) {
    const resolved = path.resolve(cli.outFile);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, output, "utf8");
    console.error(`Report written to ${resolved}`);
  } else {
    console.log(output);
  }

  if (cli.htmlOut) {
    const resolved = path.resolve(cli.htmlOut);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, formatHtmlReport(report), "utf8");
    console.error(`Interactive HTML dashboard written to ${resolved}`);
  }

  if (cli.badgeOut) {
    writeBadgeFile(cli.badgeOut, report);
    console.error(`Trust badge written to ${path.resolve(cli.badgeOut)}`);
  }
}

function shouldFail(report: ScanReport, failOn?: Severity): boolean {
  if (!failOn) return false;
  const threshold = SEVERITY_ORDER[failOn];
  return report.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold);
}

function tryOpenBrowser(url: string): void {
  try {
    if (process.platform === "win32") {
      execFile("cmd", ["/c", "start", "", url]);
    } else if (process.platform === "darwin") {
      execFile("open", [url]);
    } else {
      execFile("xdg-open", [url]);
    }
  } catch {
    // Non-fatal
  }
}

async function main(): Promise<void> {
  const cli = parseArgs(process.argv);

  if (cli.command === "help") {
    printHelp();
    return;
  }

  if (cli.command === "version") {
    console.log(TOOL_VERSION);
    return;
  }

  if (cli.command === "rules") {
    const rules = getAllRules();
    if (cli.format === "json") {
      console.log(JSON.stringify(rules, null, 2));
      return;
    }
    console.log(`\n⚡ agent-xray built-in rules (${rules.length} total)\n`);
    for (const r of rules) {
      console.log(
        `  ${r.id.padEnd(15)} ${r.severity.toUpperCase().padEnd(9)} ${r.category.padEnd(7)} ${r.title}`,
      );
      console.log(`                  ${r.owasp} · ${r.cwe}`);
    }
    console.log("");
    return;
  }

  if (cli.command === "lock") {
    const { lockPath, snapshot } = createLockfile({
      paths: cli.positional.length > 0 ? cli.positional : undefined,
      cwd: cli.cwd,
      includeGlobal: cli.includeGlobal,
      harnesses: cli.harnesses,
      outPath: cli.outFile ?? cli.lockFile,
    });
    if (cli.format === "json") {
      console.log(JSON.stringify({ lockPath, entries: snapshot.entries.length, createdAt: snapshot.createdAt }, null, 2));
    } else {
      console.log(
        `\n⚡ AGENT-XRAY LOCK — Baseline created (${snapshot.entries.length} artifacts hashed)\n   Saved to: ${lockPath}\n   Run \`agent-xray verify\` anytime to detect silent rug pulls or unauthorized edits.\n`,
      );
    }
    return;
  }

  if (cli.command === "verify") {
    const verifyReport = verifyLockfile({
      lockPath: cli.lockFile ?? getDefaultLockPath(),
      paths: cli.positional.length > 0 ? cli.positional : undefined,
      cwd: cli.cwd,
      includeGlobal: cli.includeGlobal,
      harnesses: cli.harnesses,
    });
    if (cli.format === "json") {
      console.log(JSON.stringify(verifyReport, null, 2));
    } else {
      console.log(formatVerifyReport(verifyReport, cli.noColor ? false : undefined));
    }
    if (verifyReport.rugPullSuspected) {
      process.exitCode = 1;
    }
    return;
  }

  const policy = loadUserPolicy(cli.configPath, cli.cwd);

  if (cli.command === "ui") {
    const handle = await startUiServer({
      port: cli.port,
      scanOptions: {
        paths: cli.positional.length > 0 ? cli.positional : undefined,
        cwd: cli.cwd,
        includeGlobal: cli.includeGlobal,
        harnesses: cli.harnesses,
        minSeverity: cli.minSeverity,
        ignoreRules: cli.ignoreRules,
        policy,
      },
    });
    console.log(`\n⚡ AGENT-XRAY Live Security Control Center running at ${handle.url}`);
    console.log(`   Bound strictly to 127.0.0.1 (local-only). Press Ctrl+C to stop.\n`);
    if (cli.openBrowser) tryOpenBrowser(handle.url);
    return;
  }

  if (cli.command === "fix") {
    const report = await scan({
      paths: cli.positional.length > 0 ? cli.positional : undefined,
      cwd: cli.cwd,
      includeGlobal: cli.includeGlobal,
      harnesses: cli.harnesses,
      ignoreRules: cli.ignoreRules,
      policy,
    });
    const summary = await applySafeFixes(report, {
      dryRun: !cli.apply,
      pinOnline: !cli.offline,
    });
    if (cli.format === "json") {
      console.log(JSON.stringify(summary, null, 2));
      return;
    }
    console.log(
      `\n⚡ AGENT-XRAY FIX ${summary.dryRun ? "(DRY RUN — pass --apply to write changes)" : "(APPLIED WITH .bak BACKUPS)"}`,
    );
    if (summary.actions.length === 0) {
      console.log("   ✓ No auto-fixable issues found (hidden Unicode, unpinned MCPs, or plaintext MCP secrets).\n");
      return;
    }
    for (const act of summary.actions) {
      console.log(`   ${act.applied ? "✓" : "•"} [${act.kind}] ${act.relativePath}`);
      console.log(`     ${act.description}`);
      if (act.backupPath) console.log(`     backup: ${act.backupPath}`);
      if (act.envExportHint) console.log(`     env:    ${act.envExportHint}`);
    }
    if (summary.dryRun) {
      console.log(`\n   Run again with --apply to safely remediate ${summary.actions.length} item(s).\n`);
    } else {
      console.log(`\n   Remediated ${summary.actions.length} item(s) across ${summary.filesModified} file(s).\n`);
    }
    return;
  }

  if (cli.command === "badge") {
    const target = cli.positional[0] ?? ".";
    const report = await checkTarget(target, {
      policy,
      ignoreRules: cli.ignoreRules,
      minSeverity: cli.minSeverity,
    });
    const outPath = cli.outFile ?? cli.badgeOut ?? "agent-xray-badge.svg";
    writeBadgeFile(outPath, report);
    console.log(
      `⚡ Badge generated: ${path.resolve(outPath)} (Grade ${report.summary.grade} · ${report.summary.score}/100)`,
    );
    return;
  }

  if (cli.command === "check") {
    const target = cli.positional[0];
    if (!target) {
      throw new Error("`agent-xray check` requires a target (GitHub URL, owner/repo, npm:<pkg>, URL, or local path).");
    }
    const report = await checkTarget(target, {
      policy,
      ignoreRules: cli.ignoreRules,
      minSeverity: cli.minSeverity,
      llm: cli.llm,
    });
    emitReport(report, cli);
    if (shouldFail(report, cli.failOn) || report.summary.verdict === "DO_NOT_INSTALL") {
      process.exitCode = 1;
    }
    return;
  }

  // Default: scan
  const report = await scan({
    paths: cli.positional.length > 0 ? cli.positional : undefined,
    cwd: cli.cwd,
    includeGlobal: cli.includeGlobal,
    harnesses: cli.harnesses,
    minSeverity: cli.minSeverity,
    ignoreRules: cli.ignoreRules,
    policy,
    llm: cli.llm,
    mode: "local",
  });
  emitReport(report, cli);
  if (shouldFail(report, cli.failOn)) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`agent-xray error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 2;
});
