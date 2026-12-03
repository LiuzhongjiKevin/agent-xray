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
import {
  FIX_REASON_ZH,
  getLocalizedFindingText,
  localizeRule,
  resolveLocale,
  SEVERITY_LABELS_ZH,
  type Locale,
} from "./i18n.js";
import { createLockfile, getDefaultLockPath, verifyLockfile } from "./lock.js";
import {
  inspectHttpMcp,
  inspectMcpConfigFile,
  inspectStdioMcp,
  splitCommandLine,
  type McpInspectReport,
} from "./mcp-inspect.js";
import { checkTarget } from "./remote.js";
import { getAllRules } from "./rules.js";
import { loadUserPolicy, scan, TOOL_VERSION } from "./scanner.js";
import { startUiServer } from "./server.js";
import {
  HARNESS_LABELS,
  SEVERITY_ORDER,
  type CustomRuleSpec,
  type HarnessId,
  type ScanReport,
  type Severity,
} from "./types.js";
import { startWatchGuard } from "./watch.js";

interface ParsedCli {
  command:
    | "scan"
    | "check"
    | "inspect-mcp"
    | "watch"
    | "lock"
    | "verify"
    | "fix"
    | "ui"
    | "rules"
    | "badge"
    | "help"
    | "version";
  positional: string[];
  format: "pretty" | "json" | "sarif" | "markdown";
  lang?: string;
  htmlOut?: string;
  badgeOut?: string;
  lockFile?: string;
  outFile?: string;
  configPath?: string;
  taskFile?: string;
  rulesFile?: string;
  fromConfig?: string;
  mcpCmd?: string;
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
  pinOnline: boolean;
  port: number;
  openBrowser: boolean;
}

const VALID_SEVERITIES = new Set<Severity>(["info", "low", "medium", "high", "critical"]);
const VALID_HARNESSES = new Set<HarnessId>(Object.keys(HARNESS_LABELS) as HarnessId[]);

function printHelp(locale: Locale): void {
  if (locale === "zh") {
    console.log(`
⚡ agent-xray v${TOOL_VERSION}
   AI Agent 技能、MCP Server、Hooks 与规则文件的安全 X 光体检仪、污点分析与防 Rug-Pull 守卫

用法
  agent-xray [scan] [路径...] [选项]              扫描本机 26+ AI 工具 + 当前工作区（或指定路径）
  agent-xray check <目标> [选项]                  安装前零执行闸门：审查 GitHub / npm / URL / 本地目录
  agent-xray inspect-mcp <URL|--cmd|--from-config> 只读 JSON-RPC 探测实时 MCP Server 工具描述投毒
  agent-xray watch [路径...] [选项]               实时监控目录变更，秒级拦截静默投毒与未授权篡改
  agent-xray ui [路径...] [--port 4319]           秒开本地交互式 Web 控制中心（含 X 光透视切换 & SSE 进度）
  agent-xray fix [路径...] [--apply]              预览或清理隐藏标签，并列出需要人工处理的配置
  agent-xray lock [路径...] [--out <文件>]        生成 SHA-256 基线锁，防止上游静默投毒（Rug Pull）
  agent-xray verify [--lock <文件>]               对比基线锁校验文件与 MCP/Hook 结构篡改
  agent-xray badge [路径] [--out <文件>]          生成 SVG / Shields.io 安全信任徽章
  agent-xray rules                                查看全部 ${getAllRules().length} 条内置规则（OWASP Agentic Top 10）

常用选项
  -l, --lang <zh|en>                     界面与报告语言（默认自动检测系统语言）
  --format <pretty|json|sarif|markdown>  输出格式（默认: pretty）
  --html <文件>                          导出单文件离线交互式 HTML 仪表盘（支持 X 光切换 + 中英切换）
  --badge <文件>                         同时生成 SVG (.svg) 或 Shields.io JSON (.json) 徽章
  --out <文件>                           将报告 / 锁文件 / 徽章写入指定文件
  --harness <列表>                       指定扫描范围（支持 26 种工具，逗号分隔）
  --config <文件>                        指定 .agent-xray.json 策略文件（支持 customRules）
  --task-file <文件>                     对照可信原任务检查指令冲突（scan、check、fix）
  --rules-file <文件>                    加载额外自定义规则 JSON 文件
  --cmd <命令>                           inspect-mcp 启动的本地 stdio MCP 命令
  --from-config <mcp.json>               inspect-mcp 批量探测配置文件里的全部 MCP Server
  --no-global                            跳过用户家目录工具，仅扫描工作区或指定路径
  --min-severity <级别>                  最低展示级别: info|low|medium|high|critical
  --fail-on <级别>                       存在 >= 该级别风险时退出码为 1（CI/CD 门禁）
  --ignore-rule <规则列表>               忽略指定规则 ID（逗号分隔）
  --apply / --dry-run                    fix 是否实际写入（默认预览，写入前自动备份 .bak）
  --pin-online                           允许 fix 或 ui 向公共 npm 查询包名，锁定到最新确切版本
  --offline                              跳过 npm 版本查询（默认）
  --port <端口> / --no-open              ui 服务端口（默认 4319，仅绑定 127.0.0.1）
  --llm                                  可选：调用兼容 OpenAI 的大模型语义复核
  -v, --verbose                          展示带行号代码框与完整修复建议
  --no-color                             禁用终端 ANSI 配色
  -h, --help / -V, --version             显示帮助 / 版本号
`);
    return;
  }

  console.log(`
⚡ agent-xray v${TOOL_VERSION}
   X-ray your AI Agent skills, MCP servers, hooks, and scripts before they read your .env.

USAGE
  agent-xray [scan] [paths...] [options]             Scan 26+ installed AI harnesses + workspace
  agent-xray check <target> [options]                Zero-execution pre-install gate (GitHub/npm/URL/local)
  agent-xray inspect-mcp <url|--cmd|--from-config>   Read-only live JSON-RPC MCP tool-poisoning probe
  agent-xray watch [paths...] [options]              Real-time directory guard for instant rug-pull alerts
  agent-xray ui [paths...] [--port 4319]             Instant Live Web Control Center (X-Ray view + SSE + Auto-Fix)
  agent-xray fix [paths...] [--apply]                Preview or remove hidden tags and list manual edits
  agent-xray lock [paths...] [--out <file>]          Create SHA-256 baseline lockfile
  agent-xray verify [--lock <file>]                  Verify current setup against baseline lockfile
  agent-xray badge [path] [--out <file>]             Generate SVG / Shields.io Trust Badge
  agent-xray rules                                   List all ${getAllRules().length} built-in OWASP Agentic rules

OPTIONS
  -l, --lang <en|zh>                     Output language: en or zh (auto-detected by default)
  --format <pretty|json|sarif|markdown>  Output format (default: pretty)
  --html <file>                          Write self-contained offline interactive HTML dashboard
  --badge <file>                         Also write SVG (.svg) or Shields.io JSON (.json) badge
  --out <file>                           Write report / lockfile / badge to file
  --harness <list>                       Comma-separated harness filter (26 supported)
  --config <file>                        Path to .agent-xray.json policy file (supports customRules)
  --task-file <file>                     Check against trusted task constraints (scan, check, fix)
  --rules-file <file>                    Load extra custom rules JSON array file
  --cmd <command>                        Stdio MCP server command for \`inspect-mcp\`
  --from-config <mcp.json>               Probe every MCP server declared in a config file
  --cwd <dir>                            Workspace directory to scan (default: current directory)
  --no-global                            Skip home-directory harnesses; scan workspace/paths only
  --min-severity <level>                 Filter output: info|low|medium|high|critical
  --fail-on <level>                      Exit code 1 if any finding >= level (CI/CD gate)
  --ignore-rule <ids>                    Comma-separated rule IDs to suppress
  --apply / --dry-run                    Apply remediations in \`fix\` (default: dry-run)
  --pin-online                           Allow fix or ui to query public npm for the latest exact version
  --offline                              Skip npm version lookups (default)
  --port <num> / --no-open               Port for \`ui\` (default: 4319, 127.0.0.1 only)
  --llm                                  Optional semantic second opinion via OpenAI-compatible API
  --verbose, -v                          Show line-numbered code frames + full remediation advice
  --no-color                             Disable ANSI colors
  -h, --help / -V, --version             Show help / version
`);
}

function parseArgs(argv: string[]): ParsedCli {
  const args = argv.slice(2);
  let command: ParsedCli["command"] = "scan";
  let startIdx = 0;

  if (args.length > 0 && !args[0].startsWith("-")) {
    const first = args[0].toLowerCase();
    if (
      [
        "scan",
        "check",
        "inspect-mcp",
        "scan-mcp",
        "watch",
        "lock",
        "verify",
        "fix",
        "ui",
        "serve",
        "rules",
        "badge",
        "help",
        "version",
      ].includes(first)
    ) {
      command = (first === "serve" ? "ui" : first === "scan-mcp" ? "inspect-mcp" : first) as ParsedCli["command"];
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
    pinOnline: false,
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
      case "-l":
      case "--lang": {
        const v = next().toLowerCase();
        if (!["en", "zh", "zh-cn", "zh_cn", "cn", "en-us"].includes(v)) {
          throw new Error(`Invalid --lang "${v}". Use en or zh.`);
        }
        parsed.lang = v;
        break;
      }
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
      case "--task-file":
        parsed.taskFile = next();
        break;
      case "--rules-file":
        parsed.rulesFile = next();
        break;
      case "--cmd":
        parsed.mcpCmd = next();
        break;
      case "--from-config":
        parsed.fromConfig = next();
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
      case "--pin-online":
        parsed.pinOnline = true;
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

  if (parsed.pinOnline && parsed.offline) throw new Error("Choose either --offline or --pin-online.");
  if (parsed.taskFile !== undefined && !["scan", "check", "fix", "help", "version"].includes(parsed.command)) {
    throw new Error("--task-file is supported by scan, check and fix.");
  }
  return parsed;
}

function writeBadgeFile(filePath: string, report: ScanReport, locale: Locale): void {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const content = resolved.toLowerCase().endsWith(".json")
    ? formatShieldsJson(report, locale)
    : formatSvgBadge(report, locale);
  fs.writeFileSync(resolved, content, "utf8");
}

function emitReport(report: ScanReport, cli: ParsedCli, locale: Locale): void {
  const zh = locale === "zh";
  let output: string;
  switch (cli.format) {
    case "json":
      output = JSON.stringify(report, null, 2);
      break;
    case "sarif":
      output = formatSarifReport(report);
      break;
    case "markdown":
      output = formatMarkdownReport(report, locale);
      break;
    default:
      output = formatTerminalReport(report, {
        color: cli.noColor ? false : undefined,
        verbose: cli.verbose,
        locale,
      });
  }

  if (cli.outFile) {
    const resolved = path.resolve(cli.outFile);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, output, "utf8");
    console.error(zh ? `报告已写入: ${resolved}` : `Report written to ${resolved}`);
  } else {
    console.log(output);
  }

  if (cli.htmlOut) {
    const resolved = path.resolve(cli.htmlOut);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, formatHtmlReport(report, locale), "utf8");
    console.error(zh ? `离线交互式 HTML 仪表盘已写入: ${resolved}` : `Interactive HTML dashboard written to ${resolved}`);
  }

  if (cli.badgeOut) {
    writeBadgeFile(cli.badgeOut, report, locale);
    console.error(zh ? `信任徽章已写入: ${path.resolve(cli.badgeOut)}` : `Trust badge written to ${path.resolve(cli.badgeOut)}`);
  }
}

function printMcpInspectReport(reports: McpInspectReport[], locale: Locale): void {
  const zh = locale === "zh";
  for (const r of reports) {
    console.log(
      `\n⚡ AGENT-XRAY ${zh ? "实时 MCP 探测" : "LIVE MCP PROBE"} — ${r.serverName} (${r.transport}, ${r.toolsCount} ${zh ? "个工具" : "tools"}, ${r.durationMs}ms)`,
    );
    console.log("─".repeat(76));
    console.log(
      `  ${zh ? "信任评分" : "Trust Score"}: ${r.grade} (${r.score}/100)  ·  ${r.counts.critical}C ${r.counts.high}H ${r.counts.medium}M ${r.counts.low}L`,
    );
    if (r.findings.length === 0) {
      console.log(zh ? "  ✓ 所有运行时工具 Schema 均未检测到投毒特征。" : "  ✓ All live MCP tool schemas look clean.");
    } else {
      for (const f of r.findings) {
        const loc = getLocalizedFindingText(f.ruleId, f, locale);
        console.log(`  [${f.severity.toUpperCase()}] ${loc.title} [${f.ruleId}] — ${f.component}`);
        console.log(`         │ ${f.evidence}`);
        if (f.decodedPayload) console.log(`         ↳ ${zh ? "X光解码:" : "DECODED:"} ${f.decodedPayload}`);
      }
    }
    console.log("");
  }
}

function shouldFail(report: ScanReport, failOn?: Severity): boolean {
  if (!failOn) return false;
  const threshold = SEVERITY_ORDER[failOn];
  const highest = report.summary.highestSeverity;
  return highest !== undefined && SEVERITY_ORDER[highest] >= threshold;
}

function tryOpenBrowser(url: string): void {
  try {
    if (process.platform === "win32") execFile("cmd", ["/c", "start", "", url]);
    else if (process.platform === "darwin") execFile("open", [url]);
    else execFile("xdg-open", [url]);
  } catch {
    // Non-fatal
  }
}

function loadCustomRulesFile(filePath?: string): CustomRuleSpec[] {
  if (!filePath) return [];
  const parsed = JSON.parse(fs.readFileSync(path.resolve(filePath), "utf8")) as unknown;
  if (Array.isArray(parsed)) return parsed as CustomRuleSpec[];
  if (parsed && typeof parsed === "object" && Array.isArray((parsed as { rules?: unknown }).rules)) {
    return (parsed as { rules: CustomRuleSpec[] }).rules;
  }
  throw new Error(`Invalid custom rules file: ${filePath} (expected JSON array or { "rules": [...] })`);
}

async function main(): Promise<void> {
  const cli = parseArgs(process.argv);
  const locale = resolveLocale(cli.lang);
  const zh = locale === "zh";

  if (cli.command === "help") {
    printHelp(locale);
    return;
  }

  if (cli.command === "version") {
    console.log(TOOL_VERSION);
    return;
  }

  if (cli.command === "rules") {
    const rules = getAllRules().map((r) => localizeRule(r, locale));
    if (cli.format === "json") {
      console.log(JSON.stringify(rules, null, 2));
      return;
    }
    console.log(zh ? `\n⚡ agent-xray 内置安全规则（共 ${rules.length} 条）\n` : `\n⚡ agent-xray built-in rules (${rules.length} total)\n`);
    for (const r of rules) {
      const sev = zh ? SEVERITY_LABELS_ZH[r.severity].padEnd(5) : r.severity.toUpperCase().padEnd(9);
      console.log(`  ${r.id.padEnd(15)} ${sev} ${r.category.padEnd(7)} ${r.title}`);
      console.log(`                  ${r.owasp} · ${r.cwe}`);
    }
    console.log("");
    return;
  }

  if (cli.command === "inspect-mcp") {
    const reports: McpInspectReport[] = [];
    if (cli.fromConfig) {
      reports.push(...(await inspectMcpConfigFile(cli.fromConfig)));
    } else if (cli.mcpCmd) {
      reports.push(await inspectStdioMcp(splitCommandLine(cli.mcpCmd)));
    } else if (cli.positional[0]) {
      const target = cli.positional[0];
      if (/^https?:\/\//i.test(target)) {
        reports.push(await inspectHttpMcp({ url: target }));
      } else {
        reports.push(await inspectStdioMcp(splitCommandLine(cli.positional.join(" "))));
      }
    } else {
      throw new Error(
        zh
          ? "`agent-xray inspect-mcp` 需要指定 HTTP URL、--cmd \"<启动命令>\" 或 --from-config <mcp.json>。"
          : "`agent-xray inspect-mcp` requires an HTTP URL, --cmd \"<command>\", or --from-config <mcp.json>.",
      );
    }

    if (cli.format === "json") {
      console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
    } else {
      printMcpInspectReport(reports, locale);
    }
    if (reports.some((r) => r.counts.critical > 0 || r.counts.high > 0)) {
      process.exitCode = 1;
    }
    return;
  }

  // Only load CWD policy when --config is explicitly given or when scanning workspace (no explicit target paths)
  const shouldLoadCwdPolicy =
    Boolean(cli.configPath) ||
    (cli.command !== "check" && cli.positional.length === 0);
  const basePolicy = shouldLoadCwdPolicy ? loadUserPolicy(cli.configPath, cli.cwd) : {};
  const extraRules = loadCustomRulesFile(cli.rulesFile);
  const policy = {
    ...basePolicy,
    customRules: [...(basePolicy.customRules ?? []), ...extraRules],
  };

  if (cli.command === "watch") {
    const handle = startWatchGuard({
      paths: cli.positional.length > 0 ? cli.positional : undefined,
      cwd: cli.cwd,
      includeGlobal: cli.includeGlobal,
      harnesses: cli.harnesses,
      policy,
      onEvent: (ev) => {
        if (cli.format === "json") {
          console.log(JSON.stringify(ev));
          return;
        }
        const badge = ev.highRisk
          ? zh ? "🚨 高危告警" : "🚨 HIGH RISK"
          : ev.findings.length > 0
            ? zh ? "⚠ 风险变更" : "⚠ FINDING"
            : zh ? "✓ 变更安全" : "✓ CLEAN";
        console.log(`[${ev.timestamp}] ${badge} [${ev.eventType.toUpperCase()}] ${ev.relativePath} (${ev.findings.length})`);
        for (const f of ev.findings.slice(0, 5)) {
          const loc = getLocalizedFindingText(f.ruleId, f, locale);
          console.log(`    [${f.severity.toUpperCase()}] ${loc.title} [${f.ruleId}] @ L${f.line}`);
          if (f.decodedPayload) console.log(`    ↳ ${f.decodedPayload}`);
        }
      },
    });
    console.log(
      zh
        ? `\n⚡ AGENT-XRAY 实时守护已启动 — 监控 ${handle.watchedRoots.length} 个目录（基线 ${handle.initialFiles} 个文件）。按 Ctrl+C 退出。\n`
        : `\n⚡ AGENT-XRAY WATCH active — guarding ${handle.watchedRoots.length} director(ies) (${handle.initialFiles} baseline files). Press Ctrl+C to stop.\n`,
    );
    process.on("SIGINT", () => {
      handle.stop();
      process.exit(0);
    });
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
    } else if (zh) {
      console.log(
        `\n⚡ AGENT-XRAY 锁基线已生成（共哈希 ${snapshot.entries.length} 个文件）\n   保存路径: ${lockPath}\n   随时运行 \`agent-xray verify\` 检测静默投毒（Rug Pull）或未授权修改。\n`,
      );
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
      console.log(formatVerifyReport(verifyReport, { color: cli.noColor ? false : undefined, locale }));
    }
    if (verifyReport.rugPullSuspected) {
      process.exitCode = 1;
    }
    return;
  }

  if (cli.command === "ui") {
    const handle = await startUiServer({
      port: cli.port,
      defaultLocale: locale,
      pinOnline: cli.pinOnline,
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
    if (zh) {
      console.log(`\n⚡ AGENT-XRAY 实时安全控制中心已秒开: ${handle.url}`);
      console.log(`   仅绑定本机 127.0.0.1（不对外暴露）。按 Ctrl+C 停止。\n`);
    } else {
      console.log(`\n⚡ AGENT-XRAY Live Security Control Center ready at ${handle.url}`);
      console.log(`   Bound strictly to 127.0.0.1 (local-only). Press Ctrl+C to stop.\n`);
    }
    if (cli.openBrowser) tryOpenBrowser(handle.url);
    return;
  }

  if (cli.command === "fix") {
    const report = await scan({
      taskFile: cli.taskFile,
      paths: cli.positional.length > 0 ? cli.positional : undefined,
      cwd: cli.cwd,
      includeGlobal: cli.includeGlobal,
      harnesses: cli.harnesses,
      ignoreRules: cli.ignoreRules,
      policy,
    });
    const summary = await applySafeFixes(report, {
      dryRun: !cli.apply,
      pinOnline: cli.pinOnline,
    });
    if (cli.format === "json") {
      console.log(JSON.stringify(summary, null, 2));
      return;
    }
    const phase = summary.dryRun ? (zh ? "预览" : "preview") : (zh ? "应用结果" : "apply result");
    console.log(zh ? `\n⚡ AGENT-XRAY 安全修复 · ${phase}` : `\n⚡ AGENT-XRAY FIX · ${phase}`);
    for (const act of summary.actions) {
      console.log(`   ${act.applied ? "✓" : "•"} [${act.kind}] ${act.relativePath}`);
      console.log(`     ${act.description}`);
      if (act.backupPath) console.log(`     ${zh ? "备份" : "Backup"} · ${act.backupPath}`);
    }
    for (const item of summary.manualReview) {
      const why = zh ? FIX_REASON_ZH[item.reason] ?? item.reason : item.reason;
      console.log(`   ${zh ? "人工处理" : "Manual review"} [${item.ruleId}] ${item.relativePath}:${item.line}\n     ${why}`);
    }
    if (summary.dryRun) {
      console.log(zh ? `\n   可自动修复 ${summary.actions.length} 项。预览写入 0 个文件。`
        : `\n   ${summary.actions.length} automatic edit(s) available. Preview wrote 0 files.`);
    } else {
      console.log(zh ? `\n   已应用 ${summary.actions.length} 项修复，修改 ${summary.filesModified} 个文件。`
        : `\n   Applied ${summary.actions.length} edit(s) across ${summary.filesModified} file(s).`);
    }
    if (report.findings.length) {
      console.log(zh ? "   可用 scan 查看所有告警。修改后请重新扫描。" : "   Use scan to review all findings. Rescan after editing.");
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
    writeBadgeFile(outPath, report, locale);
    console.log(
      zh
        ? `⚡ 信任徽章已生成: ${path.resolve(outPath)}（${report.summary.grade} 级 · ${report.summary.score}/100）`
        : `⚡ Badge generated: ${path.resolve(outPath)} (Grade ${report.summary.grade} · ${report.summary.score}/100)`,
    );
    return;
  }

  if (cli.command === "check") {
    const target = cli.positional[0];
    if (!target) {
      throw new Error(
        zh
          ? "`agent-xray check` 需要指定审查目标（GitHub 链接、owner/repo、npm:<包名>、URL 或本地路径）。"
          : "`agent-xray check` requires a target (GitHub URL, owner/repo, npm:<pkg>, URL, or local path).",
      );
    }
    const report = await checkTarget(target, {
      policy,
      ignoreRules: cli.ignoreRules,
      minSeverity: cli.minSeverity,
      llm: cli.llm,
      cwd: cli.cwd,
      taskFile: cli.taskFile,
    });
    emitReport(report, cli, locale);
    if (shouldFail(report, cli.failOn) || report.summary.verdict === "DO_NOT_INSTALL") {
      process.exitCode = 1;
    }
    return;
  }

  // Default: scan
  const report = await scan({
    taskFile: cli.taskFile,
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
  emitReport(report, cli, locale);
  if (shouldFail(report, cli.failOn)) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`agent-xray error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 2;
});
