import {
  getLocalizedFindingText,
  localizeHarness,
  localizeVerdict,
  type Locale,
} from "../i18n.js";
import {
  HARNESS_LABELS,
  type Finding,
  type Grade,
  type ScanReport,
  type Severity,
  type Verdict,
  type VerifyReport,
} from "../types.js";

function makeAnsi(enabled: boolean) {
  const wrap = (code: string) => (text: string) => (enabled ? `\x1b[${code}m${text}\x1b[0m` : text);
  return {
    bold: wrap("1"),
    dim: wrap("2"),
    cyan: wrap("36"),
    brightCyan: wrap("96"),
    green: wrap("32"),
    yellow: wrap("33"),
    red: wrap("31"),
    brightRed: wrap("91"),
    magenta: wrap("35"),
    gray: wrap("90"),
    white: wrap("97"),
    bgRed: wrap("41;97;1"),
    bgYellow: wrap("43;30;1"),
    bgGreen: wrap("42;30;1"),
    bgCyan: wrap("46;30;1"),
    bgMagenta: wrap("45;97;1"),
  };
}

function severityTag(sev: Severity, locale: Locale, a: ReturnType<typeof makeAnsi>): string {
  if (locale === "zh") {
    switch (sev) {
      case "critical":
        return a.bgRed(" 严重 ");
      case "high":
        return a.brightRed(a.bold(" 高危 "));
      case "medium":
        return a.yellow(a.bold(" 中危 "));
      case "low":
        return a.cyan(" 低危 ");
      case "info":
        return a.gray(" 提示 ");
    }
  }
  switch (sev) {
    case "critical":
      return a.bgRed(" CRIT ");
    case "high":
      return a.brightRed(a.bold(" HIGH "));
    case "medium":
      return a.yellow(a.bold(" MED  "));
    case "low":
      return a.cyan(" LOW  ");
    case "info":
      return a.gray(" INFO ");
  }
}

function gradeBadge(grade: Grade, score: number, locale: Locale, a: ReturnType<typeof makeAnsi>): string {
  const label = locale === "zh" ? ` ${grade} 级 · ${score}/100 ` : ` ${grade} · ${score}/100 `;
  if (grade === "A") return a.bgGreen(label);
  if (grade === "B") return a.bgCyan(label);
  if (grade === "C") return a.bgYellow(label);
  return a.bgRed(label);
}

function verdictText(verdict: Verdict, mode: "local" | "check", locale: Locale, a: ReturnType<typeof makeAnsi>): string {
  const txt = localizeVerdict(verdict, mode, locale);
  switch (verdict) {
    case "SAFE":
      return a.green(a.bold(txt));
    case "LOW_RISK":
      return a.cyan(a.bold(txt));
    case "REVIEW":
      return a.yellow(a.bold(txt));
    case "HIGH_RISK":
      return a.brightRed(a.bold(txt));
    case "DO_NOT_INSTALL":
      return a.bgRed(` ${txt} `);
  }
}

function scoreBar(score: number, a: ReturnType<typeof makeAnsi>): string {
  const width = 24;
  const filled = Math.round((score / 100) * width);
  const empty = Math.max(0, width - filled);
  const bar = "█".repeat(filled) + "░".repeat(empty);
  if (score >= 90) return a.green(bar);
  if (score >= 75) return a.cyan(bar);
  if (score >= 55) return a.yellow(bar);
  return a.brightRed(bar);
}

/** Calculates display column width accounting for full-width CJK characters. */
function displayWidth(str: string): number {
  let w = 0;
  for (const ch of str) {
    const cp = ch.codePointAt(0) ?? 0;
    w +=
      (cp >= 0x1100 && cp <= 0x115f) ||
      (cp >= 0x2e80 && cp <= 0xa4cf) ||
      (cp >= 0xac00 && cp <= 0xd7a3) ||
      (cp >= 0xf900 && cp <= 0xfaff) ||
      (cp >= 0xfe10 && cp <= 0xfe6f) ||
      (cp >= 0xff00 && cp <= 0xff60)
        ? 2
        : 1;
  }
  return w;
}

function padRight(str: string, targetCols: number): string {
  const w = displayWidth(str);
  if (w >= targetCols) {
    let out = "";
    let cur = 0;
    for (const ch of str) {
      const cw = displayWidth(ch);
      if (cur + cw > targetCols - 2) break;
      out += ch;
      cur += cw;
    }
    return out + "…" + " ".repeat(Math.max(1, targetCols - cur - 1));
  }
  return str + " ".repeat(targetCols - w);
}

export function formatTerminalReport(
  report: ScanReport,
  options: { color?: boolean; maxFindings?: number; verbose?: boolean; locale?: Locale } = {},
): string {
  const useColor = options.color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const locale: Locale = options.locale ?? "en";
  const zh = locale === "zh";
  const a = makeAnsi(Boolean(useColor));
  const lines: string[] = [];

  const targetDisplay =
    zh && report.targetLabel === "Local AI Agent Environment" ? "本机 AI Agent 环境" : report.targetLabel;

  // Header
  lines.push("");
  lines.push(
    `${a.brightCyan(a.bold("⚡ AGENT-XRAY"))} ${a.dim(`v${report.version}`)}  ${a.gray("—")}  ${a.white(targetDisplay)}`,
  );
  lines.push(a.gray("─".repeat(76)));

  // Trust Score Summary
  const s = report.summary;
  if (zh) {
    lines.push(
      `  信任评分  ${gradeBadge(s.grade, s.score, locale, a)}  ${scoreBar(s.score, a)}   ${verdictText(s.verdict, report.mode, locale, a)}`,
    );
    lines.push(
      `  扫描范围  共扫描 ${a.bold(String(s.totalFiles))} 个文件 / ${a.bold(String(s.totalComponents))} 个组件（${s.harnessesDetected} 个 AI 工具），耗时 ${a.dim(`${s.durationMs}ms`)}`,
    );
    lines.push(
      `  风险统计  ${a.brightRed(`${s.counts.critical} 严重`)}  ${a.red(`${s.counts.high} 高危`)}  ${a.yellow(`${s.counts.medium} 中危`)}  ${a.cyan(`${s.counts.low} 低危`)}`,
    );
  } else {
    lines.push(
      `  Trust Score  ${gradeBadge(s.grade, s.score, locale, a)}  ${scoreBar(s.score, a)}   ${verdictText(s.verdict, report.mode, locale, a)}`,
    );
    lines.push(
      `  Scanned      ${a.bold(String(s.totalFiles))} files across ${a.bold(String(s.totalComponents))} components (${s.harnessesDetected} harness${s.harnessesDetected === 1 ? "" : "es"}) in ${a.dim(`${s.durationMs}ms`)}`,
    );
    lines.push(
      `  Findings     ${a.brightRed(`${s.counts.critical} critical`)}  ${a.red(`${s.counts.high} high`)}  ${a.yellow(`${s.counts.medium} medium`)}  ${a.cyan(`${s.counts.low} low`)}`,
    );
  }

  // Harness Inventory Table
  if (report.harnesses.length > 0) {
    lines.push("");
    lines.push(a.bold(zh ? "  已检测 AI 工具清单" : "  HARNESS INVENTORY"));
    lines.push(
      a.dim(
        "  " +
          padRight(zh ? "AI 工具 / 范围" : "Harness", 32) +
          padRight(zh ? "文件数" : "Files", 8) +
          padRight(zh ? "评分" : "Score", 12) +
          (zh ? "风险项" : "Findings"),
      ),
    );
    for (const h of report.harnesses) {
      const fStr =
        h.counts.critical + h.counts.high + h.counts.medium + h.counts.low === 0
          ? a.green(zh ? "✓ 安全" : "✓ clean")
          : [
              h.counts.critical ? a.brightRed(zh ? `${h.counts.critical}严重` : `${h.counts.critical}C`) : "",
              h.counts.high ? a.red(zh ? `${h.counts.high}高` : `${h.counts.high}H`) : "",
              h.counts.medium ? a.yellow(zh ? `${h.counts.medium}中` : `${h.counts.medium}M`) : "",
              h.counts.low ? a.cyan(zh ? `${h.counts.low}低` : `${h.counts.low}L`) : "",
            ]
              .filter(Boolean)
              .join(" ");
      const scoreLabel = `${h.grade} (${h.score})`;
      const coloredScore =
        h.grade === "A"
          ? a.green(padRight(scoreLabel, 12))
          : h.grade === "B"
            ? a.cyan(padRight(scoreLabel, 12))
            : h.grade === "C"
              ? a.yellow(padRight(scoreLabel, 12))
              : a.brightRed(padRight(scoreLabel, 12));
      const hLabel = localizeHarness(h.harness, h.label, locale);
      lines.push(`  ${padRight(hLabel, 32)}${padRight(String(h.filesScanned), 8)}${coloredScore}${fStr}`);
    }
  }

  // Findings Section
  if (report.findings.length === 0) {
    lines.push("");
    lines.push(
      zh
        ? `  ${a.green(a.bold("✓ 未发现安全风险。"))} ${a.dim("当前扫描的 AI Agent 组件状态安全。")}`
        : `  ${a.green(a.bold("✓ No security risks detected."))} ${a.dim("Your scanned AI agent artifacts look clean.")}`,
    );
  } else {
    const chains = report.findings.filter((f) => f.category === "CHAIN");
    if (chains.length > 0) {
      lines.push("");
      lines.push(
        zh
          ? `  ${a.bgMagenta(" 检测到跨文件攻击链（Kill Chain） ")} ${a.dim(`（共 ${chains.length} 条高危组合链）`)}`
          : `  ${a.bgMagenta(" KILL CHAINS DETECTED ")} ${a.dim(`(${chains.length} cross-file toxic combination${chains.length > 1 ? "s" : ""})`)}`,
      );
      for (const c of chains) {
        const locTxt = getLocalizedFindingText(c.ruleId, c, locale);
        lines.push(
          `  ${severityTag(c.severity, locale, a)} ${a.bold(locTxt.title)} ${a.dim(`[${c.ruleId}]`)} ${zh ? "位于" : "in"} ${a.cyan(c.component)}`,
        );
        lines.push(`         ${a.brightRed("↳")} ${c.evidence}`);
        if (zh) {
          lines.push(`         ${a.dim(locTxt.remediation)}`);
        } else if (c.contextNote) {
          lines.push(`         ${a.dim(c.contextNote)}`);
        }
      }
    }

    const nonChains = report.findings.filter((f) => f.category !== "CHAIN");
    const limit = options.verbose ? nonChains.length : (options.maxFindings ?? 30);
    const displayed = nonChains.slice(0, limit);

    lines.push("");
    lines.push(
      zh
        ? `  ${a.bold("详细风险项")} ${a.dim(`（显示 ${displayed.length} / ${nonChains.length} 条）`)}`
        : `  ${a.bold("DETAILED FINDINGS")} ${a.dim(`(showing ${displayed.length} of ${nonChains.length})`)}`,
    );

    const byComp = new Map<string, Finding[]>();
    for (const f of displayed) {
      const k = `${localizeHarness(f.harness, HARNESS_LABELS[f.harness], locale)} › ${f.component}`;
      const list = byComp.get(k) ?? [];
      list.push(f);
      byComp.set(k, list);
    }

    for (const [compTitle, items] of byComp.entries()) {
      lines.push("");
      lines.push(`  ${a.bold(a.white("▸ " + compTitle))}`);
      for (const f of items) {
        const locTxt = getLocalizedFindingText(f.ruleId, f, locale);
        lines.push(
          `    ${severityTag(f.severity, locale, a)} ${a.bold(locTxt.title)} ${a.dim(`[${f.ruleId} · ${locTxt.owasp}]`)}`,
        );
        lines.push(`           ${a.cyan(`${f.relativePath}:${f.line}`)}`);
        if (options.verbose && f.sourceContext && f.sourceContext.length > 0) {
          for (const ctx of f.sourceContext) {
            const ln = String(ctx.line).padStart(4, " ");
            const marker = ctx.highlight ? a.brightRed("▸") : " ";
            const text = ctx.highlight ? a.white(ctx.text) : a.dim(ctx.text);
            lines.push(`         ${marker} ${a.gray(`${ln} │`)} ${text}`);
          }
        } else {
          lines.push(`           ${a.gray("│")} ${f.evidence}`);
        }
        if (f.decodedPayload) {
          lines.push(
            `           ${a.magenta(zh ? "↳ X光解码原文:" : "↳ X-RAY DECODED:")} ${a.brightRed(f.decodedPayload)}`,
          );
        }
        if (f.contextNote && !zh) {
          lines.push(`           ${a.dim("note:")} ${a.dim(f.contextNote)}`);
        }
        if (options.verbose) {
          lines.push(`           ${a.green(zh ? "修复建议:" : "fix:")}  ${a.dim(locTxt.remediation)}`);
        }
      }
    }

    if (nonChains.length > displayed.length) {
      lines.push("");
      lines.push(
        zh
          ? `  ${a.dim(`… 还有 ${nonChains.length - displayed.length} 条风险未展开。可加 --verbose、--html report.html 或运行 agent-xray ui 查看全部。`)}`
          : `  ${a.dim(`… ${nonChains.length - displayed.length} more findings omitted. Use --verbose, --html report.html, or agent-xray ui to inspect everything.`)}`,
      );
    }
  }

  // Optional LLM Semantic Notes
  if (report.llmNotes && report.llmNotes.length > 0) {
    lines.push("");
    lines.push(`  ${a.bold(zh ? "LLM 语义二次复核" : "LLM SEMANTIC SECOND OPINION")}`);
    for (const n of report.llmNotes) {
      const badge =
        n.riskAssessment === "malicious"
          ? a.bgRed(zh ? " 恶意 " : " MALICIOUS ")
          : n.riskAssessment === "benign"
            ? a.bgGreen(zh ? " 安全 " : " BENIGN ")
            : a.bgYellow(zh ? " 可疑 " : " SUSPICIOUS ");
      lines.push(`    ${badge} ${a.bold(n.component)}: ${n.summary}`);
    }
  }

  // Footer tips
  lines.push("");
  lines.push(a.gray("─".repeat(76)));
  if (report.mode === "local") {
    lines.push(
      zh
        ? `  ${a.dim("下一步:")} ${a.cyan("agent-xray ui")} ${a.dim("（实时 Web 控制中心）")}  ·  ${a.cyan("agent-xray lock")} ${a.dim("（防 Rug-Pull 锁基线）")}`
        : `  ${a.dim("Next:")} ${a.cyan("agent-xray ui")} ${a.dim("(live dashboard)")}  ·  ${a.cyan("agent-xray lock")} ${a.dim("(anti rug-pull baseline)")}`,
    );
  } else {
    lines.push(
      zh
        ? `  ${a.dim("安装前零执行闸门:")} ${a.dim("审查全程未执行目标仓库中任何一行代码或脚本。")}`
        : `  ${a.dim("Pre-install gate:")} ${a.dim("0 lines of code executed during inspection.")}`,
    );
  }
  lines.push("");

  return lines.join("\n");
}

export function formatVerifyReport(report: VerifyReport, options: { color?: boolean; locale?: Locale } | boolean = {}): string {
  const opts = typeof options === "boolean" ? { color: options } : options;
  const useColor = opts.color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const locale: Locale = opts.locale ?? "en";
  const zh = locale === "zh";
  const a = makeAnsi(Boolean(useColor));
  const lines: string[] = [];

  lines.push("");
  lines.push(
    `${a.brightCyan(a.bold(zh ? "⚡ AGENT-XRAY 完整性校验" : "⚡ AGENT-XRAY VERIFY"))}  ${a.dim(`${zh ? "基线时间" : "baseline"}: ${report.lockCreatedAt}`)}`,
  );
  lines.push(a.gray("─".repeat(76)));

  const totalChanges = report.added.length + report.modified.length + report.removed.length;
  if (totalChanges === 0) {
    lines.push(
      zh
        ? `  ${a.green(a.bold("✓ 完整性校验通过"))} — 全部 ${report.unchangedCount} 个已锁定文件的 SHA-256 哈希均与基线完全一致。`
        : `  ${a.green(a.bold("✓ INTEGRITY VERIFIED"))} — All ${report.unchangedCount} locked artifacts match SHA-256 baseline.`,
    );
    lines.push("");
    return lines.join("\n");
  }

  if (report.rugPullSuspected) {
    lines.push(
      `  ${a.bgRed(zh ? " ⚠ 疑似静默投毒 / 高危配置变更（Rug Pull 告警） " : " ⚠ POTENTIAL RUG PULL / HIGH-RISK DRIFT DETECTED ")}`,
    );
  } else {
    lines.push(
      zh
        ? `  ${a.bgYellow(" 检测到文件变更 ")} ${a.dim("（变更文件中未发现严重/高危风险）")}`
        : `  ${a.bgYellow(" DRIFT DETECTED ")} ${a.dim("(no critical/high threats in changed files)")}`,
    );
  }
  lines.push(
    zh
      ? `  未变更: ${a.bold(String(report.unchangedCount))}  ·  新增: ${a.cyan(String(report.added.length))}  ·  修改: ${a.yellow(String(report.modified.length))}  ·  删除: ${a.gray(String(report.removed.length))}`
      : `  Unchanged: ${a.bold(String(report.unchangedCount))}  ·  Added: ${a.cyan(String(report.added.length))}  ·  Modified: ${a.yellow(String(report.modified.length))}  ·  Removed: ${a.gray(String(report.removed.length))}`,
  );

  for (const item of [...report.modified, ...report.added]) {
    const tag =
      item.status === "modified"
        ? a.yellow(zh ? "[已修改]" : "[MODIFIED]")
        : a.cyan(zh ? "[新增]  " : "[ADDED]   ");
    lines.push("");
    lines.push(
      `  ${tag} ${a.bold(item.component)} ${a.dim(`(${localizeHarness(item.harness, HARNESS_LABELS[item.harness], locale)})`)} — ${item.relativePath}`,
    );
    if (item.structuralDiff) {
      for (const sd of item.structuralDiff) {
        lines.push(`             ${a.brightRed("Δ")} ${sd}`);
      }
    }
    for (const f of item.newFindings.slice(0, 5)) {
      const locTxt = getLocalizedFindingText(f.ruleId, f, locale);
      lines.push(
        `             ${severityTag(f.severity, locale, a)} ${locTxt.title} [${f.ruleId}] @ ${zh ? `第 ${f.line} 行` : `line ${f.line}`}`,
      );
    }
  }

  if (report.removed.length > 0) {
    lines.push("");
    lines.push(`  ${a.dim(zh ? `已删除 (${report.removed.length}):` : `Removed (${report.removed.length}):`)}`);
    for (const r of report.removed.slice(0, 10)) {
      lines.push(`    ${a.gray("-")} ${r.component} — ${r.relativePath}`);
    }
  }

  lines.push("");
  return lines.join("\n");
}
