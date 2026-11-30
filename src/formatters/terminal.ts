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

function severityTag(sev: Severity, a: ReturnType<typeof makeAnsi>): string {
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

function gradeBadge(grade: Grade, score: number, a: ReturnType<typeof makeAnsi>): string {
  const label = ` ${grade} · ${score}/100 `;
  if (grade === "A") return a.bgGreen(label);
  if (grade === "B") return a.bgCyan(label);
  if (grade === "C") return a.bgYellow(label);
  return a.bgRed(label);
}

function verdictText(verdict: Verdict, mode: "local" | "check", a: ReturnType<typeof makeAnsi>): string {
  switch (verdict) {
    case "SAFE":
      return a.green(a.bold(mode === "check" ? "SAFE TO INSTALL" : "HEALTHY"));
    case "LOW_RISK":
      return a.cyan(a.bold("LOW RISK"));
    case "REVIEW":
      return a.yellow(a.bold("REVIEW RECOMMENDED"));
    case "HIGH_RISK":
      return a.brightRed(a.bold("HIGH RISK — AUDIT REQUIRED"));
    case "DO_NOT_INSTALL":
      return a.bgRed(mode === "check" ? " DO NOT INSTALL " : " CRITICAL RISKS FOUND ");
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

function padRight(str: string, len: number): string {
  if (str.length >= len) return str.slice(0, Math.max(1, len - 2)) + "… ";
  return str + " ".repeat(len - str.length);
}

export function formatTerminalReport(
  report: ScanReport,
  options: { color?: boolean; maxFindings?: number; verbose?: boolean } = {},
): string {
  const useColor = options.color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const a = makeAnsi(Boolean(useColor));
  const lines: string[] = [];

  // Header
  lines.push("");
  lines.push(
    `${a.brightCyan(a.bold("⚡ AGENT-XRAY"))} ${a.dim(`v${report.version}`)}  ${a.gray("—")}  ${a.white(report.targetLabel)}`,
  );
  lines.push(a.gray("─".repeat(76)));

  // Trust Score Summary Box
  const s = report.summary;
  lines.push(
    `  Trust Score  ${gradeBadge(s.grade, s.score, a)}  ${scoreBar(s.score, a)}   ${verdictText(s.verdict, report.mode, a)}`,
  );
  lines.push(
    `  Scanned      ${a.bold(String(s.totalFiles))} files across ${a.bold(String(s.totalComponents))} components (${s.harnessesDetected} harness${s.harnessesDetected === 1 ? "" : "es"}) in ${a.dim(`${s.durationMs}ms`)}`,
  );
  lines.push(
    `  Findings     ${a.brightRed(`${s.counts.critical} critical`)}  ${a.red(`${s.counts.high} high`)}  ${a.yellow(`${s.counts.medium} medium`)}  ${a.cyan(`${s.counts.low} low`)}`,
  );

  // Harness Inventory Table (when scanning multiple harnesses)
  if (report.harnesses.length > 0) {
    lines.push("");
    lines.push(a.bold("  HARNESS INVENTORY"));
    lines.push(
      a.dim("  " + padRight("Harness", 32) + padRight("Files", 8) + padRight("Score", 12) + "Findings"),
    );
    for (const h of report.harnesses) {
      const fStr =
        h.counts.critical + h.counts.high + h.counts.medium + h.counts.low === 0
          ? a.green("✓ clean")
          : [
              h.counts.critical ? a.brightRed(`${h.counts.critical}C`) : "",
              h.counts.high ? a.red(`${h.counts.high}H`) : "",
              h.counts.medium ? a.yellow(`${h.counts.medium}M`) : "",
              h.counts.low ? a.cyan(`${h.counts.low}L`) : "",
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
      lines.push(
        `  ${padRight(h.label, 32)}${padRight(String(h.filesScanned), 8)}${coloredScore}${fStr}`,
      );
    }
  }

  // Findings Section
  if (report.findings.length === 0) {
    lines.push("");
    lines.push(`  ${a.green(a.bold("✓ No security risks detected."))} ${a.dim("Your scanned AI agent artifacts look clean.")}`);
  } else {
    // Highlight Kill Chains first if present
    const chains = report.findings.filter((f) => f.category === "CHAIN");
    if (chains.length > 0) {
      lines.push("");
      lines.push(`  ${a.bgMagenta(" KILL CHAINS DETECTED ")} ${a.dim(`(${chains.length} cross-file toxic combination${chains.length > 1 ? "s" : ""})`)}`);
      for (const c of chains) {
        lines.push(`  ${severityTag(c.severity, a)} ${a.bold(c.title)} ${a.dim(`[${c.ruleId}]`)} in ${a.cyan(c.component)}`);
        lines.push(`         ${a.brightRed("↳")} ${c.evidence}`);
        if (c.contextNote) lines.push(`         ${a.dim(c.contextNote)}`);
      }
    }

    const nonChains = report.findings.filter((f) => f.category !== "CHAIN");
    const limit = options.verbose ? nonChains.length : (options.maxFindings ?? 30);
    const displayed = nonChains.slice(0, limit);

    lines.push("");
    lines.push(
      `  ${a.bold("DETAILED FINDINGS")} ${a.dim(`(showing ${displayed.length} of ${nonChains.length})`)}`,
    );

    // Group displayed findings by component for clean reading
    const byComp = new Map<string, Finding[]>();
    for (const f of displayed) {
      const k = `${HARNESS_LABELS[f.harness]} › ${f.component}`;
      const list = byComp.get(k) ?? [];
      list.push(f);
      byComp.set(k, list);
    }

    for (const [compTitle, items] of byComp.entries()) {
      lines.push("");
      lines.push(`  ${a.bold(a.white("▸ " + compTitle))}`);
      for (const f of items) {
        lines.push(
          `    ${severityTag(f.severity, a)} ${a.bold(f.title)} ${a.dim(`[${f.ruleId} · ${f.owasp}]`)}`,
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
          lines.push(`           ${a.magenta("↳ X-RAY DECODED:")} ${a.brightRed(f.decodedPayload)}`);
        }
        if (f.contextNote) {
          lines.push(`           ${a.dim("note:")} ${a.dim(f.contextNote)}`);
        }
        if (options.verbose) {
          lines.push(`           ${a.green("fix:")}  ${a.dim(f.remediation)}`);
        }
      }
    }

    if (nonChains.length > displayed.length) {
      lines.push("");
      lines.push(
        `  ${a.dim(`… ${nonChains.length - displayed.length} more findings omitted. Use --verbose or --html report.html to inspect everything.`)}`,
      );
    }
  }

  // Optional LLM Semantic Notes
  if (report.llmNotes && report.llmNotes.length > 0) {
    lines.push("");
    lines.push(`  ${a.bold("LLM SEMANTIC SECOND OPINION")}`);
    for (const n of report.llmNotes) {
      const badge =
        n.riskAssessment === "malicious"
          ? a.bgRed(" MALICIOUS ")
          : n.riskAssessment === "benign"
            ? a.bgGreen(" BENIGN ")
            : a.bgYellow(" SUSPICIOUS ");
      lines.push(`    ${badge} ${a.bold(n.component)}: ${n.summary}`);
    }
  }

  // Footer tips
  lines.push("");
  lines.push(a.gray("─".repeat(76)));
  if (report.mode === "local") {
    lines.push(
      `  ${a.dim("Next:")} ${a.cyan("agent-xray --html report.html")} ${a.dim("(dashboard)")}  ·  ${a.cyan("agent-xray lock")} ${a.dim("(anti rug-pull baseline)")}`,
    );
  } else {
    lines.push(
      `  ${a.dim("Pre-install gate:")} ${a.dim("0 lines of code executed during inspection.")}`,
    );
  }
  lines.push("");

  return lines.join("\n");
}

export function formatVerifyReport(report: VerifyReport, color?: boolean): string {
  const useColor = color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const a = makeAnsi(Boolean(useColor));
  const lines: string[] = [];

  lines.push("");
  lines.push(`${a.brightCyan(a.bold("⚡ AGENT-XRAY VERIFY"))}  ${a.dim(`baseline: ${report.lockCreatedAt}`)}`);
  lines.push(a.gray("─".repeat(76)));

  const totalChanges = report.added.length + report.modified.length + report.removed.length;
  if (totalChanges === 0) {
    lines.push(`  ${a.green(a.bold("✓ INTEGRITY VERIFIED"))} — All ${report.unchangedCount} locked artifacts match SHA-256 baseline.`);
    lines.push("");
    return lines.join("\n");
  }

  if (report.rugPullSuspected) {
    lines.push(`  ${a.bgRed(" ⚠ POTENTIAL RUG PULL / HIGH-RISK DRIFT DETECTED ")}`);
  } else {
    lines.push(`  ${a.bgYellow(" DRIFT DETECTED ")} ${a.dim("(no critical/high threats in changed files)")}`);
  }
  lines.push(
    `  Unchanged: ${a.bold(String(report.unchangedCount))}  ·  Added: ${a.cyan(String(report.added.length))}  ·  Modified: ${a.yellow(String(report.modified.length))}  ·  Removed: ${a.gray(String(report.removed.length))}`,
  );

  for (const item of [...report.modified, ...report.added]) {
    const tag = item.status === "modified" ? a.yellow("[MODIFIED]") : a.cyan("[ADDED]   ");
    lines.push("");
    lines.push(`  ${tag} ${a.bold(item.component)} ${a.dim(`(${HARNESS_LABELS[item.harness]})`)} — ${item.relativePath}`);
    if (item.structuralDiff) {
      for (const sd of item.structuralDiff) {
        lines.push(`             ${a.brightRed("Δ")} ${sd}`);
      }
    }
    for (const f of item.newFindings.slice(0, 5)) {
      lines.push(`             ${severityTag(f.severity, a)} ${f.title} [${f.ruleId}] @ line ${f.line}`);
    }
  }

  if (report.removed.length > 0) {
    lines.push("");
    lines.push(`  ${a.dim(`Removed (${report.removed.length}):`)}`);
    for (const r of report.removed.slice(0, 10)) {
      lines.push(`    ${a.gray("-")} ${r.component} — ${r.relativePath}`);
    }
  }

  lines.push("");
  return lines.join("\n");
}
