import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseTaskConstraints } from "./task-constraints.js";
import { analyzeArtifact, correlateKillChains } from "./analyzers.js";
import { discoverArtifacts } from "./discovery.js";
import { runLlmDeepAudit } from "./llm.js";
import {
  HARNESS_LABELS,
  SEVERITY_ORDER,
  type ComponentReport,
  type DiscoveredArtifact,
  type Finding,
  type Grade,
  type HarnessId,
  type HarnessSummary,
  type ScanOptions,
  type ScanReport,
  type Severity,
  type ThreatCategory,
  type UserPolicyConfig,
  type Verdict,
} from "./types.js";

export const TOOL_VERSION = "1.2.0";

function emptySeverityCounts(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function emptyCategoryCounts(): Record<ThreatCategory, number> {
  return { STEGO: 0, INJECT: 0, EXFIL: 0, EXEC: 0, MCP: 0, SUPPLY: 0, SECRET: 0, TAINT: 0, CHAIN: 0 };
}

export function computeTrustScore(findings: Finding[]): { score: number; grade: Grade; verdict: Verdict } {
  const weights: Record<Severity, number> = {
    critical: 35,
    high: 16,
    medium: 6,
    low: 2,
    info: 0,
  };
  const confMult: Record<Finding["confidence"], number> = {
    high: 1,
    medium: 0.75,
    low: 0.4,
  };

  // Diminishing penalty per repeated ruleId so one noisy rule doesn't collapse an entire machine score unfairly
  const seenRuleCount = new Map<string, number>();
  let totalDeduction = 0;

  for (const f of findings) {
    const count = seenRuleCount.get(f.ruleId) ?? 0;
    seenRuleCount.set(f.ruleId, count + 1);
    const decay = count === 0 ? 1 : count === 1 ? 0.5 : count === 2 ? 0.25 : 0.1;
    totalDeduction += weights[f.severity] * confMult[f.confidence] * decay;
  }

  const score = Math.max(0, Math.min(100, Math.round(100 - totalDeduction)));
  const hasCritical = findings.some((f) => f.severity === "critical");

  let grade: Grade;
  let verdict: Verdict;
  if (score >= 90 && !hasCritical) {
    grade = "A";
    verdict = "SAFE";
  } else if (score >= 75 && !hasCritical) {
    grade = "B";
    verdict = "LOW_RISK";
  } else if (score >= 55) {
    grade = "C";
    verdict = "REVIEW";
  } else if (score >= 30) {
    grade = "D";
    verdict = "HIGH_RISK";
  } else {
    grade = "F";
    verdict = "DO_NOT_INSTALL";
  }

  // Hard floor: any confirmed critical finding caps grade at C and prevents SAFE
  if (hasCritical && (grade === "A" || grade === "B")) {
    grade = "C";
    verdict = "HIGH_RISK";
  }

  return { score, grade, verdict };
}

export function loadUserPolicy(configPath?: string, cwd?: string): UserPolicyConfig {
  const candidates = configPath
    ? [path.resolve(configPath)]
    : [
        path.join(cwd ?? process.cwd(), ".agent-xray.json"),
        path.join(os.homedir(), ".agent-xray", "config.json"),
      ];

  for (const p of candidates) {
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) {
        const raw = fs.readFileSync(p, "utf8");
        const parsed = JSON.parse(raw) as UserPolicyConfig;
        if (parsed && typeof parsed === "object") return parsed;
      }
    } catch {
      // Ignore malformed optional config
    }
  }
  return {};
}

function isIgnoredByPath(artifact: DiscoveredArtifact, ignorePaths?: string[]): boolean {
  if (!ignorePaths || ignorePaths.length === 0) return false;
  const norm = artifact.filePath.replace(/\\/g, "/").toLowerCase();
  const rel = artifact.relativePath.replace(/\\/g, "/").toLowerCase();
  return ignorePaths.some((pat) => {
    const p = pat.replace(/\\/g, "/").toLowerCase();
    return norm.includes(p) || rel.includes(p);
  });
}

export async function scan(options: ScanOptions = {}): Promise<ScanReport> {
  const started = Date.now();
  let taskPath: string | undefined;
  if (options.taskFile !== undefined) {
    taskPath = fs.realpathSync(path.resolve(options.cwd ?? process.cwd(), options.taskFile));
    const stat = fs.statSync(taskPath);
    if (!stat.isFile() || stat.size > 512 * 1024) throw new Error("--task-file requires a regular UTF-8 file up to 512 KiB.");
  }
  const task = taskPath ? parseTaskConstraints(new TextDecoder("utf-8", { fatal: true }).decode(fs.readFileSync(taskPath))) : undefined;
  const baseDir =
    options.paths && options.paths.length === 1 && fs.existsSync(options.paths[0]) && fs.statSync(options.paths[0]).isDirectory()
      ? options.paths[0]
      : options.cwd;
  // Pre-install targets are inputs under review. Only the caller selects policy.
  const targetPolicy = options.mode === "check" ? {} : loadUserPolicy(undefined, baseDir);
  const policy: UserPolicyConfig = {
    ignoreRules: [...(targetPolicy.ignoreRules ?? []), ...(options.policy?.ignoreRules ?? [])],
    ignorePaths: [...(targetPolicy.ignorePaths ?? []), ...(options.policy?.ignorePaths ?? [])],
    allowDomains: [...(targetPolicy.allowDomains ?? []), ...(options.policy?.allowDomains ?? [])],
    allowUnpinnedPackages: [
      ...(targetPolicy.allowUnpinnedPackages ?? []),
      ...(options.policy?.allowUnpinnedPackages ?? []),
    ],
    customRules: [...(targetPolicy.customRules ?? []), ...(options.policy?.customRules ?? [])],
  };
  const ignoredRules = new Set<string>([
    ...(policy.ignoreRules ?? []),
    ...(options.ignoreRules ?? []),
  ]);

  options.onProgress?.({ phase: "discovering" });
  const discovery = discoverArtifacts({
    paths: options.paths,
    cwd: options.cwd,
    includeGlobal: options.includeGlobal,
    harnesses: options.harnesses,
  });

  const activeArtifacts = discovery.artifacts.filter((a) =>
    !isIgnoredByPath(a, policy.ignorePaths) && (!taskPath || fs.realpathSync(a.filePath) !== taskPath));
  if (options.mode === "check" && !activeArtifacts.length) {
    throw new Error("No scannable files in this target under the selected policy.");
  }

  // Group artifacts by harness for live progress reporting, then by (harness :: component)
  const harnessList = Array.from(discovery.harnessRoots.keys());
  const byHarnessArtifacts = new Map<HarnessId, DiscoveredArtifact[]>();
  for (const a of activeArtifacts) {
    const arr = byHarnessArtifacts.get(a.harness) ?? [];
    arr.push(a);
    byHarnessArtifacts.set(a.harness, arr);
  }

  const componentMap = new Map<
    string,
    {
      harness: HarnessId;
      name: string;
      rootPath: string;
      artifacts: DiscoveredArtifact[];
      findings: Finding[];
    }
  >();

  let completedHarnesses = 0;
  for (const h of harnessList) {
    const hArtifacts = byHarnessArtifacts.get(h) ?? [];
    for (const artifact of hArtifacts) {
      const compKey = `${artifact.harness}::${artifact.component}`;
      let entry = componentMap.get(compKey);
      if (!entry) {
        entry = {
          harness: artifact.harness,
          name: artifact.component,
          rootPath: path.dirname(artifact.filePath),
          artifacts: [],
          findings: [],
        };
        componentMap.set(compKey, entry);
      }
      entry.artifacts.push(artifact);

      let content = "";
      try {
        content = fs.readFileSync(artifact.filePath, "utf8");
      } catch (error) {
        if (options.mode === "check") throw error;
        continue;
      }

      const fileFindings = analyzeArtifact(artifact, content, policy, task).filter(
        (f) => !ignoredRules.has(f.ruleId),
      );
      entry.findings.push(...fileFindings);
    }
    completedHarnesses++;
    options.onProgress?.({
      phase: "scanning-harness",
      harness: h,
      label: HARNESS_LABELS[h],
      filesScanned: hArtifacts.length,
      totalHarnesses: harnessList.length,
      completedHarnesses,
    });
    // Yield event loop briefly when streaming progress to SSE clients
    if (options.onProgress) {
      await new Promise((r) => setImmediate(r));
    }
  }

  options.onProgress?.({ phase: "correlating" });

  // Run cross-file kill-chain correlation per component
  for (const entry of componentMap.values()) {
    const chains = correlateKillChains(entry.findings).filter((f) => !ignoredRules.has(f.ruleId));
    entry.findings.push(...chains);
  }

  const minSevRank = options.minSeverity ? SEVERITY_ORDER[options.minSeverity] : 0;

  // Build ComponentReports
  const components: ComponentReport[] = [];
  const allFindings: Finding[] = [];

  for (const [id, entry] of componentMap.entries()) {
    const filtered = entry.findings
      .filter((f) => SEVERITY_ORDER[f.severity] >= minSevRank)
      .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.line - b.line);

    const counts = emptySeverityCounts();
    for (const f of filtered) counts[f.severity]++;

    const { score, grade, verdict } = computeTrustScore(entry.findings);
    components.push({
      id,
      name: entry.name,
      harness: entry.harness,
      rootPath: entry.rootPath,
      filesScanned: entry.artifacts.length,
      score,
      grade,
      verdict,
      counts,
      findings: filtered,
    });
    allFindings.push(...filtered);
  }

  components.sort((a, b) => a.score - b.score || b.findings.length - a.findings.length || a.name.localeCompare(b.name));
  allFindings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.component.localeCompare(b.component) ||
      a.line - b.line,
  );

  // Build HarnessSummaries
  const detected = Array.from(componentMap.values()).flatMap(entry => entry.findings);
  const harnessMap = new Map<HarnessId, HarnessSummary>();
  for (const [harness, rootPath] of discovery.harnessRoots.entries()) {
    const hComps = components.filter((c) => c.harness === harness);
    const hFindings = hComps.flatMap((c) => c.findings);
    const counts = emptySeverityCounts();
    for (const f of hFindings) counts[f.severity]++;
    const { score, grade } = computeTrustScore(detected.filter(f => f.harness === harness));
    harnessMap.set(harness, {
      harness,
      label: HARNESS_LABELS[harness],
      rootPath,
      filesScanned: hComps.reduce((s, c) => s + c.filesScanned, 0),
      componentsCount: hComps.length,
      score,
      grade,
      counts,
    });
  }

  const harnesses = Array.from(harnessMap.values()).sort(
    (a, b) => a.score - b.score || b.filesScanned - a.filesScanned,
  );

  const summaryCounts = emptySeverityCounts();
  const categoryCounts = emptyCategoryCounts();
  for (const f of allFindings) {
    summaryCounts[f.severity]++;
    categoryCounts[f.category]++;
  }

  const overall = computeTrustScore(detected);
  const highestSeverity = detected.reduce<Severity | undefined>((highest, f) =>
    !highest || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[highest] ? f.severity : highest, undefined);

  // Optional LLM semantic verification pass on top flagged files
  const llmNotes = options.llm ? await runLlmDeepAudit(allFindings) : undefined;

  return {
    version: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    hostname: options.mode === "check" ? undefined : os.hostname(),
    mode: options.mode ?? "local",
    targetLabel:
      options.targetLabel ??
      (options.paths && options.paths.length > 0 ? options.paths.join(", ") : "Local AI Agent Environment"),
    summary: {
      highestSeverity,
      score: overall.score,
      grade: overall.grade,
      verdict: overall.verdict,
      totalFiles: activeArtifacts.length,
      totalComponents: components.length,
      totalFindings: allFindings.length,
      harnessesDetected: harnesses.length,
      counts: summaryCounts,
      categoryCounts,
      durationMs: Date.now() - started,
    },
    harnesses,
    components,
    findings: allFindings,
    llmNotes,
  };
}
