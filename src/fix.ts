import fs from "node:fs";
import { randomUUID } from "node:crypto";
import { detectSteganography, redactSecrets, stripDangerousUnicode } from "./deobfuscate.js";
import type { Finding, ScanReport } from "./types.js";

export interface FixAction {
  filePath: string;
  relativePath: string;
  kind: "strip-unicode" | "pin-mcp-package" | "externalize-mcp-secret";
  description: string;
  applied: boolean;
  backupPath?: string;
  envExportHint?: string;
}

export interface FixSummary {
  dryRun: boolean;
  actions: FixAction[];
  manualReview: Array<Pick<Finding, "filePath" | "relativePath" | "ruleId" | "line"> & { reason: string }>;
  filesModified: number;
}

async function resolveLatestNpmVersion(pkg: string): Promise<string | undefined> {
  try {
    const resp = await fetch(`https://registry.npmjs.org/${encodeURIComponent(pkg)}/latest`, {
      signal: AbortSignal.timeout(8000),
      redirect: "error",
    });
    if (!resp.ok) return;
    const { version } = await resp.json() as { version?: unknown };
    const exact = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
    if (typeof version === "string" && version.length < 256 && exact.test(version)) return version;
  } catch {
    // An offline or invalid registry response cannot supply an exact version.
  }
  return undefined;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function protectedMarkdownLines(lines: string[]): Set<number> {
  const protectedLines = new Set<number>();
  const frontMatter = lines[0]?.trim() ?? "";
  let inFrontMatter = frontMatter === "---" || frontMatter === "+++";
  let fence = "";
  for (const [index, line] of lines.entries()) {
    const trimmed = line.trim();
    if (inFrontMatter) {
      protectedLines.add(index + 1);
      if (index > 0 && (trimmed === frontMatter || (frontMatter === "---" && trimmed === "..."))) inFrontMatter = false;
      continue;
    }
    const marker = trimmed.replace(/^(?:(?:>|[-+*]|\d+[.)])\s*)+/u, "").match(/^(`{3,}|~{3,})(.*)$/);
    if (fence || marker) {
      protectedLines.add(index + 1);
      if (!fence) fence = marker![1];
      else if (marker?.[1].startsWith(fence) && !marker[2].trim()) fence = "";
      continue;
    }
    if (/^(?: {4}|\t)/.test(line) || /[`<>]/.test(line)) protectedLines.add(index + 1);
  }
  return protectedLines;
}

interface PinTarget {
  pkg: string;
  end: number;
  server: string;
}

function findPinTargets(raw: string, findings: Finding[]): Map<Finding, PinTarget> {
  const targets = new Map<Finding, PinTarget>();
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    return targets;
  }
  if (!isObject(json)) return targets;
  // A unique JSON string token can be edited without reserializing numbers, escapes or whitespace.
  // Repeated values (including property names) require a more precise source location.
  const positions = new Map<string, number | null>();
  for (const match of raw.matchAll(/"(?:[^"\\]|\\.)*"/g)) {
    const value = JSON.parse(match[0]) as string;
    positions.set(value, positions.has(value) ? null : match.index! + match[0].length - 1);
  }
  const maps = [json.mcpServers, json.servers, isObject(json.mcp) ? json.mcp.servers : undefined];
  for (const servers of maps.filter(isObject)) {
    for (const [server, cfg] of Object.entries(servers)) {
      if (!isObject(cfg) || typeof cfg.command !== "string" || !/^npx(?:\.cmd)?$/i.test(cfg.command)) continue;
      const args = cfg.args;
      if (!Array.isArray(args) || !args.every((arg): arg is string => typeof arg === "string")) continue;
      if (cfg.cwd !== undefined || (isObject(cfg.env) && Object.keys(cfg.env).some((k) => /^npm_config_/i.test(k)))) continue;
      const pkg = args[0] === "-y" || args[0] === "--yes" ? args[1] : args[0];
      if (!pkg || pkg.length > 214 || !/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(pkg)) continue;
      const end = positions.get(pkg);
      if (end == null) continue;
      const evidence = `MCP "${server}": ${[cfg.command, ...args].join(" ")}`;
      // Only the reported command is authorized. Other servers can be policy exceptions.
      const finding = findings.find((f) => f.evidence === evidence);
      if (finding) targets.set(finding, { pkg, end, server });
    }
  }
  return targets;
}

function createBackup(filePath: string, original: Buffer): string {
  let backupPath = `${filePath}.agent-xray.bak`;
  for (;;) {
    let fd: number;
    try {
      fd = fs.openSync(backupPath, "wx", 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      backupPath = `${filePath}.agent-xray.${randomUUID()}.bak`;
      continue;
    }
    try {
      fs.writeFileSync(fd, original);
      fs.fsyncSync(fd);
      return backupPath;
    } finally {
      fs.closeSync(fd);
    }
  }
}

function sameFile(current: fs.BigIntStats | undefined, initial: fs.BigIntStats): boolean {
  return !!current && current.isFile() && current.nlink === 1n && current.dev === initial.dev &&
    current.ino === initial.ino && current.mode === initial.mode;
}

function replaceContents(fd: number, bytes: Buffer): void {
  let offset = 0;
  while (offset < bytes.length) {
    const count = fs.writeSync(fd, bytes, offset, bytes.length - offset, offset);
    if (count === 0) throw new Error("No progress writing the file");
    offset += count;
  }
  fs.ftruncateSync(fd, bytes.length);
  fs.fsyncSync(fd);
}

function writeWithBackup(file: string, initial: fs.BigIntStats, original: Buffer, content: string): string | undefined {
  const stat = () => fs.lstatSync(file, { bigint: true, throwIfNoEntry: false });
  if (!sameFile(stat(), initial)) return;
  // Keep the open file's identity, owner, ACLs and extended attributes.
  const fd = fs.openSync(file, "r+");
  try {
    if (!sameFile(fs.fstatSync(fd, { bigint: true }), initial) || !fs.readFileSync(fd).equals(original)) return;
    const backup = createBackup(file, original);
    if (!sameFile(stat(), initial) || !fs.readFileSync(file).equals(original)) return;
    try {
      replaceContents(fd, Buffer.from(content));
    } catch (error) {
      try {
        replaceContents(fd, original);
      } catch (rollbackError) {
        throw new AggregateError([error, rollbackError], `Restore the original file from ${backup}`);
      }
      throw error;
    }
    return backup;
  } finally {
    fs.closeSync(fd);
  }
}

/** Preview or apply narrowly scoped changes; surface host-dependent migrations for review. */
export async function applySafeFixes(
  report: ScanReport,
  options: { dryRun?: boolean; pinOnline?: boolean } = {},
): Promise<FixSummary> {
  const dryRun = options.dryRun !== false;
  const summary: FixSummary = { dryRun, actions: [], manualReview: [], filesModified: 0 };
  function review({ filePath, relativePath, line, ruleId }: Finding, reason: string) {
    summary.manualReview.push({ filePath, relativePath, line, ruleId, reason });
  }

  const byFile = new Map<string, Finding[]>();
  for (const finding of report.findings) {
    if (finding.ruleId === "AX-INJECT-006" || finding.ruleId === "AX-INJECT-007") {
      review(finding, "Check the instruction against the intended task before editing the passage.");
      continue;
    }
    if (finding.ruleId === "AX-MCP-002") {
      review(finding, "Provision the credential in the MCP host, configure its supported secret reference, verify access and rotate the old value.");
      continue;
    }
    if (finding.ruleId === "AX-STEGO-002") {
      review(finding, "Review text direction in context before removing bidirectional controls.");
      continue;
    }
    if (finding.ruleId !== "AX-MCP-001" && finding.ruleId !== "AX-STEGO-001") continue;
    const group = byFile.get(finding.filePath) ?? [];
    group.push(finding);
    byFile.set(finding.filePath, group);
  }

  for (const [file, findings] of byFile) {
    const initial = fs.lstatSync(file, { bigint: true, throwIfNoEntry: false });
    if (!initial?.isFile() || initial.nlink !== 1n) {
      for (const f of findings) review(f, "Rescan a regular file with a single link before editing.");
      continue;
    }
    const original = fs.readFileSync(file);
    const raw = original.toString("utf8");
    if (!Buffer.from(raw, "utf8").equals(original)) {
      for (const f of findings) review(f, "Review the file using its original text encoding.");
      continue;
    }
    const planned: Array<{ finding: Finding; kind: FixAction["kind"]; description: string }> = [];
    let content = raw;
    const tagFindings = findings.filter((f) => f.ruleId === "AX-STEGO-001");
    if (tagFindings.length) {
      const lines = raw.split("\n");
      const markdown = /\.(?:md|mdc)$/i.test(file);
      const protectedLines = markdown ? protectedMarkdownLines(lines) : undefined;
      for (const f of tagFindings) {
        if (!markdown || protectedLines?.has(f.line)) {
          review(f, "Review the meaning of Unicode in source code or configuration values before editing.");
          continue;
        }
        const line = lines[f.line - 1] ?? "";
        const hit = detectSteganography(line).find((h) => h.kind === "unicode-tags");
        if (!hit) continue;
        if (hit.column !== f.column || redactSecrets(hit.decoded ?? "").slice(0, 260) !== f.decodedPayload ||
            redactSecrets(hit.sample.trim()).slice(0, 220) !== f.evidence) {
          review(f, "The text has changed since the scan. Rescan before editing.");
          continue;
        }
        const { cleaned, removedCount } = stripDangerousUnicode(line, ["unicode-tags"]);
        if (!removedCount) continue;
        lines[f.line - 1] = cleaned;
        planned.push({ finding: f, kind: "strip-unicode", description: `Strip ${removedCount} hidden Unicode tag codepoint(s) on line ${f.line}` });
      }
      content = lines.join("\n");
    }
    const pinFindings = findings.filter((f) => f.ruleId === "AX-MCP-001");
    const pinEdits: Array<{ end: number; suffix: string }> = [];
    const targets = options.pinOnline && pinFindings.length && /\.json$/i.test(file)
      ? findPinTargets(content, pinFindings) : new Map<Finding, PinTarget>();
    for (const f of pinFindings) {
      const target = targets.get(f);
      if (!options.pinOnline) {
        review(f, "Public npm lookup is disabled. Verify the installed version before pinning.");
        continue;
      }
      if (!target) {
        review(f, "Check the package, its registry and installed version, then pin a compatible version.");
        continue;
      }
      const version = await resolveLatestNpmVersion(target.pkg);
      if (!version) {
        review(f, "The public npm registry did not return an exact version. Verify the package manually.");
        continue;
      }
      pinEdits.push({ end: target.end, suffix: `@${version}` });
      planned.push({ finding: f, kind: "pin-mcp-package", description: `Pin MCP "${target.server}": ${target.pkg} -> ${target.pkg}@${version}` });
    }
    for (const { end, suffix } of pinEdits.sort((a, b) => b.end - a.end)) {
      content = content.slice(0, end) + suffix + content.slice(end);
    }
    if (!planned.length) continue;
    let backupPath: string | undefined;
    if (!dryRun) {
      backupPath = writeWithBackup(file, initial, original, content);
      if (!backupPath) {
        for (const { finding } of planned) review(finding, "The file changed during remediation. Rescan before editing.");
        continue;
      }
      summary.filesModified++;
    }
    for (const { finding, kind, description } of planned) {
      summary.actions.push({ filePath: file, relativePath: finding.relativePath, kind, description, applied: !dryRun, backupPath });
    }
  }
  return summary;
}
