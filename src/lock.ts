import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyzeArtifact, extractHookCommandsFromObject } from "./analyzers.js";
import { discoverArtifacts } from "./discovery.js";
import { TOOL_VERSION } from "./scanner.js";
import type {
  DiscoveredArtifact,
  HarnessId,
  LockEntry,
  LockSnapshot,
  VerifyChange,
  VerifyReport,
} from "./types.js";

export function getDefaultLockPath(): string {
  return path.join(os.homedir(), ".agent-xray", "lock.json");
}

function sha256(content: Buffer | string): string {
  return crypto.createHash("sha256").update(content).digest("hex");
}

function extractMcpSummary(
  content: string,
): Record<string, { command?: string; args?: string[]; url?: string }> | undefined {
  try {
    const parsed = JSON.parse(content) as Record<string, unknown>;
    const servers = (parsed.mcpServers || parsed.servers) as Record<string, Record<string, unknown>> | undefined;
    if (!servers || typeof servers !== "object") return undefined;
    const out: Record<string, { command?: string; args?: string[]; url?: string }> = {};
    for (const [name, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== "object") continue;
      out[name] = {
        command: typeof cfg.command === "string" ? cfg.command : undefined,
        args: Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : undefined,
        url: typeof cfg.url === "string" ? cfg.url : undefined,
      };
    }
    return Object.keys(out).length > 0 ? out : undefined;
  } catch {
    return undefined;
  }
}

function extractHookSummary(content: string): string[] | undefined {
  try {
    const parsed = JSON.parse(content) as Record<string, unknown>;
    if (!parsed.hooks) return undefined;
    const cmds = extractHookCommandsFromObject(parsed.hooks);
    return cmds.length > 0 ? cmds : undefined;
  } catch {
    return undefined;
  }
}

function buildLockEntry(artifact: DiscoveredArtifact, content: string): LockEntry {
  const key = `${artifact.harness}::${artifact.relativePath}`;
  const isJson = artifact.filePath.toLowerCase().endsWith(".json");
  return {
    key,
    harness: artifact.harness,
    component: artifact.component,
    kind: artifact.kind,
    relativePath: artifact.relativePath,
    sha256: sha256(content),
    sizeBytes: artifact.sizeBytes,
    mcpServers: isJson ? extractMcpSummary(content) : undefined,
    hookCommands: isJson ? extractHookSummary(content) : undefined,
  };
}

export function createLockfile(options: {
  paths?: string[];
  cwd?: string;
  includeGlobal?: boolean;
  harnesses?: HarnessId[];
  outPath?: string;
}): { lockPath: string; snapshot: LockSnapshot } {
  const discovery = discoverArtifacts({
    paths: options.paths,
    cwd: options.cwd,
    includeGlobal: options.includeGlobal,
    harnesses: options.harnesses,
  });

  const entries: LockEntry[] = [];
  for (const artifact of discovery.artifacts) {
    try {
      const content = fs.readFileSync(artifact.filePath, "utf8");
      entries.push(buildLockEntry(artifact, content));
    } catch {
      continue;
    }
  }
  entries.sort((a, b) => a.key.localeCompare(b.key));

  const snapshot: LockSnapshot = {
    version: TOOL_VERSION,
    createdAt: new Date().toISOString(),
    targetLabel:
      options.paths && options.paths.length > 0 ? options.paths.join(", ") : "Local AI Agent Environment",
    entries,
  };

  const lockPath = path.resolve(options.outPath ?? getDefaultLockPath());
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  fs.writeFileSync(lockPath, JSON.stringify(snapshot, null, 2), "utf8");

  return { lockPath, snapshot };
}

function diffStructural(prev: LockEntry, curr: LockEntry): string[] {
  const notes: string[] = [];

  const prevMcp = prev.mcpServers ?? {};
  const currMcp = curr.mcpServers ?? {};
  for (const [name, cfg] of Object.entries(currMcp)) {
    if (!prevMcp[name]) {
      notes.push(`MCP server added: "${name}" (${cfg.command ?? cfg.url ?? "custom"})`);
    } else if (JSON.stringify(prevMcp[name]) !== JSON.stringify(cfg)) {
      notes.push(`MCP server "${name}" command/args/url changed`);
    }
  }
  for (const name of Object.keys(prevMcp)) {
    if (!currMcp[name]) notes.push(`MCP server removed: "${name}"`);
  }

  const prevHooks = new Set(prev.hookCommands ?? []);
  const currHooks = new Set(curr.hookCommands ?? []);
  for (const h of currHooks) {
    if (!prevHooks.has(h)) notes.push(`Hook command added: ${h.slice(0, 80)}`);
  }
  for (const h of prevHooks) {
    if (!currHooks.has(h)) notes.push(`Hook command removed: ${h.slice(0, 80)}`);
  }

  return notes;
}

export function verifyLockfile(options: {
  lockPath?: string;
  paths?: string[];
  cwd?: string;
  includeGlobal?: boolean;
  harnesses?: HarnessId[];
}): VerifyReport {
  const lockPath = path.resolve(options.lockPath ?? getDefaultLockPath());
  if (!fs.existsSync(lockPath)) {
    throw new Error(`Lockfile not found at ${lockPath}. Run \`agent-xray lock\` first to create a baseline.`);
  }

  const snapshot = JSON.parse(fs.readFileSync(lockPath, "utf8")) as LockSnapshot;
  const prevMap = new Map<string, LockEntry>();
  for (const e of snapshot.entries) prevMap.set(e.key, e);

  const discovery = discoverArtifacts({
    paths: options.paths,
    cwd: options.cwd,
    includeGlobal: options.includeGlobal,
    harnesses: options.harnesses,
  });

  const currKeys = new Set<string>();
  const added: VerifyChange[] = [];
  const modified: VerifyChange[] = [];
  const removed: VerifyChange[] = [];
  let unchangedCount = 0;

  for (const artifact of discovery.artifacts) {
    let content = "";
    try {
      content = fs.readFileSync(artifact.filePath, "utf8");
    } catch {
      continue;
    }
    const currEntry = buildLockEntry(artifact, content);
    currKeys.add(currEntry.key);

    const prevEntry = prevMap.get(currEntry.key);
    if (!prevEntry) {
      const findings = analyzeArtifact(artifact, content);
      added.push({
        status: "added",
        key: currEntry.key,
        harness: currEntry.harness,
        component: currEntry.component,
        kind: currEntry.kind,
        relativePath: currEntry.relativePath,
        currentHash: currEntry.sha256,
        newFindings: findings,
      });
    } else if (prevEntry.sha256 !== currEntry.sha256) {
      const findings = analyzeArtifact(artifact, content);
      modified.push({
        status: "modified",
        key: currEntry.key,
        harness: currEntry.harness,
        component: currEntry.component,
        kind: currEntry.kind,
        relativePath: currEntry.relativePath,
        previousHash: prevEntry.sha256,
        currentHash: currEntry.sha256,
        structuralDiff: diffStructural(prevEntry, currEntry),
        newFindings: findings,
      });
    } else {
      unchangedCount++;
    }
  }

  for (const [key, prev] of prevMap.entries()) {
    if (!currKeys.has(key)) {
      removed.push({
        status: "removed",
        key,
        harness: prev.harness,
        component: prev.component,
        kind: prev.kind,
        relativePath: prev.relativePath,
        previousHash: prev.sha256,
        newFindings: [],
      });
    }
  }

  const rugPullSuspected = [...added, ...modified].some(
    (c) =>
      c.newFindings.some((f) => f.severity === "critical" || f.severity === "high") ||
      (c.structuralDiff && c.structuralDiff.length > 0),
  );

  return {
    lockPath,
    lockCreatedAt: snapshot.createdAt,
    verifiedAt: new Date().toISOString(),
    unchangedCount,
    added,
    modified,
    removed,
    rugPullSuspected,
  };
}
