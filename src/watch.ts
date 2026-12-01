import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { analyzeArtifact } from "./analyzers.js";
import { discoverArtifacts } from "./discovery.js";
import type { DiscoveredArtifact, Finding, HarnessId, UserPolicyConfig } from "./types.js";

export interface WatchEvent {
  timestamp: string;
  eventType: "added" | "modified" | "removed";
  harness: HarnessId;
  filePath: string;
  relativePath: string;
  findings: Finding[];
  highRisk: boolean;
}

export interface WatchHandle {
  watchedRoots: string[];
  initialFiles: number;
  stop: () => void;
}

function sha256(content: string): string {
  return crypto.createHash("sha256").update(content).digest("hex");
}

/**
 * Starts a zero-dependency real-time file guard (`agent-xray watch`) over discovered
 * AI harness directories or explicit paths. Debounces saves, verifies SHA-256 drift,
 * and immediately scans modified/new artifacts for threats.
 */
export function startWatchGuard(options: {
  paths?: string[];
  cwd?: string;
  includeGlobal?: boolean;
  harnesses?: HarnessId[];
  policy?: UserPolicyConfig;
  onEvent: (ev: WatchEvent) => void;
}): WatchHandle {
  const discovery = discoverArtifacts({
    paths: options.paths,
    cwd: options.cwd,
    includeGlobal: options.includeGlobal,
    harnesses: options.harnesses,
  });

  const baseline = new Map<string, { hash: string; harness: HarnessId; root: string }>();
  for (const a of discovery.artifacts) {
    try {
      const content = fs.readFileSync(a.filePath, "utf8");
      baseline.set(path.resolve(a.filePath), {
        hash: sha256(content),
        harness: a.harness,
        root: discovery.harnessRoots.get(a.harness) ?? path.dirname(a.filePath),
      });
    } catch {
      // Skip unreadable file
    }
  }

  const watchers: fs.FSWatcher[] = [];
  const pendingTimers = new Map<string, NodeJS.Timeout>();
  const watchedRoots: string[] = [];

  const handleFileChange = (harness: HarnessId, rootDir: string, fullPath: string) => {
    const resolved = path.resolve(fullPath);
    // Ignore backup files, git internals, node_modules
    if (
      resolved.endsWith(".agent-xray.bak") ||
      resolved.includes(`${path.sep}.git${path.sep}`) ||
      resolved.includes(`${path.sep}node_modules${path.sep}`)
    ) {
      return;
    }

    const prev = baseline.get(resolved);
    if (!fs.existsSync(resolved)) {
      if (prev) {
        baseline.delete(resolved);
        options.onEvent({
          timestamp: new Date().toISOString(),
          eventType: "removed",
          harness,
          filePath: resolved,
          relativePath: path.relative(rootDir, resolved).replace(/\\/g, "/"),
          findings: [],
          highRisk: false,
        });
      }
      return;
    }

    let st: fs.Stats;
    try {
      st = fs.statSync(resolved);
      if (!st.isFile() || st.size === 0 || st.size > 512 * 1024) return;
    } catch {
      return;
    }

    let content = "";
    try {
      content = fs.readFileSync(resolved, "utf8");
    } catch {
      return;
    }

    const hash = sha256(content);
    if (prev && prev.hash === hash) return; // No actual content change

    const eventType: "added" | "modified" = prev ? "modified" : "added";
    baseline.set(resolved, { hash, harness, root: rootDir });

    const relPath = path.relative(rootDir, resolved).replace(/\\/g, "/");
    const artifact: DiscoveredArtifact = {
      harness,
      component: path.basename(path.dirname(resolved)) || harness,
      kind: resolved.toLowerCase().endsWith(".json")
        ? "mcp-config"
        : resolved.toLowerCase().endsWith("skill.md")
          ? "skill"
          : /\.(?:js|ts|py|sh|ps1)$/i.test(resolved)
            ? "script"
            : "rule",
      filePath: resolved,
      relativePath: relPath,
      sizeBytes: st.size,
    };

    const findings = analyzeArtifact(artifact, content, options.policy);
    const highRisk = findings.some((f) => f.severity === "critical" || f.severity === "high");

    options.onEvent({
      timestamp: new Date().toISOString(),
      eventType,
      harness,
      filePath: resolved,
      relativePath: relPath,
      findings,
      highRisk,
    });
  };

  for (const [harness, rootDir] of discovery.harnessRoots.entries()) {
    if (!fs.existsSync(rootDir)) continue;
    watchedRoots.push(rootDir);
    try {
      const watcher = fs.watch(rootDir, { recursive: true }, (_ev, filename) => {
        if (!filename) return;
        const full = path.join(rootDir, filename.toString());
        const existing = pendingTimers.get(full);
        if (existing) clearTimeout(existing);
        pendingTimers.set(
          full,
          setTimeout(() => {
            pendingTimers.delete(full);
            handleFileChange(harness, rootDir, full);
          }, 180),
        );
      });
      watcher.on("error", () => {
        // Ignore transient OS watch errors
      });
      watchers.push(watcher);
    } catch {
      // Fallback gracefully on platforms/paths without recursive watch support
    }
  }

  return {
    watchedRoots,
    initialFiles: baseline.size,
    stop: () => {
      for (const t of pendingTimers.values()) clearTimeout(t);
      pendingTimers.clear();
      for (const w of watchers) {
        try {
          w.close();
        } catch {
          // Ignore
        }
      }
    },
  };
}
