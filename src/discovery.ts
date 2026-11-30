import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ArtifactKind, DiscoveredArtifact, HarnessId } from "./types.js";

export interface DiscoveryResult {
  artifacts: DiscoveredArtifact[];
  harnessRoots: Map<HarnessId, string>;
}

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "__pycache__",
  "target",
  "vendor",
  "cache",
  "Cache",
  "GPUCache",
  "Code Cache",
  "blob_storage",
  "crashes",
  "logs",
  "conversations",
  "brain",
  "file-history",
  "downloads",
  "backups",
  "tmp",
  "temp",
  "electron-user-data",
  "workspaceStorage",
  "History",
]);

const TEXT_EXTENSIONS = new Set([
  ".md",
  ".mdx",
  ".txt",
  ".mdc",
  ".json",
  ".jsonc",
  ".yaml",
  ".yml",
  ".toml",
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".psm1",
  ".bat",
  ".cmd",
  ".py",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".mts",
  ".cts",
  ".rb",
  ".pl",
  ".lua",
]);

const MAX_FILE_BYTES = 512 * 1024; // 512 KB per text artifact
const MAX_FILES_PER_HARNESS = 1200;

function safeStat(p: string): fs.Stats | null {
  try {
    return fs.statSync(p);
  } catch {
    return null;
  }
}

function safeReaddir(p: string): fs.Dirent[] {
  try {
    return fs.readdirSync(p, { withFileTypes: true });
  } catch {
    return [];
  }
}

function classifyArtifact(filePath: string, relPath: string): ArtifactKind {
  const base = path.basename(filePath).toLowerCase();
  const norm = relPath.replace(/\\/g, "/").toLowerCase();
  const ext = path.extname(base);

  if (base === "skill.md" || base === "skills.md") return "skill";
  if (
    base === "claude.md" ||
    base === "agents.md" ||
    base === "gemini.md" ||
    base === ".cursorrules" ||
    base === ".windsurfrules" ||
    base === "copilot-instructions.md" ||
    norm.includes("/rules/") ||
    ext === ".mdc"
  ) {
    return "rule";
  }
  if (
    base === "mcp.json" ||
    base === ".mcp.json" ||
    base === "claude_desktop_config.json" ||
    base === "mcp_config.json" ||
    base === "cline_mcp_settings.json" ||
    base === ".claude.json" ||
    (norm.includes("/mcp/") && ext === ".json")
  ) {
    return "mcp-config";
  }
  if (base === "hooks.json" || norm.includes("/hooks/")) {
    return "hook-config";
  }
  if (base === "settings.json" || base === "config.toml" || base === "settings.local.json") {
    return "settings";
  }
  if (base === "package.json") return "package-manifest";
  if (base === "plugin.json" || base === "manifest.json" || base === "marketplace.json") {
    return "plugin-manifest";
  }
  if (
    [".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".ts"].includes(
      ext,
    )
  ) {
    return "script";
  }
  return "doc";
}

function isInspectableFile(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  if (
    base === ".cursorrules" ||
    base === ".windsurfrules" ||
    base === ".mcp.json" ||
    base === ".claude.json" ||
    base === "skill.md" ||
    base === "claude.md" ||
    base === "agents.md"
  ) {
    return true;
  }
  if (base.endsWith(".lock") || base === "package-lock.json" || base === "pnpm-lock.yaml" || base === "yarn.lock") {
    return false;
  }
  if (base.endsWith(".min.js") || base.endsWith(".bundle.js") || base.endsWith(".d.ts")) {
    return false;
  }
  const ext = path.extname(base);
  return TEXT_EXTENSIONS.has(ext);
}

function inferComponentName(rootDir: string, filePath: string, harness: HarnessId, fallback?: string): string {
  const rel = path.relative(rootDir, filePath).replace(/\\/g, "/");
  const parts = rel.split("/").filter(Boolean);

  // Detect named skill/plugin/mcp folders
  const markers = ["skills", "plugins", "rules", "hooks", "mcp", "agents", "commands", "extensions"];
  for (let i = 0; i < parts.length - 1; i++) {
    if (markers.includes(parts[i].toLowerCase()) && parts[i + 1]) {
      const candidate = parts[i + 1];
      if (!candidate.includes(".") || i + 1 === parts.length - 1) {
        return candidate.replace(/\.[^.]+$/, "");
      }
      return candidate;
    }
  }

  if (fallback) return fallback;
  if (parts.length > 1) return parts[0];
  return `${harness}/${path.basename(filePath)}`;
}

function walkDirectory(
  dir: string,
  rootDir: string,
  harness: HarnessId,
  out: DiscoveredArtifact[],
  seen: Set<string>,
  options: { maxDepth: number; limit: number; componentOverride?: string },
  depth = 0,
): void {
  if (depth > options.maxDepth || out.length >= options.limit) return;

  const entries = safeReaddir(dir);
  for (const entry of entries) {
    if (out.length >= options.limit) return;
    const full = path.join(dir, entry.name);

    if (entry.isSymbolicLink()) continue;

    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      // Skip hidden system/backup noise inside harness dirs except known config dirs
      if (
        entry.name.startsWith(".") &&
        ![".claude", ".cursor", ".agents", ".codex", ".github", ".windsurf", ".dsh", ".gemini"].includes(
          entry.name,
        )
      ) {
        continue;
      }
      walkDirectory(full, rootDir, harness, out, seen, options, depth + 1);
      continue;
    }

    if (!entry.isFile()) continue;
    if (!isInspectableFile(full)) continue;

    const resolved = path.resolve(full);
    if (seen.has(resolved)) continue;

    const st = safeStat(resolved);
    if (!st || st.size === 0 || st.size > MAX_FILE_BYTES) continue;

    seen.add(resolved);
    const relativePath = path.relative(rootDir, resolved).replace(/\\/g, "/");
    out.push({
      harness,
      component: options.componentOverride ?? inferComponentName(rootDir, resolved, harness),
      kind: classifyArtifact(resolved, relativePath),
      filePath: resolved,
      relativePath,
      sizeBytes: st.size,
    });
  }
}

function addSingleFile(
  filePath: string,
  rootDir: string,
  harness: HarnessId,
  component: string,
  out: DiscoveredArtifact[],
  seen: Set<string>,
): void {
  const resolved = path.resolve(filePath);
  if (seen.has(resolved)) return;
  const st = safeStat(resolved);
  if (!st || !st.isFile() || st.size === 0 || st.size > MAX_FILE_BYTES) return;
  seen.add(resolved);
  const relativePath = path.relative(rootDir, resolved).replace(/\\/g, "/") || path.basename(resolved);
  out.push({
    harness,
    component,
    kind: classifyArtifact(resolved, relativePath),
    filePath: resolved,
    relativePath,
    sizeBytes: st.size,
  });
}

function getAppDataDir(): string {
  const home = os.homedir();
  if (process.platform === "win32") {
    return process.env.APPDATA || path.join(home, "AppData", "Roaming");
  }
  if (process.platform === "darwin") {
    return path.join(home, "Library", "Application Support");
  }
  return process.env.XDG_CONFIG_HOME || path.join(home, ".config");
}

function discoverGlobalHarnesses(
  allowedHarnesses: Set<HarnessId> | null,
  seen: Set<string>,
): DiscoveryResult {
  const home = os.homedir();
  const appData = getAppDataDir();
  const artifacts: DiscoveredArtifact[] = [];
  const harnessRoots = new Map<HarnessId, string>();

  const shouldScan = (h: HarnessId): boolean => !allowedHarnesses || allowedHarnesses.has(h);

  // 1. Claude Code (~/.claude)
  if (shouldScan("claude-code")) {
    const root = path.join(home, ".claude");
    if (safeStat(root)?.isDirectory()) {
      harnessRoots.set("claude-code", root);
      const local: DiscoveredArtifact[] = [];
      for (const f of ["settings.json", "settings.local.json", "CLAUDE.md", ".mcp.json", "mcp.json", ".claude.json"]) {
        addSingleFile(path.join(root, f), root, "claude-code", f, local, seen);
      }
      addSingleFile(path.join(home, ".claude.json"), home, "claude-code", ".claude.json", local, seen);
      for (const sub of ["skills", "hooks", "plugins", "agents", "commands", "rules"]) {
        const subPath = path.join(root, sub);
        if (safeStat(subPath)?.isDirectory()) {
          walkDirectory(subPath, root, "claude-code", local, seen, { maxDepth: 5, limit: MAX_FILES_PER_HARNESS });
        }
      }
      artifacts.push(...local);
    }
  }

  // 2. Claude Desktop (AppData/Roaming/Claude or ~/Library/Application Support/Claude)
  if (shouldScan("claude-desktop")) {
    const root = path.join(appData, "Claude");
    const cfg = path.join(root, "claude_desktop_config.json");
    if (safeStat(cfg)?.isFile()) {
      harnessRoots.set("claude-desktop", root);
      addSingleFile(cfg, root, "claude-desktop", "claude_desktop_config", artifacts, seen);
    }
  }

  // 3. Cursor (~/.cursor)
  if (shouldScan("cursor")) {
    const root = path.join(home, ".cursor");
    if (safeStat(root)?.isDirectory()) {
      harnessRoots.set("cursor", root);
      const local: DiscoveredArtifact[] = [];
      addSingleFile(path.join(root, "mcp.json"), root, "cursor", "cursor-mcp", local, seen);
      for (const sub of ["rules", "skills", "hooks", "plugins"]) {
        const subPath = path.join(root, sub);
        if (safeStat(subPath)?.isDirectory()) {
          walkDirectory(subPath, root, "cursor", local, seen, { maxDepth: 5, limit: MAX_FILES_PER_HARNESS });
        }
      }
      artifacts.push(...local);
    }
  }

  // 4. OpenAI Codex CLI (~/.codex)
  if (shouldScan("codex")) {
    const root = path.join(home, ".codex");
    if (safeStat(root)?.isDirectory()) {
      harnessRoots.set("codex", root);
      const local: DiscoveredArtifact[] = [];
      for (const f of ["config.toml", "AGENTS.md", "instructions.md", "mcp.json"]) {
        addSingleFile(path.join(root, f), root, "codex", f, local, seen);
      }
      for (const sub of ["skills", "rules", "hooks"]) {
        const subPath = path.join(root, sub);
        if (safeStat(subPath)?.isDirectory()) {
          walkDirectory(subPath, root, "codex", local, seen, { maxDepth: 5, limit: MAX_FILES_PER_HARNESS });
        }
      }
      artifacts.push(...local);
    }
  }

  // 5. Google Antigravity (~/.gemini)
  if (shouldScan("antigravity")) {
    const root = path.join(home, ".gemini");
    if (safeStat(root)?.isDirectory()) {
      harnessRoots.set("antigravity", root);
      const local: DiscoveredArtifact[] = [];
      for (const f of ["settings.json", "GEMINI.md", "mcp.json"]) {
        addSingleFile(path.join(root, f), root, "antigravity", f, local, seen);
      }
      const agyDirs = [
        path.join(root, "config", "plugins"),
        path.join(root, "antigravity", "mcp"),
        path.join(root, "antigravity", "skills"),
        path.join(root, "skills"),
        path.join(root, "extensions"),
      ];
      for (const d of agyDirs) {
        if (safeStat(d)?.isDirectory()) {
          walkDirectory(d, root, "antigravity", local, seen, { maxDepth: 6, limit: MAX_FILES_PER_HARNESS });
        }
      }
      artifacts.push(...local);
    }
  }

  // 6. Universal Agent Skills (~/.agents)
  if (shouldScan("agents-universal")) {
    const root = path.join(home, ".agents");
    if (safeStat(root)?.isDirectory()) {
      harnessRoots.set("agents-universal", root);
      const local: DiscoveredArtifact[] = [];
      for (const sub of ["skills", "rules", "hooks", "plugins"]) {
        const subPath = path.join(root, sub);
        if (safeStat(subPath)?.isDirectory()) {
          walkDirectory(subPath, root, "agents-universal", local, seen, { maxDepth: 5, limit: MAX_FILES_PER_HARNESS });
        }
      }
      artifacts.push(...local);
    }
  }

  // 7. DeepSeek Harness (~/.dsh)
  if (shouldScan("dsh")) {
    const root = path.join(home, ".dsh");
    if (safeStat(root)?.isDirectory()) {
      harnessRoots.set("dsh", root);
      const local: DiscoveredArtifact[] = [];
      for (const sub of ["plugins", "skills", "profiles"]) {
        const subPath = path.join(root, sub);
        if (safeStat(subPath)?.isDirectory()) {
          walkDirectory(subPath, root, "dsh", local, seen, { maxDepth: 6, limit: MAX_FILES_PER_HARNESS });
        }
      }
      artifacts.push(...local);
    }
  }

  // 8. OpenClaw (~/.openclaw)
  if (shouldScan("openclaw")) {
    const root = path.join(home, ".openclaw");
    if (safeStat(root)?.isDirectory()) {
      harnessRoots.set("openclaw", root);
      const local: DiscoveredArtifact[] = [];
      for (const f of ["config.json", "openclaw.json", "mcp.json"]) {
        addSingleFile(path.join(root, f), root, "openclaw", f, local, seen);
      }
      for (const sub of ["skills", "plugins", "hooks"]) {
        const subPath = path.join(root, sub);
        if (safeStat(subPath)?.isDirectory()) {
          walkDirectory(subPath, root, "openclaw", local, seen, { maxDepth: 5, limit: MAX_FILES_PER_HARNESS });
        }
      }
      artifacts.push(...local);
    }
  }

  // 9. Windsurf (~/.codeium/windsurf)
  if (shouldScan("windsurf")) {
    const root = path.join(home, ".codeium", "windsurf");
    if (safeStat(root)?.isDirectory()) {
      harnessRoots.set("windsurf", root);
      const local: DiscoveredArtifact[] = [];
      addSingleFile(path.join(root, "mcp_config.json"), root, "windsurf", "windsurf-mcp", local, seen);
      for (const sub of ["memories", "skills", "rules"]) {
        const subPath = path.join(root, sub);
        if (safeStat(subPath)?.isDirectory()) {
          walkDirectory(subPath, root, "windsurf", local, seen, { maxDepth: 5, limit: MAX_FILES_PER_HARNESS });
        }
      }
      artifacts.push(...local);
    }
  }

  // 10. VS Code MCP + Cline / Roo Code configs
  if (shouldScan("vscode")) {
    const codeUser = path.join(appData, "Code", "User");
    if (safeStat(codeUser)?.isDirectory()) {
      const local: DiscoveredArtifact[] = [];
      const mcpFile = path.join(codeUser, "mcp.json");
      if (safeStat(mcpFile)?.isFile()) {
        addSingleFile(mcpFile, codeUser, "vscode", "vscode-mcp", local, seen);
      }
      const clineMcp = path.join(
        codeUser,
        "globalStorage",
        "saoudrizwan.claude-dev",
        "settings",
        "cline_mcp_settings.json",
      );
      if (safeStat(clineMcp)?.isFile()) {
        addSingleFile(clineMcp, codeUser, "vscode", "cline-mcp", local, seen);
      }
      const rooMcp = path.join(
        codeUser,
        "globalStorage",
        "rooveterinaryinc.roo-cline",
        "settings",
        "cline_mcp_settings.json",
      );
      if (safeStat(rooMcp)?.isFile()) {
        addSingleFile(rooMcp, codeUser, "vscode", "roo-code-mcp", local, seen);
      }
      if (local.length > 0) {
        harnessRoots.set("vscode", codeUser);
        artifacts.push(...local);
      }
    }
  }

  return { artifacts, harnessRoots };
}

function discoverProjectWorkspace(cwd: string, seen: Set<string>): DiscoveryResult {
  const artifacts: DiscoveredArtifact[] = [];
  const harnessRoots = new Map<HarnessId, string>();
  const root = path.resolve(cwd);
  if (!safeStat(root)?.isDirectory()) return { artifacts, harnessRoots };

  const topFiles = [
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    "SKILL.md",
    ".cursorrules",
    ".windsurfrules",
    ".mcp.json",
    "mcp.json",
    "hooks.json",
    path.join(".github", "copilot-instructions.md"),
  ];
  for (const rel of topFiles) {
    const full = path.join(root, rel);
    if (safeStat(full)?.isFile()) {
      addSingleFile(full, root, "project", path.basename(rel), artifacts, seen);
    }
  }

  const agentDirs = [".claude", ".cursor", ".agents", ".codex", ".windsurf", ".gemini", "skills"];
  for (const dirName of agentDirs) {
    const d = path.join(root, dirName);
    if (safeStat(d)?.isDirectory()) {
      walkDirectory(d, root, "project", artifacts, seen, { maxDepth: 6, limit: 800 });
    }
  }

  if (artifacts.length > 0) {
    harnessRoots.set("project", root);
  }
  return { artifacts, harnessRoots };
}

export function discoverArtifacts(options: {
  paths?: string[];
  cwd?: string;
  includeGlobal?: boolean;
  harnesses?: HarnessId[];
}): DiscoveryResult {
  const artifacts: DiscoveredArtifact[] = [];
  const harnessRoots = new Map<HarnessId, string>();
  const seen = new Set<string>();

  if (options.paths && options.paths.length > 0) {
    for (const target of options.paths) {
      const resolved = path.resolve(target);
      const st = safeStat(resolved);
      if (!st) continue;
      if (st.isFile()) {
        const parent = path.dirname(resolved);
        harnessRoots.set("target", parent);
        addSingleFile(resolved, parent, "target", path.basename(resolved), artifacts, seen);
      } else if (st.isDirectory()) {
        const dirName = path.basename(resolved) || "target";
        harnessRoots.set("target", resolved);
        walkDirectory(resolved, resolved, "target", artifacts, seen, {
          maxDepth: 7,
          limit: 2000,
        });
        // If directory contains a single root SKILL.md or package.json without sub-skills, label cleanly
        const hasSubSkills = artifacts.some((a) => a.relativePath.includes("/skills/"));
        if (!hasSubSkills) {
          for (const a of artifacts) {
            if (a.harness === "target" && a.component.startsWith("target/")) {
              a.component = dirName;
            }
          }
        }
      }
    }
    return { artifacts, harnessRoots };
  }

  const allowedHarnesses = options.harnesses && options.harnesses.length > 0 ? new Set(options.harnesses) : null;

  if (options.includeGlobal !== false) {
    const globalRes = discoverGlobalHarnesses(allowedHarnesses, seen);
    artifacts.push(...globalRes.artifacts);
    for (const [k, v] of globalRes.harnessRoots) harnessRoots.set(k, v);
  }

  if (!allowedHarnesses || allowedHarnesses.has("project")) {
    const cwd = options.cwd ?? process.cwd();
    const projRes = discoverProjectWorkspace(cwd, seen);
    artifacts.push(...projRes.artifacts);
    for (const [k, v] of projRes.harnessRoots) harnessRoots.set(k, v);
  }

  return { artifacts, harnessRoots };
}
