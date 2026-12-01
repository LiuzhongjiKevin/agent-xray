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

const MAX_FILE_BYTES = 512 * 1024;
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
    base === ".aider.conf.yml" ||
    base === "copilot-instructions.md" ||
    norm.includes("/rules/") ||
    norm.includes("/steering/") ||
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
    base === "opencode.json" ||
    (norm.includes("/mcp/") && (ext === ".json" || ext === ".yaml" || ext === ".yml"))
  ) {
    return "mcp-config";
  }
  if (base === "hooks.json" || norm.includes("/hooks/")) {
    return "hook-config";
  }
  if (
    base === "settings.json" ||
    base === "config.toml" ||
    base === "config.yaml" ||
    base === "config.yml" ||
    base === "config.json" ||
    base === "settings.local.json"
  ) {
    return "settings";
  }
  if (base === "package.json") return "package-manifest";
  if (base === "plugin.json" || base === "manifest.json" || base === "marketplace.json") {
    return "plugin-manifest";
  }
  if (
    [".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts"].includes(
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
    base === ".aider.conf.yml" ||
    base === "skill.md" ||
    base === "claude.md" ||
    base === "agents.md"
  ) {
    return true;
  }
  if (
    base.endsWith(".lock") ||
    base.endsWith(".bak") ||
    base === "package-lock.json" ||
    base === "pnpm-lock.yaml" ||
    base === "yarn.lock"
  ) {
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

  const markers = ["skills", "plugins", "rules", "hooks", "mcp", "agents", "commands", "extensions", "steering"];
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
      if (
        entry.name.startsWith(".") &&
        ![
          ".claude",
          ".cursor",
          ".agents",
          ".codex",
          ".github",
          ".windsurf",
          ".dsh",
          ".gemini",
          ".kiro",
          ".trae",
          ".opencode",
          ".continue",
          ".junie",
        ].includes(entry.name)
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

function getConfigRoot(): string {
  const home = os.homedir();
  if (process.platform === "win32") {
    return process.env.APPDATA || path.join(home, "AppData", "Roaming");
  }
  return process.env.XDG_CONFIG_HOME || path.join(home, ".config");
}

interface SimpleHarnessSpec {
  id: HarnessId;
  roots: string[];
  files: string[];
  subdirs: string[];
}

function discoverGlobalHarnesses(
  allowedHarnesses: Set<HarnessId> | null,
  seen: Set<string>,
): DiscoveryResult {
  const home = os.homedir();
  const appData = getAppDataDir();
  const xdgConfig = getConfigRoot();
  const artifacts: DiscoveredArtifact[] = [];
  const harnessRoots = new Map<HarnessId, string>();

  const shouldScan = (h: HarnessId): boolean => !allowedHarnesses || allowedHarnesses.has(h);

  const scanSimpleHarness = (spec: SimpleHarnessSpec): void => {
    if (!shouldScan(spec.id)) return;
    for (const root of spec.roots) {
      if (!safeStat(root)?.isDirectory()) continue;
      const local: DiscoveredArtifact[] = [];
      for (const f of spec.files) {
        addSingleFile(path.join(root, f), root, spec.id, f, local, seen);
      }
      for (const sub of spec.subdirs) {
        const subPath = path.join(root, sub);
        if (safeStat(subPath)?.isDirectory()) {
          walkDirectory(subPath, root, spec.id, local, seen, { maxDepth: 5, limit: MAX_FILES_PER_HARNESS });
        }
      }
      if (local.length > 0) {
        harnessRoots.set(spec.id, root);
        artifacts.push(...local);
        return;
      }
    }
  };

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

  // 2. Claude Desktop
  if (shouldScan("claude-desktop")) {
    const root = path.join(appData, "Claude");
    const cfg = path.join(root, "claude_desktop_config.json");
    if (safeStat(cfg)?.isFile()) {
      harnessRoots.set("claude-desktop", root);
      addSingleFile(cfg, root, "claude-desktop", "claude_desktop_config", artifacts, seen);
    }
  }

  // 3. Google Antigravity (~/.gemini)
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

  // 4. VS Code MCP + Cline + Roo Code + Kilo Code
  if (shouldScan("vscode")) {
    const codeUser = path.join(appData, "Code", "User");
    if (safeStat(codeUser)?.isDirectory()) {
      const local: DiscoveredArtifact[] = [];
      addSingleFile(path.join(codeUser, "mcp.json"), codeUser, "vscode", "vscode-mcp", local, seen);
      const extMcps: Array<[string, string]> = [
        ["saoudrizwan.claude-dev", "cline-mcp"],
        ["rooveterinaryinc.roo-cline", "roo-code-mcp"],
        ["kilocode.kilo-code", "kilo-code-mcp"],
      ];
      for (const [extId, label] of extMcps) {
        const p = path.join(codeUser, "globalStorage", extId, "settings", "cline_mcp_settings.json");
        addSingleFile(p, codeUser, "vscode", label, local, seen);
      }
      if (local.length > 0) {
        harnessRoots.set("vscode", codeUser);
        artifacts.push(...local);
      }
    }
  }

  // 5–24. Broad ecosystem of 20+ additional AI harnesses
  const specs: SimpleHarnessSpec[] = [
    {
      id: "cursor",
      roots: [path.join(home, ".cursor")],
      files: ["mcp.json", "cli-config.json"],
      subdirs: ["rules", "skills", "hooks", "plugins"],
    },
    {
      id: "codex",
      roots: [path.join(home, ".codex")],
      files: ["config.toml", "AGENTS.md", "instructions.md", "mcp.json"],
      subdirs: ["skills", "rules", "hooks"],
    },
    {
      id: "agents-universal",
      roots: [path.join(home, ".agents")],
      files: ["AGENTS.md"],
      subdirs: ["skills", "rules", "hooks", "plugins"],
    },
    {
      id: "dsh",
      roots: [path.join(home, ".dsh")],
      files: ["mcp.json"],
      subdirs: ["plugins", "skills", "profiles"],
    },
    {
      id: "openclaw",
      roots: [path.join(home, ".openclaw")],
      files: ["config.json", "openclaw.json", "mcp.json"],
      subdirs: ["skills", "plugins", "hooks"],
    },
    {
      id: "windsurf",
      roots: [path.join(home, ".codeium", "windsurf"), path.join(home, ".windsurf")],
      files: ["mcp_config.json"],
      subdirs: ["memories", "skills", "rules", "hooks"],
    },
    {
      id: "zed",
      roots: [path.join(xdgConfig, "zed"), path.join(home, ".config", "zed")],
      files: ["settings.json"],
      subdirs: ["prompts", "extensions"],
    },
    {
      id: "aider",
      roots: [home],
      files: [".aider.conf.yml", ".aider.model.settings.yml"],
      subdirs: [],
    },
    {
      id: "continue",
      roots: [path.join(home, ".continue")],
      files: ["config.json", "config.yaml", "config.yml"],
      subdirs: ["assistants", "rules", "mcpServers"],
    },
    {
      id: "goose",
      roots: [path.join(xdgConfig, "goose"), path.join(home, ".config", "goose")],
      files: ["config.yaml", "profiles.yaml"],
      subdirs: ["recipes", "skills"],
    },
    {
      id: "kiro",
      roots: [path.join(home, ".kiro")],
      files: ["settings/mcp.json"],
      subdirs: ["steering", "skills", "hooks", "settings"],
    },
    {
      id: "trae",
      roots: [path.join(home, ".trae"), path.join(appData, "Trae", "User")],
      files: ["mcp.json"],
      subdirs: ["rules", "skills"],
    },
    {
      id: "opencode",
      roots: [path.join(xdgConfig, "opencode"), path.join(home, ".config", "opencode"), path.join(home, ".opencode")],
      files: ["opencode.json", "config.json", "AGENTS.md"],
      subdirs: ["skills", "agents", "commands", "plugins"],
    },
    {
      id: "copilot-cli",
      roots: [path.join(home, ".copilot"), path.join(xdgConfig, "github-copilot")],
      files: ["mcp-config.json", "config.json"],
      subdirs: ["skills", "agents"],
    },
    {
      id: "qwen-code",
      roots: [path.join(home, ".qwen")],
      files: ["settings.json", "QWEN.md"],
      subdirs: ["skills", "extensions", "hooks"],
    },
    {
      id: "kimi-cli",
      roots: [path.join(home, ".kimi")],
      files: ["config.toml", "mcp.json"],
      subdirs: ["skills", "agents"],
    },
    {
      id: "amp",
      roots: [path.join(xdgConfig, "amp"), path.join(home, ".config", "amp")],
      files: ["settings.json"],
      subdirs: ["skills", "commands"],
    },
    {
      id: "amazon-q",
      roots: [path.join(home, ".aws", "amazonq")],
      files: ["mcp.json"],
      subdirs: ["agents", "rules", "prompts"],
    },
    {
      id: "junie",
      roots: [path.join(home, ".junie")],
      files: ["guidelines.md", "mcp.json"],
      subdirs: ["skills", "rules"],
    },
  ];

  for (const spec of specs) {
    scanSimpleHarness(spec);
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
    ".aider.conf.yml",
    ".mcp.json",
    "mcp.json",
    "hooks.json",
    "opencode.json",
    path.join(".github", "copilot-instructions.md"),
  ];
  for (const rel of topFiles) {
    const full = path.join(root, rel);
    if (safeStat(full)?.isFile()) {
      addSingleFile(full, root, "project", path.basename(rel), artifacts, seen);
    }
  }

  const agentDirs = [
    ".claude",
    ".cursor",
    ".agents",
    ".codex",
    ".windsurf",
    ".gemini",
    ".kiro",
    ".trae",
    ".opencode",
    ".continue",
    ".junie",
    "skills",
  ];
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
