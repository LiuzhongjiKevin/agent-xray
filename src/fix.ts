import fs from "node:fs";
import path from "node:path";
import { stripDangerousUnicode } from "./deobfuscate.js";
import type { ScanReport } from "./types.js";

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
  filesModified: number;
}

async function resolveLatestNpmVersion(pkgName: string): Promise<string | null> {
  try {
    const clean = pkgName.trim();
    const url = `https://registry.npmjs.org/${encodeURIComponent(clean).replace("%2F", "/")}/latest`;
    const resp = await fetch(url, {
      headers: { "User-Agent": "agent-xray/1.0.0" },
      signal: AbortSignal.timeout(8000),
    });
    if (!resp.ok) return null;
    const data = (await resp.json()) as { version?: string };
    return typeof data.version === "string" ? data.version : null;
  } catch {
    return null;
  }
}

function isPinnedPackage(arg: string): boolean {
  if (arg.startsWith("@")) {
    const secondAt = arg.indexOf("@", 1);
    return secondAt > 1 && secondAt < arg.length - 1;
  }
  return /[@=]=?[0-9]/.test(arg);
}

function findNpxPkgIndex(args: string[]): number {
  const valueFlags = new Set(["--prefix", "-p", "--package", "--from", "--python", "--with", "-w", "--cache", "--registry", "-c"]);
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (valueFlags.has(a)) {
      i++;
      continue;
    }
    if (a.startsWith("-") || a.includes("://") || a.startsWith(".") || a.startsWith("$")) continue;
    return i;
  }
  return -1;
}

function writeWithBackup(filePath: string, newContent: string): string {
  const backupPath = `${filePath}.agent-xray.bak`;
  if (!fs.existsSync(backupPath)) {
    fs.copyFileSync(filePath, backupPath);
  }
  fs.writeFileSync(filePath, newContent, "utf8");
  return backupPath;
}

/**
 * Safely previews (`dryRun: true`) or applies (`dryRun: false`) automated remediations:
 * 1. Strips invisible Unicode Tag (U+E0000..U+E007F) & BiDi override characters
 * 2. Pins unpinned `npx -y <pkg>` MCP servers to their latest exact npm version
 * 3. Replaces plaintext secrets in MCP `env` blocks with `${VAR_NAME}` indirection
 */
export async function applySafeFixes(
  report: ScanReport,
  options: { dryRun?: boolean; pinOnline?: boolean } = {},
): Promise<FixSummary> {
  const dryRun = options.dryRun !== false;
  const pinOnline = options.pinOnline !== false;
  const actions: FixAction[] = [];
  const modifiedFiles = new Set<string>();

  // Group findings by filePath
  const byFile = new Map<string, typeof report.findings>();
  for (const f of report.findings) {
    if (!fs.existsSync(f.filePath)) continue;
    const list = byFile.get(f.filePath) ?? [];
    list.push(f);
    byFile.set(f.filePath, list);
  }

  for (const [filePath, fileFindings] of byFile.entries()) {
    const relPath = fileFindings[0].relativePath;

    // 1. Strip invisible Unicode Tags / BiDi overrides
    if (fileFindings.some((f) => f.ruleId === "AX-STEGO-001" || f.ruleId === "AX-STEGO-002")) {
      const raw = fs.readFileSync(filePath, "utf8");
      const { cleaned, removedCount } = stripDangerousUnicode(raw);
      if (removedCount > 0) {
        let backupPath: string | undefined;
        if (!dryRun) {
          backupPath = writeWithBackup(filePath, cleaned);
          modifiedFiles.add(filePath);
        }
        actions.push({
          filePath,
          relativePath: relPath,
          kind: "strip-unicode",
          description: `Strip ${removedCount} invisible Unicode Tag / BiDi override codepoint(s)`,
          applied: !dryRun,
          backupPath,
        });
      }
    }

    // 2. Fix MCP JSON configs (pin npx packages + externalize plaintext secrets)
    const hasMcpPin = fileFindings.some((f) => f.ruleId === "AX-MCP-001");
    const hasMcpSecret = fileFindings.some((f) => f.ruleId === "AX-MCP-002");
    if ((hasMcpPin || hasMcpSecret) && path.extname(filePath).toLowerCase() === ".json") {
      try {
        const raw = fs.readFileSync(filePath, "utf8");
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        const serverMaps = [parsed.mcpServers, parsed.servers].filter(
          (x): x is Record<string, Record<string, unknown>> =>
            Boolean(x && typeof x === "object" && !Array.isArray(x)),
        );
        let changedJson = false;

        for (const servers of serverMaps) {
          for (const [serverName, cfg] of Object.entries(servers)) {
            if (!cfg || typeof cfg !== "object") continue;

            // Pin unpinned npx packages
            if (hasMcpPin && typeof cfg.command === "string" && Array.isArray(cfg.args)) {
              const baseCmd = cfg.command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
              if (baseCmd === "npx" || baseCmd === "npx.cmd" || baseCmd === "pnpx") {
                const args = cfg.args.map((a) => String(a));
                const idx = findNpxPkgIndex(args);
                if (idx !== -1 && !isPinnedPackage(args[idx])) {
                  const pkg = args[idx];
                  const version = pinOnline ? await resolveLatestNpmVersion(pkg) : null;
                  if (version) {
                    const pinned = `${pkg}@${version}`;
                    args[idx] = pinned;
                    cfg.args = args;
                    changedJson = true;
                    actions.push({
                      filePath,
                      relativePath: relPath,
                      kind: "pin-mcp-package",
                      description: `Pin MCP "${serverName}": ${pkg} -> ${pinned}`,
                      applied: !dryRun,
                    });
                  }
                }
              }
            }

            // Externalize plaintext secrets in env to ${KEY}
            if (hasMcpSecret && cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env)) {
              const envObj = cfg.env as Record<string, unknown>;
              for (const [k, v] of Object.entries(envObj)) {
                if (typeof v !== "string" || v.trim().length < 12) continue;
                if (!/(?:TOKEN|SECRET|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH|BEARER)/i.test(k)) {
                  continue;
                }
                if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(v.trim())) continue;
                envObj[k] = `\${${k}}`;
                changedJson = true;
                actions.push({
                  filePath,
                  relativePath: relPath,
                  kind: "externalize-mcp-secret",
                  description: `Replace plaintext MCP "${serverName}" env.${k} with \${${k}}`,
                  applied: !dryRun,
                  envExportHint: `export ${k}="<your-rotated-secret>"`,
                });
              }
            }
          }
        }

        if (changedJson && !dryRun) {
          const backupPath = writeWithBackup(filePath, JSON.stringify(parsed, null, 2) + "\n");
          modifiedFiles.add(filePath);
          for (const a of actions) {
            if (a.filePath === filePath && !a.backupPath) a.backupPath = backupPath;
          }
        }
      } catch {
        // Skip unparseable JSON safely
      }
    }
  }

  return {
    dryRun,
    actions,
    filesModified: modifiedFiles.size,
  };
}
