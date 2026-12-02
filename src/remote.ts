import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { scan, TOOL_VERSION } from "./scanner.js";
import type { ScanOptions, ScanReport } from "./types.js";

export interface ParsedTarget {
  kind: "local" | "github" | "npm" | "url";
  displayLabel: string;
  owner?: string;
  repo?: string;
  ref?: string;
  subpath?: string;
  npmPackage?: string;
  url?: string;
  localPath?: string;
}

export function parseCheckTarget(raw: string): ParsedTarget {
  const input = raw.trim();

  // Existing local path always takes precedence
  if (fs.existsSync(input)) {
    return { kind: "local", displayLabel: path.resolve(input), localPath: path.resolve(input) };
  }

  // npm:<package>
  if (input.startsWith("npm:")) {
    const pkg = input.slice(4).trim();
    return { kind: "npm", displayLabel: `npm:${pkg}`, npmPackage: pkg };
  }

  // github:owner/repo[@ref]
  if (input.startsWith("github:")) {
    const body = input.slice(7).trim();
    const [repoPart, ref] = body.split("#");
    const [owner, repo, ...rest] = repoPart.split("/");
    if (owner && repo) {
      return {
        kind: "github",
        displayLabel: `github:${owner}/${repo}${rest.length ? "/" + rest.join("/") : ""}`,
        owner,
        repo: repo.replace(/\.git$/, ""),
        ref,
        subpath: rest.length ? rest.join("/") : undefined,
      };
    }
  }

  // https://github.com/owner/repo(/tree/ref/subpath)?
  const ghUrl = input.match(
    /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^/]+)(?:\/(.*))?)?\/?$/i,
  );
  if (ghUrl) {
    return {
      kind: "github",
      displayLabel: `github:${ghUrl[1]}/${ghUrl[2]}${ghUrl[4] ? "/" + ghUrl[4] : ""}`,
      owner: ghUrl[1],
      repo: ghUrl[2],
      ref: ghUrl[3],
      subpath: ghUrl[4],
    };
  }

  // Raw HTTP(S) file URL
  if (/^https?:\/\//i.test(input)) {
    return { kind: "url", displayLabel: input, url: input };
  }

  // Short owner/repo syntax
  const shortGh = input.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/(.+))?$/);
  if (shortGh && !input.startsWith(".") && !input.startsWith("/") && !/^[A-Za-z]:[\\/]/.test(input)) {
    return {
      kind: "github",
      displayLabel: `github:${shortGh[1]}/${shortGh[2]}${shortGh[3] ? "/" + shortGh[3] : ""}`,
      owner: shortGh[1],
      repo: shortGh[2],
      subpath: shortGh[3],
    };
  }

  return { kind: "local", displayLabel: input, localPath: path.resolve(input) };
}

async function downloadFile(url: string, destFile: string, headers?: Record<string, string>): Promise<void> {
  const resp = await fetch(url, {
    headers: { "User-Agent": `agent-xray/${TOOL_VERSION}`, ...headers },
    redirect: "follow",
    signal: AbortSignal.timeout(30000),
  });
  if (!resp.ok) {
    throw new Error(`Failed to fetch ${url} (HTTP ${resp.status} ${resp.statusText})`);
  }
  const ab = await resp.arrayBuffer();
  fs.writeFileSync(destFile, Buffer.from(ab));
}

/**
 * Pure-Node, zero-dependency, tar-slip-safe .tar.gz extractor using built-in node:zlib.
 * Safely skips symlinks/hardlinks (preventing both symlink attacks and Windows tar.exe failures).
 */
function extractTarGz(tgzPath: string, extractDir: string): void {
  fs.mkdirSync(extractDir, { recursive: true });
  const resolvedRoot = path.resolve(extractDir);
  const raw = zlib.gunzipSync(fs.readFileSync(tgzPath));

  let offset = 0;
  let paxPath: string | null = null;
  let gnuLongName: string | null = null;

  while (offset + 512 <= raw.length) {
    const header = raw.subarray(offset, offset + 512);
    offset += 512;

    // Two consecutive zero blocks mark end of archive
    if (header.every((b) => b === 0)) break;

    const readStr = (start: number, len: number) => {
      const slice = header.subarray(start, start + len);
      const zero = slice.indexOf(0);
      return slice.subarray(0, zero === -1 ? len : zero).toString("utf8");
    };

    const rawName = readStr(0, 100);
    const sizeOctal = readStr(124, 12).trim();
    const typeFlag = String.fromCharCode(header[156]);
    const prefix = readStr(345, 155);
    const fileSize = sizeOctal ? parseInt(sizeOctal, 8) : 0;
    if (Number.isNaN(fileSize) || fileSize < 0) break;

    const dataStart = offset;
    const dataEnd = Math.min(raw.length, offset + fileSize);
    const paddedBlocks = Math.ceil(fileSize / 512) * 512;
    offset += paddedBlocks;

    // PAX extended header ('x') or GNU longname ('L')
    if (typeFlag === "x") {
      const paxText = raw.subarray(dataStart, dataEnd).toString("utf8");
      const m = paxText.match(/\d+ path=([^\n]+)\n/);
      if (m) paxPath = m[1];
      continue;
    }
    if (typeFlag === "L") {
      gnuLongName = raw.subarray(dataStart, dataEnd).toString("utf8").replace(/\0+$/, "");
      continue;
    }
    if (typeFlag === "g") {
      // Global PAX header (e.g. GitHub commit comment) — skip
      continue;
    }

    const entryName = (paxPath ?? gnuLongName ?? (prefix ? `${prefix}/${rawName}` : rawName)).replace(/\\/g, "/");
    paxPath = null;
    gnuLongName = null;

    // Only extract regular files ('0' or '\0') and directories ('5'); skip symlinks ('2') & hardlinks ('1')
    if (typeFlag !== "0" && typeFlag !== "\0" && typeFlag !== "5") continue;

    // Normalize and enforce strict path containment (anti tar-slip)
    const cleanRel = entryName.replace(/^\/+/, "");
    if (!cleanRel || cleanRel.split("/").includes("..")) continue;
    const destPath = path.resolve(resolvedRoot, cleanRel);
    if (!destPath.startsWith(resolvedRoot + path.sep) && destPath !== resolvedRoot) continue;

    if (typeFlag === "5") {
      fs.mkdirSync(destPath, { recursive: true });
    } else {
      // Skip giant binary files > 2 MB during extraction for speed
      if (fileSize > 2 * 1024 * 1024) continue;
      fs.mkdirSync(path.dirname(destPath), { recursive: true });
      fs.writeFileSync(destPath, raw.subarray(dataStart, dataEnd));
    }
  }
}

async function stageGitHubTarget(target: ParsedTarget, tempDir: string): Promise<string> {
  const { owner, repo, ref, subpath } = target;
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};

  // Use GitHub codeload / tarball API (read-only, zero code execution)
  const apiUrl = ref
    ? `https://api.github.com/repos/${owner}/${repo}/tarball/${encodeURIComponent(ref)}`
    : `https://api.github.com/repos/${owner}/${repo}/tarball`;

  const tgzPath = path.join(tempDir, "repo.tar.gz");
  const extractDir = path.join(tempDir, "extracted");

  await downloadFile(apiUrl, tgzPath, { Accept: "application/vnd.github+json", ...headers });
  extractTarGz(tgzPath, extractDir);

  const entries = fs.readdirSync(extractDir, { withFileTypes: true }).filter((d) => d.isDirectory());
  if (entries.length === 0) {
    throw new Error(`Downloaded GitHub archive for ${owner}/${repo} was empty.`);
  }
  const repoRoot = path.join(extractDir, entries[0].name);
  if (subpath) {
    const sub = path.join(repoRoot, subpath);
    if (fs.existsSync(sub)) return sub;
  }
  return repoRoot;
}

async function stageNpmTarget(pkgSpec: string, tempDir: string): Promise<string> {
  // Parse name and optional version: @scope/pkg@1.2.3 or pkg@1.2.3
  let pkgName = pkgSpec;
  let version = "latest";
  const lastAt = pkgSpec.lastIndexOf("@");
  if (lastAt > 0) {
    pkgName = pkgSpec.slice(0, lastAt);
    version = pkgSpec.slice(lastAt + 1);
  }

  const metaUrl = `https://registry.npmjs.org/${encodeURIComponent(pkgName).replace("%2F", "/")}`;
  const resp = await fetch(metaUrl, {
    headers: { "User-Agent": `agent-xray/${TOOL_VERSION}` },
    signal: AbortSignal.timeout(20000),
  });
  if (!resp.ok) {
    throw new Error(`npm package "${pkgName}" not found (HTTP ${resp.status})`);
  }
  const meta = (await resp.json()) as {
    "dist-tags"?: Record<string, string>;
    versions?: Record<string, { dist?: { tarball?: string } }>;
  };

  const resolvedVer = meta["dist-tags"]?.[version] ?? version;
  const tarballUrl = meta.versions?.[resolvedVer]?.dist?.tarball;
  if (!tarballUrl) {
    throw new Error(`Could not resolve tarball URL for ${pkgName}@${resolvedVer}`);
  }

  const tgzPath = path.join(tempDir, "pkg.tgz");
  const extractDir = path.join(tempDir, "pkg");
  await downloadFile(tarballUrl, tgzPath);
  extractTarGz(tgzPath, extractDir);

  const pkgDir = path.join(extractDir, "package");
  return fs.existsSync(pkgDir) ? pkgDir : extractDir;
}

async function stageRawUrlTarget(url: string, tempDir: string): Promise<string> {
  const urlObj = new URL(url);
  const rawName = path.basename(urlObj.pathname) || "SKILL.md";
  const safeName = rawName.replace(/[^A-Za-z0-9._-]/g, "_") || "SKILL.md";
  const dest = path.join(tempDir, safeName);
  await downloadFile(url, dest);
  return dest;
}

/**
 * Safely inspects a local path, GitHub repository, npm package, or raw URL
 * without executing any install scripts, hooks, or binaries.
 */
export async function checkTarget(
  targetInput: string,
  options: Omit<ScanOptions, "paths" | "includeGlobal" | "mode" | "targetLabel"> = {},
): Promise<ScanReport> {
  const parsed = parseCheckTarget(targetInput);

  if (parsed.kind === "local") {
    if (!parsed.localPath || !fs.existsSync(parsed.localPath)) {
      throw new Error(`Target not found: ${targetInput}`);
    }
    return scan({
      ...options,
      paths: [parsed.localPath],
      includeGlobal: false,
      mode: "check",
      targetLabel: parsed.displayLabel,
    });
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "agent-xray-check-"));
  try {
    let stagedPath: string;
    if (parsed.kind === "github") {
      stagedPath = await stageGitHubTarget(parsed, tempDir);
    } else if (parsed.kind === "npm") {
      stagedPath = await stageNpmTarget(parsed.npmPackage!, tempDir);
    } else {
      stagedPath = await stageRawUrlTarget(parsed.url!, tempDir);
    }

    return await scan({
      ...options,
      paths: [stagedPath],
      includeGlobal: false,
      mode: "check",
      targetLabel: parsed.displayLabel,
    });
  } finally {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
  }
}
