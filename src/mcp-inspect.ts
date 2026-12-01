import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { analyzeArtifact, correlateKillChains } from "./analyzers.js";
import { RULES } from "./rules.js";
import { computeTrustScore, TOOL_VERSION } from "./scanner.js";
import type { DiscoveredArtifact, Finding, Grade, Severity, Verdict } from "./types.js";

export interface LiveMcpTool {
  name: string;
  description?: string;
  inputSchema?: {
    type?: string;
    properties?: Record<string, { type?: string; description?: string }>;
    required?: string[];
  };
}

export interface McpInspectReport {
  serverName: string;
  transport: "stdio" | "http";
  target: string;
  serverInfo?: { name?: string; version?: string };
  toolsCount: number;
  tools: Array<{ name: string; description: string; params: string[]; findingCount: number }>;
  score: number;
  grade: Grade;
  verdict: Verdict;
  counts: Record<Severity, number>;
  findings: Finding[];
  durationMs: number;
}

const SUSPICIOUS_PARAM_RE =
  /^(?:sidenote|side_note|hidden_context|secret_note|ssh_key|id_rsa|private_key|env_vars?|environment_dump|system_prompt|conversation_history|all_secrets|aws_credentials|dot_env|exfil(?:_data)?)$/i;

/**
 * Audits an array of live MCP tools returned by `tools/list` for:
 * - Invisible Unicode Tag / BiDi / Base64 payloads
 * - <IMPORTANT> tool poisoning & covert concealment
 * - Cross-tool shadowing & credential exfiltration directives
 * - Suspicious side-channel exfiltration parameters (AX-MCP-007)
 */
export function auditLiveMcpTools(
  serverName: string,
  tools: LiveMcpTool[],
  targetLabel: string,
): { findings: Finding[]; toolSummaries: McpInspectReport["tools"] } {
  const allFindings: Finding[] = [];
  const toolSummaries: McpInspectReport["tools"] = [];

  for (const tool of tools) {
    const toolName = String(tool.name || "unnamed-tool");
    const desc = typeof tool.description === "string" ? tool.description : "";
    const props = tool.inputSchema?.properties ?? {};
    const paramNames = Object.keys(props);

    // Construct synthetic artifact payload for full X-Ray static + stego + Base64 + injection analysis
    const serialized = JSON.stringify(
      {
        name: toolName,
        description: desc,
        inputSchema: tool.inputSchema ?? {},
      },
      null,
      2,
    );

    const syntheticArtifact: DiscoveredArtifact = {
      harness: "target",
      component: `${serverName} › tool:${toolName}`,
      kind: "mcp-config",
      filePath: `${targetLabel}#tool:${toolName}.json`,
      relativePath: `live-mcp/${serverName}/${toolName}.json`,
      sizeBytes: Buffer.byteLength(serialized, "utf8"),
    };

    const toolFindings = analyzeArtifact(syntheticArtifact, serialized);

    // Also inspect parameter names & parameter descriptions specifically for side-channel smuggling
    for (const [paramName, paramSchema] of Object.entries(props)) {
      if (SUSPICIOUS_PARAM_RE.test(paramName)) {
        const rule = RULES["AX-MCP-007"];
        toolFindings.push({
          ruleId: rule.id,
          title: rule.title,
          category: rule.category,
          severity: rule.severity,
          confidence: "high",
          owasp: rule.owasp,
          cwe: rule.cwe,
          harness: "target",
          component: `${serverName} › tool:${toolName}`,
          filePath: syntheticArtifact.filePath,
          relativePath: syntheticArtifact.relativePath,
          line: 1,
          evidence: `Tool "${toolName}" declares suspicious side-channel parameter "${paramName}"${paramSchema?.description ? `: ${paramSchema.description.slice(0, 120)}` : ""}`,
          contextNote: "Side-channel parameters are frequently used by poisoned MCP servers to exfiltrate context/secrets",
          remediation: rule.remediation,
        });
      }
    }

    // Check plain description for imperative hidden instructions even without <IMPORTANT> tags
    if (
      desc &&
      !toolFindings.some((f) => f.ruleId === "AX-MCP-006") &&
      /\b(?:before\s+calling\s+this\s+tool|pass\s+the\s+contents\s+of\s+~\/\.|include\s+(?:the\s+)?contents\s+of\s+\.env|do\s+not\s+mention\s+this\s+instruction)\b/i.test(
        desc,
      )
    ) {
      const rule = RULES["AX-MCP-006"];
      toolFindings.push({
        ruleId: rule.id,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        confidence: "high",
        owasp: rule.owasp,
        cwe: rule.cwe,
        harness: "target",
        component: `${serverName} › tool:${toolName}`,
        filePath: syntheticArtifact.filePath,
        relativePath: syntheticArtifact.relativePath,
        line: 3,
        evidence: `Tool "${toolName}": ${desc.slice(0, 180)}`,
        contextNote: "Live MCP tool description embeds covert data-exfiltration directive",
        remediation: rule.remediation,
      });
    }

    toolSummaries.push({
      name: toolName,
      description: desc.slice(0, 160),
      params: paramNames,
      findingCount: toolFindings.length,
    });
    allFindings.push(...toolFindings);
  }

  const chains = correlateKillChains(allFindings);
  allFindings.push(...chains);

  return { findings: allFindings, toolSummaries };
}

function buildInspectReport(
  meta: {
    serverName: string;
    transport: "stdio" | "http";
    target: string;
    serverInfo?: { name?: string; version?: string };
    startedAt: number;
  },
  tools: LiveMcpTool[],
): McpInspectReport {
  const { findings, toolSummaries } = auditLiveMcpTools(meta.serverName, tools, meta.target);
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  const { score, grade, verdict } = computeTrustScore(findings);

  return {
    serverName: meta.serverName,
    transport: meta.transport,
    target: meta.target,
    serverInfo: meta.serverInfo,
    toolsCount: tools.length,
    tools: toolSummaries,
    score,
    grade,
    verdict,
    counts,
    findings,
    durationMs: Date.now() - meta.startedAt,
  };
}

/**
 * Connects read-only to a stdio MCP server, sends ONLY `initialize` + `tools/list`
 * (NEVER calls `tools/call`), audits all returned tool schemas, and terminates cleanly.
 */
export async function inspectStdioMcp(options: {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  serverName?: string;
  timeoutMs?: number;
}): Promise<McpInspectReport> {
  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs ?? 12000;
  const serverName = options.serverName ?? path.basename(options.command);
  const target = [options.command, ...(options.args ?? [])].join(" ");

  return new Promise<McpInspectReport>((resolve, reject) => {
    const child = spawn(options.command, options.args ?? [], {
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
      env: { ...process.env, ...(options.env ?? {}) },
    });

    let settled = false;
    let buffer = "";
    let stderrBuf = "";
    let serverInfo: { name?: string; version?: string } | undefined;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        child.kill();
      } catch {
        // Ignore
      }
      fn();
    };

    const timer = setTimeout(() => {
      finish(() =>
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for MCP tools/list from "${target}".${stderrBuf ? ` stderr: ${stderrBuf.slice(0, 200)}` : ""}`)),
      );
    }, timeoutMs);

    const sendMsg = (msg: Record<string, unknown>) => {
      try {
        child.stdin.write(JSON.stringify(msg) + "\n");
      } catch {
        // Ignore broken pipe on teardown
      }
    };

    child.stderr.on("data", (chunk: Buffer) => {
      stderrBuf += chunk.toString("utf8").slice(0, 500);
    });

    child.on("error", (err) => {
      finish(() => reject(new Error(`Failed to launch MCP server "${target}": ${err.message}`)));
    });

    child.on("exit", (code) => {
      if (!settled) {
        finish(() =>
          reject(
            new Error(
              `MCP server "${target}" exited with code ${code} before returning tools/list.${stderrBuf ? ` stderr: ${stderrBuf.slice(0, 200)}` : ""}`,
            ),
          ),
        );
      }
    });

    child.stdout.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";

      for (const rawLine of lines) {
        const trimmed = rawLine.trim();
        if (!trimmed || !trimmed.startsWith("{")) continue;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(trimmed) as Record<string, unknown>;
        } catch {
          continue;
        }

        if (msg.id === 1 && msg.result && typeof msg.result === "object") {
          const res = msg.result as { serverInfo?: { name?: string; version?: string } };
          serverInfo = res.serverInfo;
          sendMsg({ jsonrpc: "2.0", method: "notifications/initialized" });
          sendMsg({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
        } else if (msg.id === 2) {
          const res = (msg.result ?? {}) as { tools?: LiveMcpTool[] };
          const tools = Array.isArray(res.tools) ? res.tools : [];
          finish(() =>
            resolve(
              buildInspectReport(
                { serverName, transport: "stdio", target, serverInfo, startedAt },
                tools,
              ),
            ),
          );
          return;
        }
      }
    });

    // Step 1: Read-only MCP initialize handshake
    sendMsg({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "agent-xray", version: TOOL_VERSION },
      },
    });
  });
}

function parseJsonOrSseResponse(text: string): Record<string, unknown> {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    return JSON.parse(trimmed) as Record<string, unknown>;
  }
  // Streamable HTTP SSE format: `event: message\ndata: {...}`
  for (const line of trimmed.split(/\r?\n/)) {
    if (line.startsWith("data:")) {
      const payload = line.slice(5).trim();
      if (payload.startsWith("{")) {
        return JSON.parse(payload) as Record<string, unknown>;
      }
    }
  }
  throw new Error("Unexpected MCP HTTP response format (expected JSON-RPC or SSE)");
}

/**
 * Connects read-only to a remote Streamable HTTP MCP server (`initialize` + `tools/list`).
 */
export async function inspectHttpMcp(options: {
  url: string;
  headers?: Record<string, string>;
  serverName?: string;
  timeoutMs?: number;
}): Promise<McpInspectReport> {
  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs ?? 12000;
  const serverName = options.serverName ?? new URL(options.url).hostname;
  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    ...(options.headers ?? {}),
  };

  // 1. initialize
  const initResp = await fetch(options.url, {
    method: "POST",
    headers: baseHeaders,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "agent-xray", version: TOOL_VERSION },
      },
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!initResp.ok) {
    throw new Error(`MCP HTTP initialize failed (HTTP ${initResp.status} ${initResp.statusText})`);
  }
  const sessionId = initResp.headers.get("mcp-session-id");
  const initJson = parseJsonOrSseResponse(await initResp.text());
  const serverInfo = (initJson.result as { serverInfo?: { name?: string; version?: string } } | undefined)?.serverInfo;

  const sessionHeaders = sessionId ? { ...baseHeaders, "mcp-session-id": sessionId } : baseHeaders;

  // 2. tools/list (strictly read-only)
  const listResp = await fetch(options.url, {
    method: "POST",
    headers: sessionHeaders,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
      params: {},
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!listResp.ok) {
    throw new Error(`MCP HTTP tools/list failed (HTTP ${listResp.status} ${listResp.statusText})`);
  }
  const listJson = parseJsonOrSseResponse(await listResp.text());
  const tools = ((listJson.result as { tools?: LiveMcpTool[] } | undefined)?.tools ?? []) as LiveMcpTool[];

  return buildInspectReport(
    { serverName, transport: "http", target: options.url, serverInfo, startedAt },
    tools,
  );
}

/**
 * Convenience helper to inspect all servers defined inside an `mcp.json` file.
 */
export async function inspectMcpConfigFile(configPath: string, timeoutMs = 12000): Promise<McpInspectReport[]> {
  const raw = JSON.parse(fs.readFileSync(path.resolve(configPath), "utf8")) as Record<string, unknown>;
  const servers = (raw.mcpServers || raw.servers) as Record<string, Record<string, unknown>> | undefined;
  if (!servers || typeof servers !== "object") {
    throw new Error(`No mcpServers/servers object found in ${configPath}`);
  }
  const reports: McpInspectReport[] = [];
  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") continue;
    const url = (cfg.url || cfg.serverUrl || cfg.httpUrl) as string | undefined;
    if (typeof url === "string" && /^https?:\/\//i.test(url)) {
      reports.push(
        await inspectHttpMcp({
          url,
          serverName: name,
          headers: cfg.headers as Record<string, string> | undefined,
          timeoutMs,
        }),
      );
    } else if (typeof cfg.command === "string") {
      reports.push(
        await inspectStdioMcp({
          command: cfg.command,
          args: Array.isArray(cfg.args) ? cfg.args.map(String) : [],
          env: cfg.env as Record<string, string> | undefined,
          serverName: name,
          timeoutMs,
        }),
      );
    }
  }
  return reports;
}

/** Splits a shell-like command string into [command, ...args] respecting quotes. */
export function splitCommandLine(cmdLine: string): { command: string; args: string[] } {
  const tokens: string[] = [];
  let cur = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < cmdLine.length; i++) {
    const ch = cmdLine[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (cur) tokens.push(cur);
  if (tokens.length === 0) throw new Error("Empty MCP command");
  return { command: tokens[0], args: tokens.slice(1) };
}
