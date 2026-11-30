import { getAllRules } from "../rules.js";
import type { ScanReport, Severity } from "../types.js";

function toSarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

function toSecurityScore(sev: Severity): string {
  switch (sev) {
    case "critical":
      return "9.5";
    case "high":
      return "7.8";
    case "medium":
      return "5.2";
    case "low":
      return "2.5";
    case "info":
      return "0.5";
  }
}

/**
 * Exports a standards-compliant SARIF 2.1.0 document suitable for
 * GitHub Code Scanning (github/codeql-action/upload-sarif).
 */
export function formatSarifReport(report: ScanReport): string {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "agent-xray",
            version: report.version,
            informationUri: "https://github.com/LiuzhongjiKevin/agent-xray",
            rules: getAllRules().map((r) => ({
              id: r.id,
              name: r.title.replace(/[^A-Za-z0-9]/g, ""),
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: `${r.description}\n\nRemediation: ${r.remediation}` },
              properties: {
                tags: ["security", "ai-agent", r.category.toLowerCase(), r.cwe, r.owasp],
                "security-severity": toSecurityScore(r.severity),
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: {
            text: f.decodedPayload
              ? `${f.title}: ${f.evidence} | Decoded payload: ${f.decodedPayload}`
              : `${f.title}: ${f.evidence}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.relativePath.replace(/\\/g, "/"),
                },
                region: {
                  startLine: Math.max(1, f.line),
                  startColumn: Math.max(1, f.column ?? 1),
                },
              },
            },
          ],
          properties: {
            harness: f.harness,
            component: f.component,
            category: f.category,
            owasp: f.owasp,
            cwe: f.cwe,
            confidence: f.confidence,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
