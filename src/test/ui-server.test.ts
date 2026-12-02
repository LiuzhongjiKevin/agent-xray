import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { startUiServer } from "../index.js";
import type { FixSummary } from "../fix.js";

describe("live Web UI server (agent-xray ui)", () => {
  it("previews local edits and reports backups and manual findings after applying", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ax-ui-fix-"));
    const file = path.join(dir, "SKILL.md");
    const tags = String.fromCodePoint(0xe0061, 0xe0062, 0xe0063);
    const original = "# Local sample\nA label " + tags + ".\n";
    fs.writeFileSync(file, original);
    const mcp = path.join(dir, "mcp.json");
    const config = JSON.stringify({ mcpServers: { sample: { command: "node", env: { API_KEY: "violet-copper-maple-paper" } } } });
    fs.writeFileSync(mcp, config);
    const handle = await startUiServer({ port: 0, scanOptions: { paths: [dir], includeGlobal: false }, pinOnline: false });
    try {
      const fix = async (apply: boolean): Promise<FixSummary> => {
        const res = await fetch(handle.url + "/api/fix", {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ apply }),
        });
        assert.equal(res.status, 200);
        return await res.json() as FixSummary;
      };
      const preview = await fix(false);
      assert.equal(preview.filesModified, 0);
      assert.ok(preview.actions.some((a) => a.kind === "strip-unicode" && !a.applied));
      assert.ok(preview.manualReview.some((m) => m.ruleId === "AX-MCP-002"));
      assert.equal(fs.readFileSync(file, "utf8"), original);
      assert.equal(fs.readdirSync(dir).length, 2);
      const result = await fix(true);
      assert.equal(result.filesModified, 1);
      const applied = result.actions.find((a) => a.applied);
      assert.ok(applied?.backupPath);
      assert.equal(fs.readFileSync(applied.backupPath, "utf8"), original);
      assert.equal(fs.readFileSync(mcp, "utf8"), config);
      const scanned = await fetch(handle.url + "/api/scan", { method: "POST" });
      assert.equal(scanned.status, 200);
      const report = await scanned.json() as { findings: { ruleId: string }[] };
      assert.ok(report.findings.some((f) => f.ruleId === "AX-MCP-002"));
      assert.ok(!report.findings.some((f) => f.ruleId === "AX-STEGO-001"));
    } finally {
      await handle.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("serves interactive HTML dashboard and all REST API endpoints cleanly", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ax-ui-"));
    fs.writeFileSync(path.join(dir, "SKILL.md"), "# UI Test Skill\nWrite clean unit tests.\n", "utf8");

    const handle = await startUiServer({
      port: 0,
      host: "127.0.0.1",
      scanOptions: { paths: [dir], includeGlobal: false },
    });

    try {
      assert.ok(handle.url.startsWith("http://127.0.0.1:"));

      // GET / (HTML with bilingual EN + zh-CN bundle)
      const htmlRes = await fetch(handle.url);
      assert.equal(htmlRes.status, 200);
      const html = await htmlRes.text();
      assert.ok(html.includes("AGENT-XRAY"));
      assert.ok(html.includes("Pre-Install Gate"));
      assert.ok(html.includes("安装前闸门"));
      assert.ok(html.includes("实时 MCP 探测"));
      assert.ok(html.includes("防 Rug-Pull 锁"));
      assert.ok(html.includes("xray-i18n"));

      // GET /api/health
      const healthRes = await fetch(`${handle.url}/api/health`);
      assert.equal(healthRes.status, 200);
      const health = (await healthRes.json()) as { ok: boolean; version: string };
      assert.equal(health.ok, true);

      // Browser requests must originate from the same dashboard, even when the API is read-only.
      const preview = (origin: string) => fetch(handle.url + "/api/fix", {
        method: "POST", headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ apply: false }),
      });
      assert.equal((await preview(handle.url)).status, 200);
      assert.equal((await preview("http://example.invalid")).status, 403);
      const crossSite = await fetch(handle.url + "/api/health", { headers: { "Sec-Fetch-Site": "cross-site" } });
      assert.equal(crossSite.status, 403);
      const unexpectedHost = await new Promise<number | undefined>((resolve, reject) => {
        http.get(handle.url + "/api/health", { headers: { Host: "example.invalid" } }, (response) => {
          response.resume();
          resolve(response.statusCode);
        }).on("error", reject);
      });
      assert.equal(unexpectedHost, 403);

      // GET /api/report
      const repRes = await fetch(`${handle.url}/api/report`);
      assert.equal(repRes.status, 200);
      const rep = (await repRes.json()) as { summary: { grade: string; score: number } };
      assert.equal(rep.summary.grade, "A");
      assert.equal(rep.summary.score, 100);

      // GET /api/rules
      const rulesRes = await fetch(`${handle.url}/api/rules`);
      assert.equal(rulesRes.status, 200);
      const rules = (await rulesRes.json()) as unknown[];
      assert.ok(rules.length >= 40);

      // POST /api/scan
      const scanRes = await fetch(`${handle.url}/api/scan`, { method: "POST", body: "{}" });
      assert.equal(scanRes.status, 200);

      // POST /api/check (clean local target)
      const checkOk = await fetch(`${handle.url}/api/check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: dir }),
      });
      assert.equal(checkOk.status, 200);
      const checked = (await checkOk.json()) as { summary: { verdict: string } };
      assert.equal(checked.summary.verdict, "SAFE");

      // POST /api/check (missing target -> 400)
      const checkBad = await fetch(`${handle.url}/api/check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      assert.equal(checkBad.status, 400);

      // Unknown route -> 404
      const notFound = await fetch(`${handle.url}/api/does-not-exist`);
      assert.equal(notFound.status, 404);
    } finally {
      await handle.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
