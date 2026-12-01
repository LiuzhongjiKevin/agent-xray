import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { startUiServer } from "../index.js";

describe("live Web UI server (agent-xray ui)", () => {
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
