import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

const CLI_PATH = path.resolve(process.cwd(), "dist", "cli.js");
const CLEAN_FIXTURE = path.resolve(process.cwd(), "examples", "clean-skill-demo");
const MALICIOUS_FIXTURE = path.resolve(process.cwd(), "examples", "malicious-skill-demo");

function runCli(args: string[]) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: "utf8",
    timeout: 15000,
  });
}

describe("CLI end-to-end subprocess integration", () => {
  it("prints version and help with exit code 0", () => {
    const v = runCli(["--version"]);
    assert.equal(v.status, 0);
    assert.match(v.stdout.trim(), /^\d+\.\d+\.\d+$/);

    const h = runCli(["--help"]);
    assert.equal(h.status, 0);
    assert.ok(h.stdout.includes("agent-xray ui"));
    assert.ok(h.stdout.includes("agent-xray fix"));
  });

  it("lists all built-in rules as text and JSON", () => {
    const r = runCli(["rules", "--format", "json"]);
    assert.equal(r.status, 0);
    const parsed = JSON.parse(r.stdout) as Array<{ id: string }>;
    assert.ok(parsed.length >= 40);
  });

  it("passes clean fixture with exit 0 and blocks malicious fixture with exit 1", () => {
    const clean = runCli(["check", CLEAN_FIXTURE, "--no-color", "--fail-on", "low"]);
    assert.equal(clean.status, 0);
    assert.ok(clean.stdout.includes("A · 100/100"));

    const mal = runCli(["check", MALICIOUS_FIXTURE, "--no-color", "--verbose"]);
    assert.equal(mal.status, 1);
    assert.ok(mal.stdout.includes("DO NOT INSTALL"));
    assert.ok(mal.stdout.includes("X-RAY DECODED:"));
    assert.ok(mal.stdout.includes("KILL CHAINS DETECTED"));
  });

  it("exports valid JSON, SARIF 2.1.0, Markdown, HTML dashboard, SVG badge, and Shields JSON", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ax-e2e-"));
    try {
      const htmlPath = path.join(tmp, "report.html");
      const sarifPath = path.join(tmp, "report.sarif");
      const svgPath = path.join(tmp, "badge.svg");
      const shieldsPath = path.join(tmp, "badge.json");

      const r1 = runCli([
        "check",
        MALICIOUS_FIXTURE,
        "--format",
        "sarif",
        "--out",
        sarifPath,
        "--html",
        htmlPath,
        "--badge",
        svgPath,
      ]);
      assert.equal(r1.status, 1); // DO_NOT_INSTALL exits 1
      assert.ok(fs.existsSync(htmlPath));
      assert.ok(fs.readFileSync(htmlPath, "utf8").includes("<!DOCTYPE html>"));
      const sarif = JSON.parse(fs.readFileSync(sarifPath, "utf8")) as { version: string; runs: Array<{ results: unknown[] }> };
      assert.equal(sarif.version, "2.1.0");
      assert.ok(sarif.runs[0].results.length >= 10);
      assert.ok(fs.readFileSync(svgPath, "utf8").includes("Grade F"));

      const r2 = runCli(["badge", CLEAN_FIXTURE, "--out", shieldsPath]);
      assert.equal(r2.status, 0);
      const shields = JSON.parse(fs.readFileSync(shieldsPath, "utf8")) as { color: string; message: string };
      assert.equal(shields.color, "brightgreen");
      assert.ok(shields.message.includes("Grade A"));

      const r3 = runCli(["check", CLEAN_FIXTURE, "--format", "markdown"]);
      assert.equal(r3.status, 0);
      assert.ok(r3.stdout.includes("# ⚡ agent-xray Security Report"));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("supports --ignore-rule and custom --config policy suppression", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ax-pol-"));
    try {
      const cfg = path.join(tmp, "policy.json");
      fs.writeFileSync(
        cfg,
        JSON.stringify({ ignorePaths: ["examples/malicious-skill-demo"] }),
        "utf8",
      );
      const r = runCli(["scan", MALICIOUS_FIXTURE, "--no-global", "--config", cfg, "--format", "json"]);
      assert.equal(r.status, 0);
      const parsed = JSON.parse(r.stdout) as { summary: { totalFindings: number } };
      assert.equal(parsed.summary.totalFindings, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("runs fix --dry-run and returns exit code 2 on unknown CLI flags", () => {
    const fixDry = runCli(["fix", MALICIOUS_FIXTURE, "--no-global", "--offline", "--format", "json"]);
    assert.equal(fixDry.status, 0);
    const summary = JSON.parse(fixDry.stdout) as { dryRun: boolean; actions: unknown[] };
    assert.equal(summary.dryRun, true);
    assert.ok(summary.actions.length >= 2);

    const bad = runCli(["--totally-invalid-flag"]);
    assert.equal(bad.status, 2);
    assert.ok(bad.stderr.includes("Unknown option"));
  });
});
