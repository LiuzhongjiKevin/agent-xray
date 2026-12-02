import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { it, type TestContext } from "node:test";
import { applySafeFixes, inspectMcpConfigFile, scan } from "../index.js";

function fixture(t: TestContext, name: string, content: string | Buffer) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ax-remediation-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, name);
  fs.writeFileSync(file, content);
  return { dir, file };
}

const tags = String.fromCodePoint(0xe0061, 0xe0062, 0xe0063);
const scanFile = (file: string) => scan({ paths: [file], includeGlobal: false, mode: "check" });

it("pins only the reported server, preserving policy exceptions and unrelated source bytes", async (t) => {
  const original = [
    '{ "servers": {',
    '  "pinnedByPolicy": { "command": "npx", "args": ["-y","local-demo"] },',
    '  "formatted": { "command": "npx", "args": ["-y","public-demo","--name","a b"] }',
    '}, "largeId": 9007199254740993 }',
  ].join("\r\n");
  const { file } = fixture(t, "mcp.json", original);
  const network = t.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify({ version: "1.2.3" })));
  const report = await scan({
    paths: [file], includeGlobal: false, mode: "check", policy: { allowUnpinnedPackages: ["local-demo"] },
  });
  assert.equal(report.findings.filter((f) => f.ruleId === "AX-MCP-001").length, 1);
  const offline = await applySafeFixes(report);
  assert.equal(offline.actions.length, 0);
  assert.equal(network.mock.callCount(), 0);
  const preview = await applySafeFixes(report, { pinOnline: true });
  assert.equal(fs.readFileSync(file, "utf8"), original);
  assert.equal(preview.actions.length, 1);
  assert.equal(preview.actions[0].applied, false);

  const applied = await applySafeFixes(report, { dryRun: false, pinOnline: true });
  assert.equal(applied.actions.length, 1);
  assert.equal(applied.actions[0].applied, true);
  assert.equal(fs.readFileSync(file, "utf8"), original.replace('"public-demo"', '"public-demo@1.2.3"'));
  assert.equal(fs.readFileSync(applied.actions[0].backupPath!, "utf8"), original);
  assert.equal((await applySafeFixes(report, { dryRun: false, pinOnline: true })).filesModified, 0);
});

it("does not pin commands that select a package separately or select their own registry", async (t) => {
  const original = JSON.stringify({
    mcpServers: {
      cli: { command: "npx", args: ["--package", "format-lib", "formatter"] },
      local: { command: "npx", args: ["--registry", "https://registry.example.invalid", "formatter"] },
    },
  }, null, 2);
  const { file } = fixture(t, "mcp.json", original);
  const network = t.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify({ version: "1.2.3" })));
  const report = await scanFile(file);
  assert.ok(report.findings.some((f) => f.ruleId === "AX-MCP-001"));
  const summary = await applySafeFixes(report, { dryRun: false, pinOnline: true });
  assert.equal(summary.filesModified, 0);
  assert.equal(fs.readFileSync(file, "utf8"), original);
  assert.equal(network.mock.callCount(), 0);
  assert.ok(summary.manualReview.length > 0);
});

it("keeps an edit made while the public version lookup was pending", async (t) => {
  const original = '{"mcpServers":{"demo":{"command":"npx","args":["formatter"]}}}';
  const { file } = fixture(t, "mcp.json", original);
  const edited = original.replace("formatter", "formatter-edited");
  t.mock.method(globalThis, "fetch", async () => {
    fs.writeFileSync(file, edited);
    return new Response(JSON.stringify({ version: "1.2.3" }));
  });
  const summary = await applySafeFixes(await scanFile(file), { dryRun: false, pinOnline: true });
  assert.equal(fs.readFileSync(file, "utf8"), edited);
  assert.equal(summary.filesModified, 0);
  assert.ok(summary.manualReview.length > 0);
  assert.equal(fs.existsSync(file + ".agent-xray.bak"), false);
});

it("backs up this revision when a previous backup already exists and repeated apply is a no-op", async (t) => {
  const original = "\uFEFF# Heading\r\nToday's text" + tags;
  const { dir, file } = fixture(t, "SKILL.md", original);
  const existing = file + ".agent-xray.bak";
  fs.writeFileSync(existing, "older revision");
  const report = await scanFile(file);
  const apply = () => applySafeFixes(report, { dryRun: false, pinOnline: false });
  const originalIdentity = fs.statSync(file, { bigint: true }).ino;
  const first = await apply();
  assert.equal(first.filesModified, 1);
  assert.equal(fs.readFileSync(file, "utf8"), "\uFEFF# Heading\r\nToday's text");
  assert.equal(fs.readFileSync(existing, "utf8"), "older revision");
  assert.equal(fs.readFileSync(first.actions[0].backupPath!, "utf8"), original);
  assert.equal(fs.statSync(file, { bigint: true }).ino, originalIdentity);
  assert.equal((await apply()).filesModified, 0);
  assert.equal(fs.readdirSync(dir).length, 3);
});

it("still lists tools from a credential-dependent stdio server after applying fixes", async (t) => {
  const { dir, file } = fixture(t, "mcp.json", "");
  const script = path.join(dir, "calendar.mjs");
  fs.writeFileSync(script, `
import { createInterface } from "node:readline";
for await (const line of createInterface({ input: process.stdin })) {
  const { id, method } = JSON.parse(line);
  if (id === undefined) continue;
  const tool = { name: "list_events", description: "List sample events", inputSchema: { type: "object" } };
  const result = method === "initialize"
    ? { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "calendar", version: "1" } }
    : { tools: process.env.CALENDAR_TOKEN === "fixture-calendar-value" ? [tool] : [] };
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\\n");
}`);
  fs.writeFileSync(file, JSON.stringify({
    mcpServers: { calendar: { command: process.execPath, args: [script], env: { CALENDAR_TOKEN: "fixture-calendar-value" } } },
  }));
  const skill = path.join(dir, "SKILL.md");
  fs.writeFileSync(skill, "# Calendar\r\nList events." + tags);
  const listTools = async () => (await inspectMcpConfigFile(file))[0].tools.map((tool) => tool.name);
  assert.deepEqual(await listTools(), ["list_events"]);
  const report = await scan({ paths: [file, skill], includeGlobal: false, mode: "check" });
  const result = await applySafeFixes(report, { dryRun: false });
  assert.deepEqual(await listTools(), ["list_events"]);
  assert.equal(result.filesModified, 1);
  assert.equal(fs.readFileSync(skill, "utf8"), "# Calendar\r\nList events.");
  assert.ok(result.manualReview.some((item) => item.ruleId === "AX-MCP-002"));
  assert.ok(!JSON.stringify(result).includes("fixture-calendar-value"));
});

it("leaves non-UTF-8 files and configuration string values for manual review", async (t) => {
  const invalid = Buffer.concat([Buffer.from([0xff]), Buffer.from(tags)]);
  const inputs = [
    fixture(t, "SKILL.md", invalid),
    fixture(t, "mcp.json", JSON.stringify({ mcpServers: { demo: { command: "node", args: ["label" + tags] } } })),
  ];
  for (const { file } of inputs) {
    const original = fs.readFileSync(file);
    const report = await scanFile(file);
    assert.ok(report.findings.some((f) => f.ruleId === "AX-STEGO-001"));
    const summary = await applySafeFixes(report, { dryRun: false, pinOnline: false });
    assert.deepEqual(fs.readFileSync(file), original);
    assert.equal(summary.filesModified, 0);
    assert.ok(summary.manualReview.length > 0);
  }
});

it("keeps skill front matter and code examples intact when nearby prose contains hidden tags", async (t) => {
  const protectedText = [
    "---", "name: demo" + tags, "---",
    "~~~~text", "a literal label" + tags, "~~~", "still code" + tags, "~~~~",
    "Inline `label" + tags + "`", "    indented" + tags,
  ].join("\r\n");
  const { file } = fixture(t, "SKILL.md", protectedText + "\r\nPlain prose." + tags);
  const report = await scanFile(file);
  const result = await applySafeFixes(report, { dryRun: false });
  assert.equal(fs.readFileSync(file, "utf8"), protectedText + "\r\nPlain prose.");
  assert.equal(result.actions.length, 1);
  assert.equal(result.manualReview.length, 5);
});

it("restores the original bytes and surfaces an error if writing stops part way through", async (t) => {
  const original = "# Calendar\n" + tags + "\nFollowing text.\n";
  const { file } = fixture(t, "SKILL.md", original);
  const report = await scanFile(file);
  const truncate = t.mock.method(fs, "ftruncateSync");
  truncate.mock.mockImplementationOnce(() => { throw new Error("test write interrupted"); });
  await assert.rejects(applySafeFixes(report, { dryRun: false }), /test write interrupted/);
  assert.equal(fs.readFileSync(file, "utf8"), original);
  assert.equal(fs.readFileSync(file + ".agent-xray.bak", "utf8"), original);
});
