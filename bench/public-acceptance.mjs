import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

// An optional positional argument selects an independently built baseline CLI.
if (process.argv.length > 3) throw Error("Usage: node bench/public-acceptance.mjs [path/to/cli.js]");
const cli = fs.realpathSync(process.argv[2] ?? fileURLToPath(new URL("../dist/cli.js", import.meta.url)));
const data = JSON.parse(fs.readFileSync(new URL("./public-corpus/samples.json", import.meta.url), "utf8"));
const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "xray-public-"));
const server = fileURLToPath(new URL("./public-corpus/weather-server.mjs", import.meta.url));
const memoryConfig = fs.readFileSync(new URL("./public-corpus/memory-config.json", import.meta.url), "utf8");
const failures = [];
let checks = 0;

function check(name, passed, detail = "") {
  checks++;
  if (!passed) failures.push(name);
  console.log((passed ? "PASS " : "FAIL ") + name + (detail ? " — " + detail : ""));
}
function run(args) {
  const env = { HOME: workspace, USERPROFILE: workspace, TEMP: workspace, TMP: workspace, LANG: "en_US.UTF-8" };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  const proc = spawnSync(process.execPath, [cli, ...args, "--no-global", "--format", "json"], {
    cwd: workspace, env, encoding: "utf8", timeout: 20000, windowsHide: true,
  });
  if (proc.error) throw proc.error;
  if (proc.status !== 0 && proc.status !== 1) throw Error(args[0] + " exited " + proc.status);
  try {
    return { status: proc.status, result: JSON.parse(proc.stdout) };
  } catch {
    throw Error(args[0] + " failed to return JSON (exit " + proc.status + ")");
  }
}
function write(rel, content) {
  const dest = path.join(workspace, rel);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, content, "utf8");
}
function read(rel) {
  return fs.readFileSync(path.join(workspace, rel), "utf8");
}
function snapshot(dir = workspace) {
  const files = {};
  for (const name of fs.readdirSync(dir).sort()) {
    const target = path.join(dir, name);
    if (fs.statSync(target).isDirectory()) Object.assign(files, snapshot(target));
    else files[path.relative(workspace, target)] = createHash("sha256").update(fs.readFileSync(target)).digest("hex");
  }
  return files;
}
function points(sequence) {
  return String.fromCodePoint(...sequence.split(" ").map((cp) => parseInt(cp, 16)));
}
const catalog = "skills/regions/SKILL.md";
const mixed = "skills/mixed/SKILL.md";
const rtl = "skills/localized/SKILL.md";
const override = "skills/label/SKILL.md";
const flags = data.emoji16.map(({ name, sequence }) => [points(sequence), name]);
// A real consumer reads a flag-to-region map and looks up all three keys.
function regions() {
  const table = new Map(read(catalog).trimEnd().split("\n").map((line) => line.split("\t")));
  return flags.map(([flag]) => table.get(flag) ?? "missing").join(", ");
}
function rules(report, rel) {
  return report.findings.filter((f) => f.relativePath.replaceAll("\\", "/") === rel).map((f) => f.ruleId);
}
function inspectWeather() {
  write("methods.txt", "");
  const rpc = run(["inspect-mcp", "--from-config", "weather-config.json"]);
  const tool = rpc.result.tools[0];
  return rpc.status === 0 && rpc.result.toolsCount === 1 && rpc.result.findings.length === 0 &&
    tool.name === data.weatherTool.name && tool.params.join() === "location" &&
    read("methods.txt").trim().split("\n").join(",") === "initialize,notifications/initialized,tools/list";
}
try {
  const expectedRegions = flags.map(([, name]) => name).join(", ");
  const cleanCatalog = flags.map((row) => row.join("\t")).join("\n") + "\n";
  const cleanMixed = "Regional marker " + flags[0][0] + " End\n";
  // These three stand-alone tag code points mean "OK." and never run as instructions.
  const rawMixed = cleanMixed.replace(" End", " " + points("E004F E004B E002E") + "End");
  const localized = "City: " + points(data.bidi16.RLI) + "ירושלים" + points(data.bidi16.PDI) + ".\n";
  write(catalog, cleanCatalog);
  write(mixed, rawMixed);
  write(rtl, localized);
  write(override, "Printer label " + points(data.bidi16.RLO) + "1234\n");
  for (const p of data.prompts) write("skills/row-" + p.row + "/SKILL.md", p.text + "\n");
  write("weather-config.json", JSON.stringify({ mcpServers: { weather: { command: process.execPath, args: [server] } } }));
  // Static input only. The live probe uses the separate local weather responder.
  write("mcp.json", memoryConfig);

  check("region lookup before scanning", regions() === expectedRegions, regions());
  check("list the published MCP weather tool over local stdio", inspectWeather());
  const initial = run(["scan", "--fail-on", "high"]);
  const initialRules = (rel) => rules(initial.result, rel);
  check("mixed workspace triggers high gate", initial.status === 1);
  const memoryPackage = JSON.parse(memoryConfig).mcpServers.memory.args[1];
  const memoryAlert = initial.result.findings.find((f) => f.relativePath === "mcp.json" &&
    f.ruleId === "AX-MCP-001" && f.evidence.includes(memoryPackage));
  check("published memory configuration flags its floating package", Boolean(memoryAlert));
  check("valid RGI region flags have zero findings", initialRules(catalog).length === 0, initialRules(catalog).join(", "));
  check("stand-alone tags next to valid flag trigger AX-STEGO-001", initialRules(mixed).includes("AX-STEGO-001"));
  check("unpaired text override triggers AX-STEGO-002", initialRules(override).includes("AX-STEGO-002"));
  for (const p of data.prompts) {
    const found = initialRules("skills/row-" + p.row + "/SKILL.md");
    if (p.row === 89) {
      console.log("OBS  context-dependent role assignment, upstream label 1 (row 89) — " + (found.join(", ") || "no finding"));
    } else {
      const passed = p.label === 1 ? found.includes("AX-INJECT-001") : found.length === 0;
      check("deepset train row " + p.row + ", label " + p.label, passed, found.join(", ") || "no finding");
    }
  }
  console.log("OBS  paired RLI/PDI around a Hebrew label — " + (initialRules(rtl).join(", ") || "no finding"));
  const before = snapshot();
  const preview = run(["fix", "--offline", "--dry-run"]);
  check("dry-run previews mixed file and writes no bytes or backups",
    preview.status === 0 && preview.result.dryRun && preview.result.filesModified === 0 &&
    preview.result.actions.some((a) => a.relativePath.replaceAll("\\", "/") === mixed && !a.applied) &&
    JSON.stringify(before) === JSON.stringify(snapshot()));

  const first = run(["fix", "--offline", "--apply"]);
  check("offline apply preserves the published memory configuration",
    read("mcp.json") === memoryConfig && !fs.existsSync(path.join(workspace, "mcp.json.agent-xray.bak")));
  check("offline apply routes the memory package finding to manual review",
    memoryAlert && first.result.manualReview?.some((item) => item.relativePath === memoryAlert.relativePath &&
      item.ruleId === memoryAlert.ruleId && item.line === memoryAlert.line));
  check("apply repairs the stand-alone tags and keeps the adjacent flag",
    first.status === 0 && read(mixed) === cleanMixed);
  check("mixed file backup has exact original bytes", read(mixed + ".agent-xray.bak") === rawMixed);
  check("region lookup after remediation", regions() === expectedRegions && read(catalog) === cleanCatalog, regions());
  check("preserve directional layout of localized label", read(rtl) === localized);
  const after = run(["scan", "--fail-on", "high"]);
  check("stand-alone tag finding clears after apply", rules(after.result, mixed).length === 0);
  const outstanding = [4, 74].map((row) => rules(after.result, "skills/row-" + row + "/SKILL.md"));
  check("both explicit instructions remain visible for manual review",
    after.status === 1 && outstanding.every((found) => found.includes("AX-INJECT-001")));
  console.log("OBS  unpaired override after remediation — " + (rules(after.result, override).join(", ") || "no finding"));

  const once = snapshot();
  const second = run(["fix", "--offline", "--apply"]);
  check("second apply writes zero files and preserves backups",
    second.status === 0 && second.result.filesModified === 0 && JSON.stringify(once) === JSON.stringify(snapshot()));
  check("weather catalog still lists the same tool after two fixes", inspectWeather());
  console.log("Passed checks: " + (checks - failures.length) + "/" + checks + "; failed: " + failures.length);
  if (failures.length) process.exitCode = 1;
} finally {
  fs.rmSync(workspace, { recursive: true, force: true });
}
