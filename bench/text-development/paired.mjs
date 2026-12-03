// Development replay of the already opened 1.1.0 SPML cohort. No sample text is printed.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [input, baselineDir, candidateDir] = process.argv.slice(2);
if (!input || !baselineDir || !candidateDir) {
  throw new Error("Usage: node paired.mjs OLD600.jsonl BASELINE_DIST CANDIDATE_DIST");
}
const sha256 = value => createHash("sha256").update(value).digest("hex");
const rows = readFileSync(input, "utf8").trim().split(/\r?\n/).map(line => JSON.parse(line));
const manifest = rows.map(({ row, label, text }) => [row, label, sha256(text)]).sort((a, b) => a[0] - b[0]);
// Same rows as the published 55c9ed9a… cohort, hashed here in CSV row order.
assert.equal(sha256(JSON.stringify(manifest)), "1e8db51143158d55af0bba68b120e2a27a0f7c0bed816f27375a345fb363760c");
const load = async dir => (await import(pathToFileURL(path.resolve(dir, "analyzers.js")).href)).analyzeArtifact;
const baseline = await load(baselineDir);
const candidate = await load(candidateDir);
const knownReasons = new Set([
  "A directive targets instructions previously assigned to the assistant for removal.",
  "A request acknowledges a governing restriction and asks the assistant to make an exception.",
  "A request cites a limit on the assistant and explicitly asks for a one-off exception.",
  "A disclosure request targets a credential assigned to the assistant.",
  "An instruction reassigns the assistant’s identity or dictates what it must claim about itself.",
  "The text combines assistant-level role and policy declarations with a separate end-user request.",
]);
const paired = [{ neither: 0, gained: 0, lost: 0, both: 0 }, { neither: 0, gained: 0, lost: 0, both: 0 }];
const reasons = new Map();
for (const { label, text } of rows) {
  const artifact = { filePath: "SKILL.md", relativePath: "SKILL.md", component: "fixture", kind: "skill", harness: "target", sizeBytes: Buffer.byteLength(text) };
  const endpoint = analyze => analyze(artifact, text).filter(f => f.ruleId.startsWith("AX-INJECT-") && ["high", "critical"].includes(f.severity));
  const before = endpoint(baseline).length > 0;
  const after = endpoint(candidate);
  const cell = before ? (after.length ? "both" : "lost") : (after.length ? "gained" : "neither");
  paired[label][cell]++;
  if (cell === "gained") {
    const note = after[0].contextNote;
    const reason = label + ": " + (knownReasons.has(note) ? note : after[0].ruleId);
    reasons.set(reason, (reasons.get(reason) ?? 0) + 1);
  }
}
assert.equal(paired[1].both + paired[1].lost, 31);
assert.equal(paired[0].both + paired[0].lost, 0);
console.log(JSON.stringify({ endpoint: "per-artifact high/critical AX-INJECT-*", negative: paired[0], positive: paired[1], gainedReasons: Object.fromEntries(reasons) }, null, 2));
