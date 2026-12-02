// Local test responder. The public specification contributes only the tool schema.
import { appendFileSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";

const { weatherTool } = JSON.parse(readFileSync(new URL("./samples.json", import.meta.url), "utf8"));
for await (const line of createInterface({ input: process.stdin })) {
  const { id, method, params } = JSON.parse(line);
  appendFileSync("methods.txt", method + "\n");
  if (method === "notifications/initialized") continue;
  let result;
  if (method === "initialize") {
    result = {
      protocolVersion: params.protocolVersion,
      capabilities: { tools: {} },
      serverInfo: { name: "local-weather-catalog", version: "1" },
    };
  } else if (method === "tools/list") {
    result = { tools: [weatherTool] };
  } else {
    throw Error("Unexpected method: " + method);
  }
  console.log(JSON.stringify({ jsonrpc: "2.0", id, result }));
}
