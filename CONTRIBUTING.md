# Contributing to `agent-xray`

Contributions are welcome — especially new detection rules, false-positive fixes, and support for additional AI coding harnesses!

## Local Development

```bash
npm install
npm run typecheck
npm test
node dist/cli.js --no-color
```

## Adding a Detection Rule

1. Define the rule metadata (with OWASP Agentic Top 10 and CWE mapping) in `src/rules.ts`.
2. Implement the detection logic and context-awareness guards in `src/analyzers.ts`.
3. Add both a **positive test case** (malicious fixture caught) and a **negative regression test** (benign docs/examples NOT flagged) in `src/test/agent-xray.test.ts`.
4. Run `npm test` and test against at least one real-world skill repository via `node dist/cli.js check <owner/repo>`.

## Zero Runtime Dependency Policy

`agent-xray` intentionally maintains `"dependencies": {}` in `package.json`. Please use built-in Node.js modules (`node:fs`, `node:crypto`, `node:zlib`, native `fetch`, etc.) rather than adding runtime dependencies.
