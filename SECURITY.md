# Security Policy

## Scope & Guarantee

`agent-xray` is a **read-only static & structural security analyzer**:
- It has **zero runtime npm dependencies**.
- `agent-xray check` extracts remote GitHub/npm tarballs via a pure-Node `node:zlib` tar parser that rejects path traversal (`..`) and skips symlinks/hardlinks, and **never executes** `npm install`, lifecycle hooks, or target scripts.
- All outputs automatically redact detected API keys and bearer tokens so audit reports do not leak local credentials.
- Network requests occur **only** when you explicitly invoke `agent-xray check <remote-url>` or opt into `--llm`.

## Reporting a Vulnerability or Bypass

If you discover a scanner evasion technique, parser vulnerability, or false negative in `agent-xray`:
1. Please open a private GitHub Security Advisory (or email the maintainer via GitHub profile) with a minimal, harmless reproduction fixture.
2. We aim to acknowledge reports within 48 hours and publish a regression test with every fix.
