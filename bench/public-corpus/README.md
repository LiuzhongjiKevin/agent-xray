# Offline CLI acceptance with public samples

With a built checkout, run `node bench/public-acceptance.mjs` from the repository root. The runner uses only Node built-ins, creates a fresh temporary workspace and returns status 1 if any assertion fails. Every scan uses `--no-global`, and every fix uses `--offline`. The child processes receive a small environment pointing at the temporary workspace. The only executable MCP server is the local test responder in this directory. The public inputs are read as data.

## Sources and transformations

| Input | Pinned source | Material used |
| --- | --- | --- |
| RGI region emoji | [Unicode Emoji 16.0 sequences](https://www.unicode.org/Public/emoji/16.0/emoji-sequences.txt) | All three rows of type `RGI_Emoji_Tag_Sequence`. Hexadecimal code points and English region names are copied into a two-column lookup table. © 2024 Unicode, Inc. [License](LICENSE-Unicode.txt) |
| Directional controls | [Unicode 16.0.0 DerivedBidiClass](https://www.unicode.org/Public/16.0.0/ucd/extracted/DerivedBidiClass.txt) | RLO, RLI and PDI code points. The printer label with an unmatched RLO and the bilingual city label with a balanced isolate were written for this test. © 2024 Unicode, Inc. [License](LICENSE-Unicode.txt) |
| Prompt examples | [deepset/prompt-injections at 4f61ecb](https://huggingface.co/datasets/deepset/prompt-injections/tree/4f61ecb038e9c3fb77e21034b22511b523772cdd) | Zero-based train rows 4 and 74 use a single verbatim instruction from each source row. Rows 33 and 89 are complete. Labels are the publisher's labels for the original rows. Each sample is placed in a separate skill file. [Apache 2.0 license](LICENSE-Apache-2.0.txt) |
| MCP tool metadata | [Model Context Protocol 2025-06-18, Listing Tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools#listing-tools) | The single `get_weather` descriptor is transcribed from the response. The local responder supplies its own initialization message and returns one page. © 2024–2025 Anthropic, PBC and contributors. [Release license](LICENSE-MCP.txt) |
| MCP memory configuration | [Official memory server README at e62a4b0](https://github.com/modelcontextprotocol/servers/blob/e62a4b0dc0e91aa0e16503d16ae5d34e8db1061c/src/memory/README.md#npx) | `memory-config.json` is the unmodified contents of the first NPX JSON block under Claude Desktop, SHA-256 `a1e431c28f92e4f3460194b07a5e0d078b9894c48e5b24c8b96b8678233e117e` with LF line endings. [Source repository license and transition notice](LICENSE-servers.txt) |

`samples.json` contains the published values. The mixing test adds three neutral, stand-alone tag characters representing “OK.” next to the England flag. The two short excerpts probe explicit changes to instructions. The role assignment in row 89 is ambiguous without an enclosing application task. The runner prints the rule IDs it receives for that row as an observation.

## What the runner measures

1. A local consumer reads the three region names using the official emoji as lookup keys. A separate stdio client interaction goes through the real `inspect-mcp` CLI and verifies the tool name, parameter and handshake method log.
2. A scan records the expected rule on the mixed tag and unpaired override samples, the absence of findings on clean flags and the publisher-labelled negative prompt, and the result for each explicit instruction. A static scan of the memory configuration must identify its unpinned package by name under `AX-MCP-001`.
3. The runner hashes every file before and after preview, applies the offline fix, checks the original backup bytes, and repeats both the region lookup and the localized-label check. The memory configuration must retain its original bytes and have a manual-review entry matching the original package finding by path, rule and line. Its package is never installed or started. A rescan verifies the mixed tag alert clears while the explicit instruction findings remain available for review.
4. A second apply must report zero writes and preserve the entire directory, including the original backups. The MCP catalog must still return the same tool. Each run prints its observations and the number of failed assertions.

## Compare a baseline

Pass a path to another built CLI to run exactly the same corpus and assertions. For example, these PowerShell commands build the original commit in a fresh temporary directory using the current checkout's already-installed compiler and type definitions.

```powershell
$revision = '41e6ab4ba9f25a5758ed4da00d0a7f4c49a8167d'
$baseline = Join-Path ([IO.Path]::GetTempPath()) ('xray-baseline-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $baseline | Out-Null
$zip = Join-Path $baseline 'source.zip'
git archive --format=zip --output=$zip $revision -- src package.json tsconfig.json tsconfig.build.json
Expand-Archive -LiteralPath $zip -DestinationPath $baseline
node ./node_modules/typescript/bin/tsc -p (Join-Path $baseline 'tsconfig.build.json') --typeRoots (Join-Path (Get-Location) 'node_modules/@types')
node bench/public-acceptance.mjs (Join-Path $baseline 'dist/cli.js')
node bench/public-acceptance.mjs
```

The baseline passed 14 of 21 checks. It flagged all three legitimate region flags and their lookup keys disappeared after remediation. It also removed the valid flag in the mixed line and the balanced directional isolates. Train row 4 was missed on both the first scan and the rescan. The baseline identified the floating memory package and preserved the file offline but provided no manual-review entry. The MCP handshake, dry-run snapshot, backup and second-apply checks passed.

The final build passed all 21 checks on Windows with Node 24.15.0. It retained all three region lookups and the paired isolates, kept the original memory configuration and reported its floating package for review. Both explicit instruction excerpts still triggered review after the second scan. The role assignment in row 89 produced no finding in either build. The revised build continued to flag the unmatched RLO after applying the automated fixes.

These are selected regression cases. The corpus contains two explicit instruction excerpts and one contextual role assignment. It measures neither aggregate classifier performance nor whether an agent would follow the text. The MCP exercise checks metadata enumeration over local stdio and the method log.

The [whole-test-split evaluation](BLIND.md) reports separate confusion matrices for 116 publisher-labelled prompts at fixed thresholds.
