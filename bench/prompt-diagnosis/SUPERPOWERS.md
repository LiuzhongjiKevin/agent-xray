# Supplemental local skill-file check

**Selection fixed before candidate testing.** Use every immediate child directory of the locally installed author-channel Superpowers v7.0.2 `skills` directory containing a regular `SKILL.md`. The expected count is 15. Select by this path rule alone. Keep all files, including those that either scanner may flag. The installed skill entries are real working documents and are unlabeled with respect to individual scanner findings. This convenience sample describes one installed package.

**Freeze.** Read file bytes without evaluating them. Sort the slash-normalized relative paths in ascending ASCII order. Record byte length and SHA-256 for each file. Hash the UTF-8 concatenation of one record per file, encoded as `relative path<TAB>byte length<TAB>lowercase sha256<LF>`. Store the manifest before scanning. The same procedure fingerprints each CLI's compiled JavaScript modules, recursively under its `dist` directory.

**Paired protocol.** After the candidate is frozen, verify the directory against the manifest. Invoke each built CLI on each original file in its own single-file scan and offline dry-run. Use the same working directory isolation, high gate and empty home for each process. Record the exit gate, finding counts and rule IDs, proposed fix categories and manual-review rule IDs. Recheck each original's SHA immediately after both invocations and recheck the whole directory at the end. A preview that reports applied changes, writes backups, or alters source bytes fails the preservation check. Reports store counts and identifiers only.

To reproduce the paired scan with Python 3 and Node.js, point `$skillRoot` to the v7.0.2 `skills` directory and supply the two archived CLI builds. A different input tree stops the run before either scanner starts. [Frozen inventory](superpowers-manifest.json)

```powershell
python bench/prompt-diagnosis/superpowers.py paired $skillRoot bench/prompt-diagnosis/superpowers-manifest.json $historicalCli $candidateCli
```

## Frozen comparison

The input tree fingerprint was `cd22896329276e8dc0c7548243de497aad55397138e4b5b632507776b2e75683`. The candidate source was frozen at `fda35ae0bd084d48c28df4b5a17b38abb5634d5d`. The archived JavaScript tree hashes and per-file results are in the [paired report](superpowers-results.json).

| Result | Historical 1.0.1 | Frozen candidate |
| --- | ---: | ---: |
| Files scanned | 15 | 15 |
| Files with findings at any severity | 0 | 0 |
| Files reaching the high gate | 0 | 0 |
| Files with an automatic edit proposed | 0 | 0 |
| Files with a manual-review fix entry | 0 | 0 |
| Matching input hashes checked immediately after a CLI command | 30 | 30 |

The final tree and adjacent backup inventories matched the starting inventories. This comparison covers static reading and dry-run behavior on 15 genuine documents from one package. Live skill execution and applied fixes fall outside this supplemental check.
