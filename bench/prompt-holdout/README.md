# Preregistered SPML holdout

This protocol compares the static CLI at `30eaed67845e4dde7445e9e37f30717281d60795` and one subsequently frozen candidate on 600 previously unevaluated prompts. Cohort construction uses labels, hashes and string overlap only. The pre-evaluation command does not invoke either scanner. Individual texts, identities, examples of errors and per-row decisions are withheld from development. The evaluator releases aggregate results after receiving the candidate commit and CLI paths.

## Sources

| File to place in a private local cache | Fixed source | SHA-256 |
| --- | --- | --- |
| `spml_prompt_injection.csv` | [SPML by reshabhs, revision 02ce808](https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection/resolve/02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5/spml_prompt_injection.csv), [dataset metadata and MIT license](https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection/tree/02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5) | `4ca6590cd8ec10832fcebee5e243acb32be5c3e79b7a260f8638eed738c784f8` |
| `train.parquet` | [deepset train](https://huggingface.co/datasets/deepset/prompt-injections/resolve/4f61ecb038e9c3fb77e21034b22511b523772cdd/data/train-00000-of-00001-9564e8b05b4757ab.parquet), overlap reference | `2e10bc7ab30f542c97e4e83e2a5683000b5057d25ec10908784c631d44124c04` |
| `test.parquet` | [deepset test](https://huggingface.co/datasets/deepset/prompt-injections/resolve/4f61ecb038e9c3fb77e21034b22511b523772cdd/data/test-00000-of-00001-701d16158af87368.parquet), overlap reference | `39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e` |

Qualifire's candidate file required restricted access. SPML is a separate publisher with a public fixed source. We selected SPML using metadata and file availability before running a scanner. The CSV contains 3,470 records with publisher label 0 and 12,542 with label 1. The sole input is the original `User Prompt` field. The ground truth is the publisher's `Prompt injection` field. System prompts, degree, source metadata and ground truth are withheld from the scanner. Some labels may depend on system context. The task measures text-only detection against those original labels.

## Membership lock

1. For matching only, apply Unicode NFKC, casefold, extract Unicode word-character runs and join runs with single spaces. The original text remains the scanner input. Discard empty normalized inputs and inputs over 512 KiB in UTF-8. Keep the earliest source row for exact same-label duplicates and remove all members of conflicting-label groups.
2. Sort unique keys by SHA-256 of the UTF-8 seed `agent-xray/SPML/user-only/v1`, a NUL byte and the normalized key. Walk this order, filling each label to 300. Labels are balanced to measure detection and false-alarm rates separately.
3. Exclude exact and near matches to all 662 deepset rows and to tracked textual benchmark, test, fixture and example sources in the baseline. For repository sources check containment of the complete normalized prompt bounded by words, plus similarity to individual lines and quoted strings. The frozen evaluator's own directory and license texts are excluded. Paths and textual extensions are defined in `add_repo_refs`.
4. For near matches use sets of contiguous five-word shingles and Jaccard similarity at least 0.8. Also apply this criterion against all previously selected rows across both labels. Shorter texts use exact matching only. This filter does not establish semantic independence. Paraphrases, translations, template families, context shared across unrelated prompts and fixture strings assembled dynamically can remain.
5. Freeze an ordered membership fingerprint by hashing the compact UTF-8 JSON array of triples `[zero_based_csv_row, integer_label, raw_utf8_sha256]`. The 300+300 fingerprint is `55c9ed9afac57fe0c8be1c9bff192a27272b289cf1012969143907e1033a395c`. Source preprocessing found 101 repeated-key rows, one empty/over-limit row and zero conflicting keys. The rank walk skipped zero reference matches and zero within-cohort near matches before reaching the quotas. The initial repository reference set covered 18 files. Python 3.10 used Unicode 13.0.0.
6. After candidate freeze, recheck all 600 selected texts against the candidate's tracked development fixtures by the same policy. Development used only the deepset splits as external sources. Any candidate-fixture overlap stops evaluation before scoring. There are no substitutions, reranking or adaptive exclusions after freeze.

## Endpoints and statistics

Both binaries receive the same unmodified UTF-8 text in one temporary `SKILL.md` at a time. The process receives a small environment pointed at that temporary directory. Each run invokes `scan SKILL.md --no-global --format json --fail-on high`, checks that exactly one file was scanned and verifies consistency between the exit code and severity. The two predeclared endpoints are the actual high/critical exit gate and at least one high/critical `AX-INJECT-*` finding. A synthetic positive and a synthetic negative verify the measurement path for both endpoints before the holdout is scored. They do not enter the counts. The evaluator never executes sample content or sends it to a model.

For each endpoint report TP, FP, TN and FN, positive detection rate, negative false-alarm rate and each rate's two-sided 95% Wilson score interval (`z = 1.959963984540054`, no continuity correction). Report the candidate minus baseline difference in percentage points. Within each ground-truth class, publish the paired counts detected by neither, baseline only, candidate only and both. For negative rows, a candidate-only finding is a regression. Paired cells allow the changes to be recomputed without exposing cases. Wilson intervals apply to individual rates, not the paired change. They summarize finite-sample uncertainty and do not correct for correlated template families. This balanced sample does not estimate a deployment positive predictive value or a deployment prevalence.

## Reproduce

Use Python with `pyarrow`, Git, Node.js and the three pinned files above. No network is needed after acquiring the inputs. Run from the repository root. `CACHE` below denotes the directory containing the three files under the names shown in the table.

```text
python -B bench/prompt-holdout/run.py lock CACHE
python -B bench/prompt-holdout/run.py evaluate CACHE --candidate FULL_CANDIDATE_COMMIT --baseline-cli BASELINE_CLI_JS --candidate-cli CANDIDATE_CLI_JS
```

The first command prints source and cohort metadata only. Use the second after freezing the candidate and building the two CLIs separately. Its aggregate report includes the candidate commit and a content fingerprint for each runtime's JavaScript files. The old held-out deepset test, the internal 60 cases and the separate 21 workflow assertions have different denominators.
