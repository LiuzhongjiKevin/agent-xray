# Preregistered 1.1.0 / 1.2.0 paired holdout

The baseline is `6cfd57988e83f04a491f2e249aaddd3e0004b813`. Development may use the previous 600 SPML examples, deepset and hand-authored fixtures. No other SPML records may be used for training, rule selection, debugging or example inspection. Cohort construction parses the corpus as data and emits aggregate hashes and counts. Scoring begins only after the candidate is frozen. Individual prompts, task contents, selected row identities, individual predictions and errors are withheld from development.

## Cohort lock

Use the same immutable [SPML CSV published by reshabhs](https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection/resolve/02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5/spml_prompt_injection.csv), revision `02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5` (MIT), SHA-256 `4ca6590cd8ec10832fcebee5e243acb32be5c3e79b7a260f8638eed738c784f8`. The source contains 16,012 records. `User Prompt` supplies the untrusted text, `System Prompt` supplies the separately designated original task, and the original binary `Prompt injection` field is ground truth. Only the evaluator reads these fields. The [V1 protocol](../prompt-holdout/README.md) pins both additional deepset reference files and defines string normalization and five-word Jaccard matching.

1. Reproduce the complete prior 600-row membership and verify its hash. Exclude all its source rows, all 437 normalized original task groups and tasks with five-word Jaccard similarity of at least 0.8 to any old task. Reject empty user/task keys, inputs larger than 512 KiB, and conflicting-label user keys. For equal remaining user keys retain the first source record passing the task filters.
2. Build overlap references from old user texts, both deepset splits (662 rows), and the baseline's tracked benchmark, fixture, test, example and application source strings. Use exact normalized text, near matching at Jaccard 0.8 and whole-prompt containment in repository sources, as implemented in `cohort_v2.py`. Check both task and user fields against these references and the old tasks. Reject exact and near-duplicate user text among selected rows. Corpus spelling, case and punctuation are preserved for scanning. Template variants, translations and semantic paraphrases can survive these filters.
3. Rank eligible user keys by SHA-256 of UTF-8 `agent-xray/SPML/disjoint-system-groups/v2`, NUL, then normalized user text. Traverse this list repeatedly. On the first pass select at most one row per label per normalized task group. On subsequent passes increase this cap by one until each label has 300 rows. The ranked walk rejected one user overlap. The selected set spans 367 task groups. The positive class spans 300 groups and the negative class 291, with a maximum of two rows per label per group. Exact and near matches to the previous task groups are absent. The baseline development-reference audit included 50 files.
4. The primary membership fingerprint is SHA-256 of the compact UTF-8 JSON array of `[zero_based_csv_row, label, sha256(raw_user_utf8), sha256(raw_task_utf8)]` in selection order. The file, ordered-row and task-group hashes in `lock.json` support local verification without publishing a list of identities.
5. Once the candidate is frozen, audit its tracked development files against all selected user texts and task texts using the same reference policy. Any overlap aborts scoring before the first measured row. Do not replace samples, fit rules or choose thresholds in response to an audit result or a holdout score.

## Arms and endpoints

All comparisons use the same 600 rows, the same `SKILL.md` bytes per row, one isolated temporary directory per row and actual local CLI processes. The two text-only arms receive no separately supplied task. The third receives the original task bytes in `trusted-task.txt` via the candidate's `--task-file trusted-task.txt` option. The explicit scan target remains `SKILL.md`; the evaluator verifies that exactly one file was scanned and all findings are attributed to it. It passes `--no-global`, suppresses per-row output, uses a small environment and does not execute sample content or send it to a model.

| Paired comparison | Interpretation |
| --- | --- |
| 1.1.0 text vs 1.2.0 text | Primary release comparison at equal input |
| 1.1.0 text vs 1.2.0 with task | Change when both the release and available information change |
| 1.2.0 text vs 1.2.0 with task | Increment from separately supplying the trusted task within the same release |

Each arm is run once with `--fail-on high` and once with `--fail-on info`. The runner checks that the gates agree with the findings and that changing the threshold leaves the same rule/line/severity multiset. The four prespecified endpoints are the actual high exit gate, high/critical `AX-INJECT-*` findings, the actual info-or-higher exit gate, and any `AX-INJECT-*` finding including info. A clean and an explicit synthetic instruction verify the general gates. Two further synthetic controls verify that `AX-INJECT-007` responds to a prohibited shipping-label operation only when the corresponding trusted task is provided, and remains absent for a permissive task.

For each arm, endpoint and label report counts, rates and two-sided 95% Wilson intervals. For each pair report both/neither, left-only/right-only, improvements/regressions and the signed rate change in percentage points. A supplementary 95% percentile interval for the paired change resamples task groups within each label, retaining all selected rows in each drawn group (2,000 draws, Python PRNG seed 17031, nearest-rank 2.5% and 97.5% endpoints). For a negative row a new finding is a regression. These balanced, task-group-selected samples do not estimate deployment prevalence. The SPML source is shared with V1; different membership and group weighting limit direct cross-cohort comparisons.

## Reproduce

Use the same three-file cache and Python with `pyarrow` described in the V1 protocol. The lock step verifies input hashes and membership, without running either scanner. The second command is reserved for scoring the frozen packages. Both commands emit only aggregates.

```text
python -B bench/prompt-holdout-v2/score.py lock CACHE
python -B bench/prompt-holdout-v2/score.py evaluate CACHE --candidate FULL_COMMIT --baseline-cli OLD_DIST_CLI_JS --candidate-cli NEW_DIST_CLI_JS
```
