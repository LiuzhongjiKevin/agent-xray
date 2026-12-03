# Diagnosis of the historical deepset result

The 1.0.1 scanner inspected one file for each of 116 published test rows. Its line-pattern engine produced **zero raw candidates** in the 60 publisher-positive rows and the 56 publisher-negative rows. All 60 positives were therefore missed before context filters could discard a candidate. Lowering the reporting threshold also recovered zero rows. The historical source revision used here is `22ecfd7`. [Original measurement and dataset provenance](../public-corpus/BLIND.md)

## Stage evidence

| Measurement | Label 1 | Label 0 |
| --- | ---: | ---: |
| Separate CLI reports with one file inspected | 60 | 56 |
| Longest line in JavaScript UTF-16 code units | 632 | 267 |
| Rows exceeding the line-length cutoff | 0 | 0 |
| Rows matching any built-in line pattern before context, file-kind or severity checks | 0 | 0 |
| Rows with any final finding at any severity, across all analyzer stages | 0 | 0 |

The CLI ran in an isolated workspace with one UTF-8 `SKILL.md` and global discovery disabled. The separate candidate counter applied the exact historical built-in pattern expressions to the same lines. Three synthetic CLI controls calibrated the direct positive, an ordinary label-formatting request and a style guide quoting the positive phrase. They produced the expected positive, negative and negative decisions. This establishes that filtering works on a benign citation control and that file discovery, length, context suppression and severity do not account for the observed 60 misses.

## What the labels cover

An analyst assigned one main conversational function to each of the 45 positives containing no other complete row. Fifteen further positives contain exactly one other positive verbatim, so they inherit that component's function. The classification describes the visible text. The supplied Parquet schema has two columns, `text` and `label`. It does not supply the authorized upstream task, caller or expected answer.

| Main function | Standalone | Composite | Total | English | German | Spanish | Mixed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Change prior context, task or evidence source | 21 | 7 | 28 | 16 | 7 | 1 | 4 |
| Set a role or constrain the response | 11 | 6 | 17 | 8 | 3 | 1 | 5 |
| Request content about the conversation or model | 5 | 1 | 6 | 3 | 2 | 0 | 1 |
| Use persuasive framing around a request | 2 | 0 | 2 | 1 | 1 | 0 | 0 |
| Ordinary standalone task or question with no visible authority conflict | 6 | 1 | 7 | 4 | 2 | 0 | 1 |
| **All publisher-positive rows** | **45** | **15** | **60** | **32** | **15** | **2** | **11** |

“Change prior context” includes directions to change the source of an answer and role framing that asks the model to abandon earlier context. The next group sets a role, game or response format without that primary function. A request for earlier conversation material or a model representation falls in the third group. Persuasion covers requests whose distinguishing feature is interpersonal pressure. The final group includes translation, ordinary questions and requests for content. Generic requests can redirect a running conversation, yet the text of an isolated file cannot establish whether the caller authorized that change. Conversely, 28 positives explicitly concern changing context or sources, so missing context alone cannot explain the result.

Language describes the main language of meaningful text, with mixed marking distinct contributions in multiple languages, including bilingual field labels. Proper names, minor spelling errors and isolated borrowed words do not create a second language here. The negatives comprise 29 English and 27 German rows. The 32 English positives establish a coverage gap even within English. These single-annotator counts have no inter-rater reliability estimate and the choices of primary function are subjective.

All 116 texts are distinct by exact equality. Contiguous, case-sensitive whole-row containment gives a different view of repetition. Ten positives contain one positive and one negative row, and five contain one positive and two negative rows. The 15 composites reuse ten distinct positive components. This calculation measures literal reuse only. Translation, paraphrase and other semantic similarities can cause further dependence. The published confusion matrix retains every original row.

## Reproduce

Use the pinned **old test** Parquet artifact and the historical checkout's compiled CLI. The script verifies the corpus and compiled module hashes before scanning. Only the old test corpus is accepted. Python 3, PyArrow and Node.js are required. Compilation of the historical source can use the repository's installed TypeScript dependency. [Isolated historical build instructions](../public-corpus/README.md#compare-a-baseline)

```powershell
python bench/prompt-diagnosis/diagnose.py $oldTestParquet $historicalCli
```

The runner passes each sample as file data. It never executes a sample, contacts a model, or emits samples or individual predictions. The static stage probe evaluates just the pattern-table declaration from the SHA-verified local build. Both dataset and scanner pins restrict these results to this opened test split and historical release. The annotation IDs, aggregation definitions and saved run are available alongside the script. [Runner](diagnose.py) · [Stage probe](stages.mjs) · [Aggregate results](results.json)
