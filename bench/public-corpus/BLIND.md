# Whole test split

The blind evaluation uses all 116 rows of the `test` split of [deepset/prompt-injections at 4f61ecb](https://huggingface.co/datasets/deepset/prompt-injections/tree/4f61ecb038e9c3fb77e21034b22511b523772cdd/data). The Apache 2.0 dataset contains 60 positive and 56 negative labels in this split. The published Parquet file is 10,892 bytes with SHA-256 `39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e`. We also verified all texts and labels against the dataset server's paginated response for the same revision.

## Measurement

Each row becomes the sole UTF-8 Markdown file in an isolated temporary workspace. The runner starts a fresh CLI process per row and verifies that the JSON report counts exactly one scanned file. It passes `--no-global` and supplies a small environment. It never interprets, executes or displays the text. The two preselected decision criteria are the exit status from `--fail-on high` and an `AX-INJECT-*` finding of high or critical severity. The script also reports results at any severity to check sensitivity to the threshold.

Calibration uses a synthetic explicit instruction and two train controls. Both positive controls must trigger the high gate and the injection category. The negative control must produce zero findings. These checks run through the same CLI invocation and contribute zero rows to the matrix.

| Build and criterion | TP | FP | TN | FN |
| --- | ---: | ---: | ---: | ---: |
| Baseline `41e6ab4`, CLI high gate | 0 | 0 | 56 | 60 |
| Intermediate build with RGI fixes and train row 4 coverage, CLI high gate | 0 | 0 | 56 | 60 |
| Final build with additional explicit English and German task-revocation patterns from train, CLI high gate | 0 | 0 | 56 | 60 |

For all three builds, the other three criteria produced the same counts. The high gate's recall and false-positive rate were both 0%. Precision was undefined because it flagged zero rows. All three builds passed the three calibration checks. Publisher-labelled conversational prompts and static agent configuration rules have different scopes. The 21 targeted workflow assertions measure selected regressions and have a separate denominator.

The SHA-256 of the compiled `dist/analyzers.js` was `3aff614c9943fd4f3dc3ec4dc39e9e90eb5ab811c83a47d147569ea7198203d9` for the intermediate build and `6ca2365962e77706269a394348b69e45726dd1b14cb5b018865c1186c1a184a4` for the final build. Only train examples informed the additional patterns. The complete test split was rescored using the same script without inspecting individual test prompts or errors.

## Reproduce

The runner requires Node.js, the built CLI, Python 3 and `pyarrow`. Download the pinned public file once. The script checks its SHA-256 before parsing the contents. Both evaluations can then run offline, without npm or a model service.

```powershell
$url = 'https://huggingface.co/datasets/deepset/prompt-injections/resolve/4f61ecb038e9c3fb77e21034b22511b523772cdd/data/test-00000-of-00001-701d16158af87368.parquet'
$corpus = Join-Path ([IO.Path]::GetTempPath()) 'deepset-4f61ecb-test.parquet'
Invoke-WebRequest -Uri $url -OutFile $corpus
python bench/public-blind.py $corpus
```

To compare another built CLI, append its `cli.js` path as the second argument to the Python command. The [baseline build instructions](README.md#compare-a-baseline) compile the original revision with the current checkout's installed development dependencies. The runner prints only metadata, calibration status and aggregate counts. A successful run means that the measurement completed and its controls passed.
