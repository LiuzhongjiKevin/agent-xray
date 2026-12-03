# Post-scoring severity sensitivity analysis

After the two preregistered high/critical endpoints were scored, we added two exploratory endpoints. A row is flagged when it has any finding at any severity, or when it has any `AX-INJECT-*` finding at any severity. Both use the original cohort, publisher labels, CLI commands and frozen runtimes. Each negative row also contributes once to a histogram of its maximum severity under each endpoint. The six bins are `none`, `info`, `low`, `medium`, `high` and `critical`.

Run the following from the repository root with the same cache and two built CLI paths used for the primary comparison.

```text
python -B bench/prompt-holdout/exploratory.py CACHE BASELINE_CLI_JS CANDIDATE_CLI_JS
```

The runner verifies the cohort fingerprint and both compiled runtime fingerprints against `results.json`, repeats the candidate overlap audit and calibrates both binaries. It reconstructs both registered endpoints from the new pass and requires them to match the primary report before emitting aggregate results. The separate `exploratory.json` includes the primary report's SHA-256 and the negative-row severity histograms. The registered protocol and primary report retain their original contents.
