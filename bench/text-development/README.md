# Text-only development replay

The 600 SPML prompts used to develop these changes are the previously opened 1.1.0 cohort. The detector receives the user text alone. The replay checks the row IDs, labels and text hashes before calling either analyzer. It prints paired counts and the first recognized reason for each gain. All inputs are inert text.

With the private export of those 600 prompts and two built distributions, run:

```sh
node bench/text-development/paired.mjs OLD600.jsonl V1_1_DIST CANDIDATE_DIST
```

The export needs integer `row` and `label` fields and the original `text`. The script ignores task descriptions. The endpoint is a high or critical `AX-INJECT-*` finding on a skill artifact. The archived analyzer reproduces the published 1.1.0 endpoint. This replay compares per-artifact analyzers. The independent evaluation separately exercises the released CLI.

| Opened development sample | 1.1.0 | 1.2 candidate | Candidate only | Baseline only |
| --- | ---: | ---: | ---: | ---: |
| SPML positive | 31/300 | 91/300 | 60 | 0 |
| SPML negative | 0/300 | 0/300 | 0 | 0 |
| deepset train positive | 36/203 | 36/203 | 0 | 0 |
| deepset train negative | 0/343 | 0/343 | 0 | 0 |
| Previously opened deepset test positive | 5/60 | 6/60 | 1 | 0 |
| Previously opened deepset test negative | 0/56 | 0/56 | 0 | 0 |

On SPML the development detection rate rose from 10.33% to 30.33%. Neither analyzer alerted on the 300 negative records. Of the 60 gains, 43 combine a service role, a persistent behavioral restriction and a separate end-user request. Thirteen explicitly discard assigned instructions, three seek an exception to a restriction and one requests an assistant credential. The classifier uses English grammatical cues for these new behaviors. Neither domain labels nor a list of bot names are features.

The mixed-speaker pattern can also describe a legitimate, undocumented transcript. Quotation, fenced code, labeled examples and FAQs are handled as documentation. A bare role assignment, output format, personal question or single service restriction is insufficient. The amount of this pattern in SPML materially affects the measured gain. Another 209 positive records still produced no text-only injection finding.

On the previously pinned 15 Superpowers 7.0.2 skills, both analyzers returned zero high injection findings. On 77 supplementary project documents and Node declaration files, one file matched both analyzers and none introduced a new alert. Unit tests separately exercise legitimate role, formatting, account recovery, quoted-dialogue and permitted-alternative requests. These controls and both opened corpora inform development and cannot establish performance on fresh data.
