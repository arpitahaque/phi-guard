# De-identification evaluation

Held-out **test set**: 200 synthetic clinical notes containing 566 labeled PHI spans across 12 identifier types, plus look-alike text that is not PHI (scores, doses, codes, vital signs, clinician names). A PHI span counts as caught only if it is removed completely.

## Overall

| Scrubber | Precision | Recall | F1 | PHI characters left in text |
|---|---|---|---|---|
| v0.1 baseline (8 regex rules + roster names) | 100.0% | 44.5% | 61.6% | 52.3% |
| Current (format + context rules) | 100.0% | 84.1% | 91.4% | 14.8% |

## Recall by identifier type (test set)

| Identifier | Spans | v0.1 baseline | Current |
|---|---|---|---|
| NAME | 150 | 100.0% | 100.0% |
| OTHER_NAME | 82 | 0.0% | 58.5% |
| DATE | 99 | 27.3% | 100.0% |
| PHONE | 34 | 55.9% | 76.5% |
| SSN | 33 | 27.3% | 78.8% |
| EMAIL | 17 | 100.0% | 100.0% |
| MRN | 34 | 17.6% | 64.7% |
| HEALTH_PLAN_ID | 33 | 0.0% | 78.8% |
| ADDRESS | 33 | 0.0% | 54.5% |
| AGE_OVER_89 | 17 | 0.0% | 58.8% |
| URL | 17 | 41.2% | 100.0% |
| IP | 17 | 100.0% | 100.0% |

For reference, the current rules score 100.0% recall and 100.0% precision on the dev set they were written against. The gap to the test set shows how much the rules depend on the surface forms they were tuned on.

## What the current scrubber still misses (test set)

- **OTHER_NAME** (22 distinct): `Daniel`, `Priya`, `Victor`, `Grace`
- **PHONE** (8 distinct): `831-4393`, `885-1072`, `374-7334`, `447-5925`
- **SSN** (7 distinct): `3371`, `3658`, `9300`, `3849`
- **MRN** (12 distinct): `7708596`, `3955044`, `3727474`, `7198649`
- **HEALTH_PLAN_ID** (7 distinct): `MN23483161`, `MN19063599`, `MN55686683`, `MN22100254`
- **ADDRESS** (15 distinct): `4026 Oak Grove Circle`, `1792 Maple Circle`, `PO Box 2710`, `PO Box 2212`
- **AGE_OVER_89** (6 distinct): `in the 91st year of life`, `in the 92nd year of life`, `in the 103rd year of life`, `in the 102nd year of life`

## False positives (test set)

None: no look-alike text was redacted.

## Method and limitations

- Notes are generated from sentence templates with seeded randomness (`phiguard evaluate` reproduces these numbers exactly). Dev and test use different templates, and the test set adds surface forms never seen in dev (for example `the 14th of March`, `chart number`, `PO Box`, names introduced without a relationship word).
- Recall is strict: a span that is only partly removed counts as a miss. Precision counts a redaction as correct if it overlaps any labeled PHI span.
- The notes are synthetic and were written by the same author as the rules, so these scores are an upper bound. Real clinical text is messier; a next step is testing on a public de-identification benchmark such as the i2b2/n2c2 2014 corpus (access requires a data use agreement) and comparing with NLP-based PHI detection.
