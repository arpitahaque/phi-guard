# PHI-Guard

[![tests](https://github.com/arpitahaque/phi-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/arpitahaque/phi-guard/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/phiguard-audit)](https://pypi.org/project/phiguard-audit/)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24714517.svg)](https://doi.org/10.5281/zenodo.24714517)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/arpitahaque/phi-guard/blob/main/LICENSE)

**A HIPAA-aligned database security and auditing toolkit, demonstrated on a synthetic mental-health clinic database.**

Healthcare data breaches are often caused by insiders who can see more than they need or who browse records they have no reason to open. PHI-Guard shows how a small clinic database can enforce the HIPAA "minimum necessary" standard, keep a tamper-evident record of every access, flag suspicious behavior for review, and release research data that meets the HIPAA Safe Harbor de-identification standard.

![PHI-Guard demo: the compliance report, the three planted insider threats being flagged, and audit-chain verification](https://raw.githubusercontent.com/arpitahaque/phi-guard/main/docs/demo.gif)

> All data in this project is **synthetic**. Do not load real patient information into it.

## What it does

| Feature | HIPAA reference | How |
|---|---|---|
| Role-based access control | 45 CFR 164.312(a)(1), 164.502(b) | Each role (clinician, billing, front desk, admin, researcher) can read only the columns it needs. Clinicians can open only their own patients' notes unless they use logged "break-the-glass" emergency access. |
| Tamper-evident audit log | 164.312(b), 164.312(c)(1) | Every read, write and denied attempt is appended to an audit table. Triggers block edits and deletes, and each row stores a SHA-256 hash of the previous row, so any change to history breaks the chain. |
| Access-anomaly detection | 164.308(a)(1)(ii)(D) | Rules flag bulk access (20+ patients/day), after-hours PHI reads, break-the-glass use and repeated denied attempts. |
| Safe Harbor de-identification | 164.514(b)(2) | Research export replaces patient IDs with keyed pseudonyms, reduces dates to year, groups ages 90+, truncates ZIP codes to 3 digits (or `000` for small areas), and scrubs names, SSNs, phones, emails, MRNs, dates, URLs and IPs from free-text notes. A verification pass checks for residual identifiers. |
| Compliance report | Security Rule mapping | Generates a Markdown report summarizing audit integrity, flagged events and de-identification results. |

## Quick start

Requires Python 3.10+. No third-party packages are needed to run it (pytest only for tests).

Install from PyPI:

```bash
pip install phiguard-audit
phiguard demo
```

Or run from source:

```bash
git clone https://github.com/arpitahaque/phi-guard.git
cd phi-guard
pip install -e .               # optional: adds the `phiguard` command
python -m phiguard demo        # build synthetic clinic, simulate a week, print report
python -m phiguard verify      # check audit-log integrity
python -m phiguard anomalies   # list flagged access events (--all for every after-hours read)
python -m phiguard export      # write de-identified research_export.csv
```

The demo simulates one week of normal clinic activity plus three planted insider-threat scenarios:

1. A billing user opens 25+ patient records late one evening (bulk + after-hours access).
2. A clinician is denied three times on a chart that is not theirs, then uses break-the-glass.
3. A researcher tries to read identified clinical notes directly.

All three are caught. See [`docs/sample_compliance_report.md`](https://github.com/arpitahaque/phi-guard/blob/main/docs/sample_compliance_report.md) for the output.

## Evaluation

How well does the free-text scrubber remove PHI? `phiguard evaluate` builds 200 held-out synthetic clinical notes with 566 labeled identifiers across 12 Safe Harbor types, plus look-alike text that is not PHI (test scores, doses, vital signs, diagnosis codes, clinician names), and scores the scrubber against them.

| Scrubber | Precision | Recall | F1 |
|---|---|---|---|
| v0.1 baseline (8 regex rules + roster names) | 100.0% | 44.5% | 61.6% |
| v0.2 (format + context rules) | 100.0% | **84.1%** | **91.4%** |

The biggest gains came from written dates (27% to 100% recall), relatives' names that are not in the patient roster (0% to 59%), health plan IDs (0% to 79%), addresses and ages over 89. The remaining misses are formats the rules were never shown, such as `PO Box` addresses, 7-digit phone numbers and names introduced without a relationship word. These are good candidates for NLP-based detection. Full per-type results, misses and limitations: [`docs/evaluation.md`](https://github.com/arpitahaque/phi-guard/blob/main/docs/evaluation.md).

```bash
phiguard evaluate                          # print the scores
phiguard evaluate --out evaluation.md      # also write the full report
```

## Run the tests

```bash
pip install -e ".[test]"
python -m pytest -q
```

GitHub Actions runs the tests and the end-to-end demo on Python 3.10 to 3.13 for every push.

Tests cover column-level access, denial logging, the clinician care-relationship rule, append-only enforcement, tamper detection on the hash chain, Safe Harbor helpers, residual-identifier checks and detection of each planted threat.

## Project structure

```
phiguard/
  schema.py      tables + append-only audit triggers
  access.py      role policy and audited access layer
  audit.py       hash-chained audit logging and verification
  anomaly.py     insider-threat detection rules
  deidentify.py  HIPAA Safe Harbor export and text scrubbing
  evaluation.py  labeled synthetic notes and precision/recall scoring
  synthetic.py   synthetic clinic data and simulated activity
  report.py      compliance report mapped to the Security Rule
  cli.py         command-line interface
tests/           pytest suite
docs/            sample report, evaluation results, demo GIF
```

## Related work

Each part of PHI-Guard builds on established work. PHI-Guard is a small, open testbed that combines them against one clinic database, maps each to a HIPAA Security Rule section, and measures where rule-based de-identification fails. It is meant for teaching and prototyping, not production use.

- **Insider-threat detection in EHR access logs:** Chen, Nyemba and Malin's [community anomaly detection system (CADS)](https://pmc.ncbi.nlm.nih.gov/articles/PMC3905623) learns normal access patterns from real hospital logs; commercial tools such as [Imprivata Patient Privacy Intelligence](https://imprivata.com/platform/digital-identity-intelligence/patient-privacy-intelligence) monitor EHR access at scale. PHI-Guard uses four transparent threshold rules instead.
- **Tamper-evident logs:** [Schneier and Kelsey (1999)](https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html) protect logs with MACs over a one-way hash chain. PHI-Guard uses a simpler keyless SHA-256 chain plus triggers that block edits.
- **Clinical text de-identification:** [Philter](https://pmc.ncbi.nlm.nih.gov/articles/PMC7156708), NLM Scrubber, CliniDeID and others are evaluated on real clinical notes; [Heider and Meystre (2024)](https://www.jmir.org/2024/1/e55676) compare six such tools across corpora. PHI-Guard's scores come from synthetic notes and are not comparable to those results.

## Limitations and future work

- The rule-based text scrubber reaches 84% recall on held-out synthetic notes (see Evaluation) but is not a substitute for a validated clinical de-identification model; next steps are testing on a public benchmark such as i2b2/n2c2 2014 and comparing against Philter and NLM Scrubber using Heider and Meystre's open evaluation framework.
- The restricted 3-digit ZIP list is an illustrative subset; production use should load the current U.S. Census list.
- Anomaly thresholds are fixed; future work could learn per-role baselines from historical audit data.
- Hash-chaining detects tampering inside the database; anchoring periodic chain hashes to external storage would also protect against full-table replacement.

## Author

Arpita Haque ([ORCID 0009-0001-7853-3611](https://orcid.org/0009-0001-7853-3611)), B.S. Computer Information Technology (Cybersecurity minor), Minnesota State University Moorhead.
Related prior work: SecurePsych AI, a privacy-focused on-premise AI assistant for mental-health documentation.

## Citation

If you use PHI-Guard, please cite it:

> Haque, A. (2026). *PHI-Guard: A HIPAA-Aligned Database Security and Audit Toolkit* (Version 0.1.0) [Computer software]. Zenodo. https://doi.org/10.5281/zenodo.24714517

GitHub's **Cite this repository** button provides BibTeX and other formats.

## Contributing and security

See [CONTRIBUTING.md](https://github.com/arpitahaque/phi-guard/blob/main/CONTRIBUTING.md) and [SECURITY.md](https://github.com/arpitahaque/phi-guard/blob/main/SECURITY.md). Release notes are in [CHANGELOG.md](https://github.com/arpitahaque/phi-guard/blob/main/CHANGELOG.md).

## License

[MIT](https://github.com/arpitahaque/phi-guard/blob/main/LICENSE)
