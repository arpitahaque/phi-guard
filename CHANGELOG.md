# Changelog

## [0.2.1] - 2026-12-01

### Fixed
- `phiguard evaluate` failed with a SyntaxError on Python 3.10 and 3.11.
- Releases now run the full test suite on Python 3.10 to 3.13 before uploading to PyPI.

## [0.2.0] - 2026-12-01

### Added
- `phiguard evaluate`: precision, recall and F1 for the free-text scrubber on 200 held-out labeled synthetic notes, with per-type results (`docs/evaluation.md`).
- Scrubber rules for written and abbreviated dates, ages over 89, street addresses, health plan and member IDs, SSNs without dashes, `www.` links, `+1` phone numbers, MRN variants, and names introduced by titles or relationship words.
- `deidentify.find_phi` returns identifier spans so detection can be measured.
- Demo GIF in the README.

### Changed
- Held-out recall improved from 44.5% (v0.1) to 84.1% with 100% precision.
- `phiguard anomalies` groups after-hours reads into one line per user per day; `--all` lists each read.
- The phone and address rules no longer remove surrounding brackets or sentence punctuation.

## [0.1.0] - 2026-12-01

### Added
- Role-based, column-level access control with logged break-the-glass access.
- Append-only, SHA-256 hash-chained audit log with tamper verification.
- Insider-threat anomaly rules: bulk access, after-hours access, break-the-glass use and repeated denials.
- HIPAA Safe Harbor research export with keyed pseudonyms and free-text scrubbing.
- Markdown compliance report mapped to the HIPAA Security Rule.
- Synthetic clinic generator, CLI, pytest suite and GitHub Actions CI.
