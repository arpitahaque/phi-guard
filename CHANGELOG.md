# Changelog

## [Unreleased]

### Changed
- `phiguard anomalies` groups after-hours reads into one line per user per day; `--all` lists each read.

### Added
- Demo GIF in the README.

## [0.1.0] - 2026-12-01

### Added
- Role-based, column-level access control with logged break-the-glass access.
- Append-only, SHA-256 hash-chained audit log with tamper verification.
- Insider-threat anomaly rules: bulk access, after-hours access, break-the-glass use and repeated denials.
- HIPAA Safe Harbor research export with keyed pseudonyms and free-text scrubbing.
- Markdown compliance report mapped to the HIPAA Security Rule.
- Synthetic clinic generator, CLI, pytest suite and GitHub Actions CI.
