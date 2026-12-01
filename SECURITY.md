# Security Policy

PHI-Guard is an educational and research project. It runs only on synthetic data and has not been certified for production use with real protected health information (PHI).

## Reporting a vulnerability

If you find a flaw in the access controls, the audit-chain verification or the de-identification logic, please open a GitHub issue. If the details should not be public, email arpitakaiser@gmail.com instead. Please include steps to reproduce.

## Do not upload real PHI

Never commit real patient data, database files or exports to this repository, in issues or in pull requests. The `.gitignore` excludes `*.db`, `research_export.csv` and generated reports for this reason.

## Key management

The pseudonymization key is read from the `PHIGUARD_KEY` environment variable. The built-in default exists only for the demo. Any real deployment must use a long random secret kept outside source control.
