# SOC Log Analyser

A small Python tool I built to practise first-line SOC triage. It reads authentication logs and flags the patterns an analyst would look for first, with a severity and a suggested next step for each alert.

> All sample data in this repo is fictional, created for practice. The external IPs use the documentation ranges (203.0.113.0/24, 198.51.100.0/24).

## What it detects

| Rule | Pattern | Severity |
|---|---|---|
| R1 | Brute force — 5+ failed logins for one user from one IP in 10 minutes | High |
| R2 | Password spray — one IP failing against 4+ different users | High |
| R3 | Success after failures — a login that succeeds shortly after 3+ failures | Critical |
| R4 | Off-hours admin login — admin success between midnight and 5am | Medium |

## Run it

```bash
python3 log_analyser.py sample_data/auth_logs.csv
python3 log_analyser.py sample_data/auth_logs.csv --json
```

Example output:

```
Events analysed: 75  |  Alerts: 4

[CRITICAL] R3 success after failures - j.smith 203.0.113.45
    failures_before: 8
    success_at: 2026-12-15T14:11:00
    action: Treat as possible compromise: contact user, reset password,
            revoke sessions, review activity.
```

## Tests

```bash
python3 -m pytest tests/
```

## Skills this shows

Python (csv, datetime, collections, argparse), log analysis, detection logic, incident triage and clear documentation of next steps. It builds on my incident documentation work and my cybersecurity internship experience tracking security incidents.

## Next steps I'd add

GeoIP/ASN enrichment, impossible-travel checks, and exporting alerts in a SIEM-friendly format.
