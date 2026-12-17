# Python Security Toolkit

[![Lab validation](https://github.com/marvillanuevaherrero/03-python-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/marvillanuevaherrero/03-python-security-toolkit/actions/workflows/ci.yml)

An offline defensive command-line toolkit for integrity monitoring, indicator matching and authentication-log analysis, with machine-readable output and regression tests.

**Author:** Mar Villanueva Herrero · Cybersecurity engineering portfolio

## Scope and evidence

This is an independent, reproducible training project. All supplied organizations, accounts, hostnames, application records and telemetry are fictional. Use the tools only on your own systems or with written authorization. Sample outputs are generated from the included fixtures; they are not claims of a client engagement, production penetration test, or certification.

## Architecture — Offline defensive analysis

```mermaid
flowchart LR
  A[File directory] --> D[Manifest and verification]
  B[Events and indicators] --> E[Exact IOC matching]
  C[Authentication events] --> F[Threshold analytics]
  D --> G[JSON evidence]
  E --> G
  F --> G
```

## Quick start

Requirements: Python 3.10+ (standard library only).

From the repository root:

```bash
python -m src.toolkit manifest fixtures/files --out reports/example/manifest.json
python -m src.toolkit verify fixtures/files reports/example/manifest.json --out reports/example/integrity.json
python -m src.toolkit ioc fixtures/events.jsonl fixtures/indicators.json --out reports/example/ioc_matches.json
python -m src.toolkit auth fixtures/events.jsonl --threshold 3 --out reports/example/auth_alerts.json
```

Run the automated checks:

```bash
python -m unittest discover -s tests -v
```

## Repository structure

- `src/toolkit.py` — four CLI commands.
- `fixtures/` — synthetic event records, indicators, and files.
- `tests/` — integrity drift, indicator normalization, thresholds, invalid format.
- `reports/example/` — generated JSON outputs.

## Technical notes

The toolkit uses SHA-256 streaming hashes, deterministic sorted relative paths, strict JSONL parsing, normalizes exact IP/domain matches and tracks repeated authentication failures.

## Example outcome

2 tracked fixture files, 4 exact indicator matches and 1 authentication threshold alert.

See [generated evidence](reports/example/) for the full results.

## Boundaries and limitations

No network scanning, credential collection or external enrichment. Indicators are exact matches and can produce false positives. Authentication analytics count failed events within the provided input, not a sliding time window; split inputs into the intended observation interval. Symlinks are rejected rather than traversed.

## Reproducibility

The tracked sample artifacts can be regenerated using the commands above. Keep any real evidence out of public Git history. Do not publish identifying logs, credentials or customer information. The tests verify the implemented behavior, not an external environment.


## License

MIT. See [LICENSE](LICENSE).
