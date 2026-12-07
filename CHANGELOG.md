# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-07

### Added
- Request headers and cookies are scanned. `Authorization`, `x-api-key` and similar credential headers, and cookies, are skipped when the host is a known vendor and they hold no key another company issues (an Anthropic key sent to `api.openai.com` is reported); they are always reported to unclassified hosts. `Basic` credentials and base64 cookie values are decoded before the check. Which formats belong to which vendor is listed under `key_owners` in `detectors.yaml`. Shared key formats (plain `sk-`, JWTs, opaque tokens) cannot be attributed and are skipped for known vendors.

### Fixed
- Base64 and JSON inside query-string values were not decoded, so a secret sent as `?d=<base64>` was missed. Query values now go through the same decoding as body values.
- Digit runs in source-file paths in stack traces (`/tmp/<12 digits>/app.py`) could be reported as an Aadhaar number. Matches inside a source-file path are ignored; Aadhaar in URL paths and text is still found.

### Security
- filelock upgraded to 4.3.3 for its new advisories (only installed with the `ner` extra).
- tornado CVE-2026-126347 accepted alongside the three tornado advisories already listed in SECURITY.md: it is in tornado's HTTP server, which leakmap does not load, and mitmproxy 12.3.1 still pins `tornado<=6.5.10`.

## [0.1.0] - 2026-11-01

First release.

### Added
- `leakmap run` records outgoing HTTP(S) requests through a local mitmproxy and reports personal data per vendor and country; `baseline` and `check` fail CI on new flows; `--stub` answers requests locally.
- **Detectors (34 categories).**
  - India: Aadhaar (Verhoeff), PAN, GSTIN, UPI, IFSC, mobile numbers, vehicle registration, driving licence, voter ID, ABHA.
  - Finance: cards (Luhn and issuer ranges), IBAN, US routing numbers, SWIFT/BIC, bank account, CVV, PIN, Bitcoin and Ethereum addresses.
  - Identity, contact and location: US SSN, passport, tax IDs, VIN, date of birth, health IDs, email, worldwide phone numbers, IPv4/IPv6, MAC, coordinates, postal codes.
  - Secrets: 30+ API key formats, JWTs, private keys, connection strings.
  - Names, addresses, gender and health data, found from field names and "Label: value" text.
- Optional GLiNER model for names and addresses in free text (`leakmap[ner]`, `--ner`).
- Body decoding: JSON, JSON inside JSON, NDJSON and Sentry envelopes, form and multipart, query strings, URL paths, base64 values, OpenTelemetry protobuf and gRPC.
- A catalog of 127 vendors with headquarters country.
- HTML, Markdown and JSON reports.
- Benchmarks on four public PII datasets with rules frozen before scoring (`benchmark/independent.md`), plus recorded SDK traffic and live runs on real codebases.
- CI on Python 3.12 and 3.13, a dependency audit from the lock file, SHA-pinned actions, Dependabot, and PyPI trusted publishing.
- Property and adversarial tests (Hypothesis) for every body parser, and type checking with mypy, both in CI.
- A benchmark of the optional `--ner` model on 1,000 documents per dataset.

[Unreleased]: https://github.com/trakshan-mishra/leakmap/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/trakshan-mishra/leakmap/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/trakshan-mishra/leakmap/releases/tag/v0.1.0
