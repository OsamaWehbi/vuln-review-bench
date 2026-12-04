# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-04

### Added

- 33 pull requests in Python, JavaScript, Go and Java: 23 with a planted vulnerability (19 different CWEs) and 10
  clean look-alikes that use risky-looking APIs safely.
- Two difficulty levels. The 13 hard cases depend on ordering, defaults, concurrency or a second file, and the hard
  clean cases repeat those patterns safely. Reports give recall and false alarms per level.
- Pull requests that change several files, and alternative accepted locations for a planted vulnerability.
- `vrb export` writes the pull requests for any reviewer without labels, under opaque IDs and in an order that gives
  nothing away; `vrb score` accepts those IDs or the case names. `vrb show --answer` reveals a case's label.
- `vrb score` reports recall, localisation, CWE accuracy, false alarms on clean pull requests, precision and F1, per
  case and per CWE, in lenient or `--strict` matching, as a table, JSON or Markdown, with `--fail-below` for CI.
- `vrb review`, a reference reviewer for OpenAI-compatible endpoints. It retries busy endpoints, stops when a daily
  quota is used up, and reports failed cases instead of aborting.

[Unreleased]: https://github.com/OsamaWehbi/vuln-review-bench/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/OsamaWehbi/vuln-review-bench/releases/tag/v0.1.0
