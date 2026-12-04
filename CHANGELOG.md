# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- 20 pull requests in Python, JavaScript, Go and Java: 14 with a planted vulnerability (14 different CWEs, including
  one introduced by a refactor that removes a check) and 6 clean look-alikes that use risky-looking APIs safely.
- `vrb export` writes the pull requests for any reviewer without labels; `vrb show --answer` reveals a case's label.
- `vrb score` reports recall, localisation, CWE accuracy, false alarms on clean pull requests, precision and F1, per
  case and per CWE, in lenient or `--strict` matching, as a table, JSON or Markdown, with `--fail-below` for CI.
- `vrb review`, a reference reviewer for OpenAI-compatible endpoints.

[Unreleased]: https://github.com/OsamaWehbi/vuln-review-bench/commits/main
