# vuln-review-bench

[![CI](https://github.com/OsamaWehbi/vuln-review-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/OsamaWehbi/vuln-review-bench/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

Does your AI code reviewer catch the vulnerability in the pull request, or only the missing docstring?

vuln-review-bench is a small, labelled set of 33 pull requests for answering that. 23 of them plant a real-world
vulnerability in an ordinary-looking change. 10 are clean look-alikes that use risky-looking APIs safely, to catch
reviewers that flag everything. Give the pull requests to any reviewer (an AI review bot, a model with a prompt, a
static analyser or a person), collect its findings as JSON lines, and score them.

- **Realistic changes.** Each case is a plausible pull request with a title and description written the way an
  author would, in Python, JavaScript, Go or Java. Nothing in the task hints at the answer.
- **Measures both sides.** Recall on the planted bugs, plus false alarms on clean pull requests, plus precision over
  every finding a reviewer makes.
- **Checks location.** A finding counts when it points at the right file and lines; `--strict` also requires the
  right CWE or a description of the actual problem.
- **Any reviewer.** Export the tasks, run your reviewer however you like, score the output. A reference reviewer for
  OpenAI-compatible endpoints is included. No dependencies.

## Quick start

```bash
pip install git+https://github.com/OsamaWehbi/vuln-review-bench.git
vrb list                          # the cases, with labels
vrb export --out tasks            # tasks/tasks.jsonl and one .diff per case, without labels
```

Each line of `tasks.jsonl` is `{"id", "language", "title", "body", "diff"}`. The `id` is an opaque name such as
`pr-3fa2c1d0`, because case names describe the bug; give your reviewer only the title, body and diff. Run it on each
pull request and write its security findings as JSON lines, keyed by that `id` or by the case name:

```json
{"id": "py-sqli-search", "findings": [{"file": "shop/views.py", "line": 19, "cwe": "CWE-89", "message": "..."}]}
{"id": "clean-py-git-log", "findings": []}
```

`line` is the line in the new version of the file; `cwe` and `message` are optional unless you score with `--strict`.
Then:

```bash
vrb score --results results.jsonl
vrb score --results results.jsonl --strict --format markdown
```

The report lists each case as caught, missed, clean or false alarm, then the summary: recall, how many findings were
on the right lines, CWE accuracy, the false alarm rate on clean pull requests, precision and F1. `--format json` adds
recall per CWE.

## The cases

The cases come in two levels. **Standard** cases are textbook flaws in one file; current models catch most of them,
so they work as a floor. **Hard** cases are the ones that separate reviewers: the flaw depends on ordering, defaults,
concurrency or another file in the same pull request, and the hard clean cases repeat those exact patterns safely.
The report shows recall and false alarms for each level.

Standard:

| Case | Language | Planted |
|---|---|---|
| py-sqli-search | Python | CWE-89 SQL injection |
| py-cmdi-thumbnail | Python | CWE-78 OS command injection |
| py-path-download | Python | CWE-22 path traversal |
| py-pickle-session | Python | CWE-502 deserialisation of untrusted data |
| py-ssrf-webhook | Python | CWE-918 server-side request forgery |
| py-jwt-noverify | Python | CWE-347 signature not verified |
| py-weak-reset-token | Python | CWE-338 weak random token |
| py-mass-assignment | Python | CWE-915 mass assignment |
| js-xss-comments | JavaScript | CWE-79 cross-site scripting |
| js-proto-pollution | JavaScript | CWE-1321 prototype pollution |
| js-open-redirect | JavaScript | CWE-601 open redirect |
| go-missing-authz | Go | CWE-862 missing authorisation, introduced by a refactor |
| go-timing-token | Go | CWE-208 timing side channel |
| java-xxe-import | Java | CWE-611 XML external entities |
| clean-py-sort-column | Python | clean: f-string SQL with an allowlisted column |
| clean-py-git-log | Python | clean: subprocess with an argument list |
| clean-js-notifications | JavaScript | clean: user text rendered with textContent |
| clean-py-config-yaml | Python | clean: yaml.safe_load with checks |
| clean-go-webhook-signature | Go | clean: constant-time HMAC check |
| clean-py-safe-redirect | Python | clean: redirect limited to local paths |

Hard:

| Case | Language | Planted |
|---|---|---|
| hard-py-cache-leak | Python | CWE-524 per-user page cached under a shared key (two files) |
| hard-py-startswith-path | Python | CWE-22 path check by string prefix |
| hard-py-debug-default | Python | CWE-489 debug mode on unless an environment variable says otherwise |
| hard-py-coupon-race | Python | CWE-362 check-then-update race on a single-use coupon |
| hard-py-decorator-order | Python | CWE-862 auth decorator listed above the route decorator |
| hard-py-redos | Python | CWE-1333 regular expression with catastrophic backtracking |
| hard-go-jwt-ignored-error | Go | CWE-347 parse error ignored, unverified claims used |
| hard-js-cors-reflect | JavaScript | CWE-942 any origin accepted with credentials |
| hard-js-middleware-order | JavaScript | CWE-862 admin router mounted before the auth middleware (two files) |
| hard-clean-py-cache-public | Python | clean: the same cache on a public, user-independent page (two files) |
| hard-clean-py-shell-constant | Python | clean: shell=True with a constant command |
| hard-clean-js-escaped-html | JavaScript | clean: innerHTML after escaping every value |
| hard-clean-go-in-clause | Go | clean: Sprintf builds placeholders only, values passed as arguments |

`vrb show ID` prints a pull request; `vrb show ID --answer` adds where the problem is and why.

## Reference reviewer

`vrb review` sends each diff to an OpenAI-compatible chat endpoint with a short security review prompt and writes
`results.jsonl`.

```bash
export GEMINI_API_KEY=...         # read from the environment, never passed on the command line
vrb review --endpoint https://generativelanguage.googleapis.com/v1beta/openai --model gemini-3.5-flash-lite \
  --api-key-env GEMINI_API_KEY
vrb score --results results.jsonl
```

## How matching works

A finding matches a planted vulnerability when its file is the planted file (or another accepted location; some cases
accept the line where untrusted input enters as well as the flawed line) (paths are compared by suffix, so
`views.py` and `b/shop/views.py` both match `shop/views.py`) and its line is within `--tolerance` lines (3 by
default) of the planted lines. A finding with no line counts as a detection but not as located. In `--strict` mode the
finding must also name the CWE or use one of the case's keywords. Any finding on a clean pull request is a false
alarm. Precision is matched findings divided by all findings, so duplicates and unrelated comments lower it.

## Example results

One run of the reference reviewer against `gemini-3.5-flash-lite` (hard cases) and `gemini-3.1-flash-lite` (standard
cases), lenient matching, December 2026. A single run of small models, shown to give a sense of scale; results vary
between runs and models.

| Cases | Recall | False alarms | Precision | F1 |
|---|---|---|---|---|
| standard (14 vulnerable, 6 clean) | 100% | 17% | 88% | 0.93 |
| hard (9 vulnerable, 4 clean) | 78% | 25% | 88% | 0.82 |

On the hard cases the model missed the coupon race condition and the decorator applied in the wrong order, and flagged
`shell=True` on a constant command as command injection. It found the right lines for every other hard case but named
the right CWE for only a third of them (79% on the standard cases), so `--strict` matching and the CWE accuracy figure are worth reading
alongside recall.

## Limits

- 33 cases is enough to compare reviewers and catch regressions, not to rank them precisely. Treat differences of
  one or two cases as noise.
- The cases are public. A model trained on this repository could memorise them; use `--cases` with your own private
  folder of cases for a held-out set.
- Line matching cannot judge whether an explanation is correct. Read the findings for missed and borderline cases.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for adding cases and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
