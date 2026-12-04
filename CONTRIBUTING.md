# Contributing to vuln-review-bench

New cases are the most useful contribution, especially clean look-alikes and vulnerabilities that only appear in
context (a removed check, a changed default, a missing call).

## Getting set up

```bash
git clone https://github.com/OsamaWehbi/vuln-review-bench.git
cd vuln-review-bench
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pre-commit install
```

## Adding a case

Add a `.toml` file to `src/vuln_review_bench/cases/`. Copy an existing case and change:

- `id`, `language`, `file`, `pr_title`, `pr_body`: what a reviewer sees. Write them the way a real author would; never
  hint at the vulnerability.
- `before` and `after`: the file before and after the change, as literal strings. The diff is computed from them.
  For a pull request that changes several files, list them as `[[files]]` tables with `path`, `before` (omit for a
  new file) and `after`, and set `file` to the one with the planted vulnerability.
- `difficulty`: `standard` (default) or `hard`.
- `also`: optional extra anchors for other lines a reviewer may reasonably point to, in any of the files.
- For a vulnerable case: `vulnerable = true`, `cwe`, `severity`, `anchor` (a piece of text on the vulnerable line in
  `after`), optional `span` (extra lines), `keywords` used by strict matching, and an `explanation`.
- For a clean case: `vulnerable = false` and a `lure` that says why it might look risky and why it is not.

Run `pytest`: the tests check that the planted lines are part of the change, that Python cases compile, and that the
task given to reviewers does not leak the label. Update the case counts in the README if they change.

## Guidelines

- Use made-up applications and `.invalid` or `example.com` hosts. No real secrets, even fake-looking ones that
  secret scanners flag.
- Keep each case small enough to review in a minute; the point is the vulnerability, not the volume.
- Use conventional commit messages such as `feat`, `fix`, `docs`, `test` and `chore`.
