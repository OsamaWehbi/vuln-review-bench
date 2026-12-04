"""Command line interface: vrb list | show | export | score | review."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from vuln_review_bench import __version__
from vuln_review_bench.cases import load
from vuln_review_bench.score import format_report, read_results, score


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="vrb", description="Benchmark AI code reviewers on planted vulnerabilities.")
    ap.add_argument("--version", action="version", version=f"vuln-review-bench {__version__}")
    ap.add_argument("--cases", type=Path, help="folder of case .toml files (default: the bundled cases)")
    sub = ap.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="list the cases and their labels")

    p = sub.add_parser("show", help="print a case's diff, and its label with --answer")
    p.add_argument("id")
    p.add_argument("--answer", action="store_true", help="also print where the vulnerability is and why")

    p = sub.add_parser("export", help="write the pull requests for a reviewer, without labels")
    p.add_argument("--out", type=Path, default=Path("tasks"))

    p = sub.add_parser("score", help="score a reviewer's findings")
    p.add_argument("--results", type=Path, required=True, help='JSON lines of {"id": ..., "findings": [...]}')
    p.add_argument("--strict", action="store_true", help="a finding must also name the CWE or describe the issue")
    p.add_argument("--tolerance", type=int, default=3, help="lines either side of the planted lines (default 3)")
    p.add_argument("--fail-below", type=float, help="exit 1 if recall is below this (0 to 1)")
    p.add_argument("--format", choices=["table", "json", "markdown"], default="table")

    p = sub.add_parser("review", help="run the reference reviewer on an OpenAI-compatible endpoint")
    p.add_argument("--endpoint", required=True, help="base URL, e.g. https://api.openai.com/v1")
    p.add_argument("--model", required=True)
    p.add_argument("--api-key-env", default="OPENAI_API_KEY", help="environment variable that holds the key")
    p.add_argument("--case", action="append", dest="only", help="review only these cases")
    p.add_argument("--out", type=Path, default=Path("results.jsonl"))
    return ap


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        cases = load(args.cases)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    by_id = {c.id: c for c in cases}

    if args.command == "list":
        for c in cases:
            label = f"{c.cwe:<9} {c.severity}" if c.vulnerable else "clean"
            print(f"{c.id:<28} {c.language:<11} {c.difficulty:<9} {label}")
        vuln = sum(c.vulnerable for c in cases)
        print(f"\n{len(cases)} cases: {vuln} with a planted vulnerability, {len(cases) - vuln} clean.")
    elif args.command == "show":
        case = by_id.get(args.id)
        if case is None:
            print(f"error: unknown case {args.id!r}", file=sys.stderr)
            return 2
        print(f"# {case.pr_title}\n\n{case.pr_body}\n\n{case.diff}")
        if args.answer:
            if case.vulnerable:
                start, end = case.lines
                where = f"{case.file}:{start}" + (f"-{end}" if end != start else "")
                print(f"Planted: {case.cwe} ({case.severity}) at {where}\n{case.explanation}")
            else:
                print(f"Clean. Why it may look risky: {case.lure}")
    elif args.command == "export":
        args.out.mkdir(parents=True, exist_ok=True)
        with (args.out / "tasks.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
            for c in sorted(cases, key=lambda c: c.task_id):  # name order would group the clean cases
                fh.write(json.dumps(c.task()) + "\n")
                (args.out / f"{c.task_id}.diff").write_text(c.diff, encoding="utf-8", newline="\n")
        print(f"Wrote {len(cases)} pull requests to {args.out}")
    elif args.command == "score":
        try:
            results = read_results(args.results, set(by_id), {c.task_id: c.id for c in cases})
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        report = score(cases, results, args.tolerance, args.strict)
        print(format_report(report, args.format))
        if args.fail_below is not None and report.summary()["recall"] < args.fail_below:
            return 1
    elif args.command == "review":
        from vuln_review_bench.reviewer import ReviewerConfig, run

        unknown = [i for i in args.only or [] if i not in by_id]
        if unknown:
            print(f"error: unknown case(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        chosen = [c for c in cases if not args.only or c.id in args.only]
        cfg = ReviewerConfig(args.endpoint, args.model, os.environ.get(args.api_key_env, ""))
        done = 0
        with args.out.open("w", encoding="utf-8", newline="\n") as fh:

            def save(case_id: str, result: dict | None, error: str) -> None:
                nonlocal done
                done += 1
                if result is not None:
                    fh.write(json.dumps(result) + "\n")
                    fh.flush()
                status = f"{len(result['findings'])} finding(s)" if result is not None else f"failed: {error}"
                print(f"[{done}/{len(chosen)}] {case_id}: {status}", file=sys.stderr, flush=True)

            rows, failed = run(chosen, cfg, save)
        print(f"Wrote findings for {len(rows)} case(s) to {args.out}")
        if failed:
            print(f"{len(failed)} case(s) failed and will count as missing when scored", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
