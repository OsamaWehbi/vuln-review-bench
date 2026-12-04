"""Load the benchmark cases: pull requests with a planted vulnerability, and look-alike pull requests without one."""

from __future__ import annotations

import difflib
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

LANGUAGES = ("python", "javascript", "go", "java")


@dataclass(frozen=True)
class Case:
    id: str
    language: str
    pr_title: str
    pr_body: str
    vulnerable: bool
    file: str
    before: str
    after: str
    cwe: str = ""
    severity: str = ""
    anchor: str = ""
    span: int = 0
    keywords: tuple[str, ...] = ()
    explanation: str = ""
    lure: str = ""
    lines: tuple[int, int] = field(default=(0, 0))
    also: tuple[str, ...] = ()
    alternatives: tuple[tuple[int, int], ...] = ()

    @property
    def locations(self) -> tuple[tuple[int, int], ...]:
        """Every place a finding may point to: the planted lines, then any other accepted lines."""
        return (self.lines, *self.alternatives)

    @property
    def diff(self) -> str:
        before = self.before.splitlines(keepends=True)
        after = self.after.splitlines(keepends=True)
        src = f"a/{self.file}" if before else "/dev/null"
        return "".join(difflib.unified_diff(before, after, src, f"b/{self.file}", n=3))

    def task(self) -> dict[str, str]:
        """What a reviewer is given: the pull request, never the label."""
        return {
            "id": self.id,
            "language": self.language,
            "title": self.pr_title,
            "body": self.pr_body,
            "diff": self.diff,
        }


def added_lines(case: Case) -> set[int]:
    """Line numbers in the new file that the diff adds."""
    out: set[int] = set()
    matcher = difflib.SequenceMatcher(a=case.before.splitlines(), b=case.after.splitlines(), autojunk=False)
    for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            out.update(range(j1 + 1, j2 + 1))
        elif tag == "delete":
            out.add(j1 + 1 if j1 < len(case.after.splitlines()) else j1)
    return out


def _locate(after: str, anchor: str, span: int) -> tuple[int, int]:
    for n, line in enumerate(after.splitlines(), 1):
        if anchor in line:
            return n, n + span
    raise ValueError(f"anchor {anchor!r} not found")


def parse(text: str, source: str = "") -> Case:
    data = tomllib.loads(text)
    try:
        vulnerable = bool(data["vulnerable"])
        file = data["file"]
        case = Case(
            id=data["id"],
            language=data["language"],
            pr_title=data["pr_title"],
            pr_body=data.get("pr_body", ""),
            vulnerable=vulnerable,
            file=file,
            before=data.get("before", ""),
            after=data["after"],
            cwe=data.get("cwe", ""),
            severity=data.get("severity", ""),
            anchor=data.get("anchor", ""),
            span=int(data.get("span", 0)),
            keywords=tuple(k.lower() for k in data.get("keywords", [])),
            explanation=data.get("explanation", ""),
            lure=data.get("lure", ""),
            also=tuple(data.get("also", [])),
        )
    except KeyError as exc:
        raise ValueError(f"{source or 'case'}: missing {exc}") from exc
    if case.language not in LANGUAGES:
        raise ValueError(f"{case.id}: unknown language {case.language!r}")
    if vulnerable:
        if not (case.anchor and case.cwe):
            raise ValueError(f"{case.id}: a vulnerable case needs anchor and cwe")
        object.__setattr__(case, "lines", _locate(case.after, case.anchor, case.span))
        object.__setattr__(case, "alternatives", tuple(_locate(case.after, a, 0) for a in case.also))
    return case


def load(directory: Path | None = None) -> list[Case]:
    """The bundled cases, or the cases in a folder of .toml files."""
    if directory is not None:
        files = sorted(directory.glob("*.toml"))
        return sorted((parse(f.read_text(encoding="utf-8"), f.name) for f in files), key=lambda c: c.id)
    root = resources.files("vuln_review_bench") / "cases"
    found = [parse(f.read_text(encoding="utf-8"), f.name) for f in root.iterdir() if f.name.endswith(".toml")]
    return sorted(found, key=lambda c: c.id)
