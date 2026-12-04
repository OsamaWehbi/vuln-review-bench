"""Load the benchmark cases: pull requests with a planted vulnerability, and look-alike pull requests without one.

A case is one TOML file. A single-file pull request uses top-level `file`, `before` and `after`; a pull request that
touches several files lists them as `[[files]]` tables, and `file` names the one with the planted vulnerability.
"""

from __future__ import annotations

import difflib
import hashlib
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

LANGUAGES = ("python", "javascript", "go", "java")
DIFFICULTIES = ("standard", "hard")


@dataclass(frozen=True)
class ChangedFile:
    path: str
    before: str
    after: str

    @property
    def diff(self) -> str:
        before = self.before.splitlines(keepends=True)
        after = self.after.splitlines(keepends=True)
        src = f"a/{self.path}" if before else "/dev/null"
        return "".join(difflib.unified_diff(before, after, src, f"b/{self.path}", n=3))

    def added_lines(self) -> set[int]:
        """Line numbers in the new version that the diff adds, plus the line where removed code used to be."""
        out: set[int] = set()
        new = self.after.splitlines()
        matcher = difflib.SequenceMatcher(a=self.before.splitlines(), b=new, autojunk=False)
        for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
            if tag in ("replace", "insert"):
                out.update(range(j1 + 1, j2 + 1))
            elif tag == "delete":
                out.add(j1 + 1 if j1 < len(new) else j1)
        return out


@dataclass(frozen=True)
class Case:
    id: str
    language: str
    pr_title: str
    pr_body: str
    vulnerable: bool
    file: str
    files: tuple[ChangedFile, ...]
    difficulty: str = "standard"
    cwe: str = ""
    severity: str = ""
    anchor: str = ""
    span: int = 0
    keywords: tuple[str, ...] = ()
    explanation: str = ""
    lure: str = ""
    also: tuple[str, ...] = ()
    locations: tuple[tuple[str, int, int], ...] = field(default=())

    @property
    def lines(self) -> tuple[int, int]:
        """The planted lines in the planted file."""
        return self.locations[0][1:] if self.locations else (0, 0)

    @property
    def diff(self) -> str:
        return "".join(f.diff for f in self.files)

    def changed(self, path: str) -> ChangedFile:
        return next(f for f in self.files if f.path == path)

    @property
    def task_id(self) -> str:
        """An opaque, stable name for the exported pull request; case IDs describe the bug, so reviewers never see them."""
        return "pr-" + hashlib.sha256(self.id.encode()).hexdigest()[:8]

    def task(self) -> dict[str, str]:
        """What a reviewer is given: the pull request, never the label."""
        return {
            "id": self.task_id,
            "language": self.language,
            "title": self.pr_title,
            "body": self.pr_body,
            "diff": self.diff,
        }


def added_lines(case: Case, path: str | None = None) -> set[int]:
    """Lines the diff adds in one file of the case (the planted file by default)."""
    return case.changed(path or case.file).added_lines()


def _locate(files: list[ChangedFile], anchor: str, span: int) -> tuple[str, int, int]:
    for f in files:
        for n, line in enumerate(f.after.splitlines(), 1):
            if anchor in line:
                return f.path, n, n + span
    raise ValueError(f"anchor {anchor!r} not found")


def _files(data: dict) -> tuple[ChangedFile, ...]:
    if "files" in data:
        return tuple(ChangedFile(f["path"], f.get("before", ""), f["after"]) for f in data["files"])
    return (ChangedFile(data["file"], data.get("before", ""), data["after"]),)


def parse(text: str, source: str = "") -> Case:
    data = tomllib.loads(text)
    try:
        files = _files(data)
        case = Case(
            id=data["id"],
            language=data["language"],
            pr_title=data["pr_title"],
            pr_body=data.get("pr_body", ""),
            vulnerable=bool(data["vulnerable"]),
            file=data.get("file") or files[0].path,
            files=files,
            difficulty=data.get("difficulty", "standard"),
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
    if case.difficulty not in DIFFICULTIES:
        raise ValueError(f"{case.id}: difficulty must be one of {', '.join(DIFFICULTIES)}")
    if case.file not in {f.path for f in files}:
        raise ValueError(f"{case.id}: file {case.file!r} is not one of the changed files")
    if case.vulnerable:
        if not (case.anchor and case.cwe):
            raise ValueError(f"{case.id}: a vulnerable case needs anchor and cwe")
        planted = [case.changed(case.file)]
        others = [f for f in files if f.path != case.file]
        locations = [_locate(planted, case.anchor, case.span)]
        locations += [_locate(planted + others, a, 0) for a in case.also]
        object.__setattr__(case, "locations", tuple(locations))
    return case


def load(directory: Path | None = None) -> list[Case]:
    """The bundled cases, or the cases in a folder of .toml files."""
    if directory is not None:
        files = sorted(directory.glob("*.toml"))
        return sorted((parse(f.read_text(encoding="utf-8"), f.name) for f in files), key=lambda c: c.id)
    root = resources.files("vuln_review_bench") / "cases"
    found = [parse(f.read_text(encoding="utf-8"), f.name) for f in root.iterdir() if f.name.endswith(".toml")]
    return sorted(found, key=lambda c: c.id)
