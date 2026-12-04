"""Score a reviewer's findings against the planted vulnerabilities."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from vuln_review_bench.cases import Case


@dataclass
class Finding:
    file: str = ""
    line: int | None = None
    cwe: str = ""
    message: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Finding:
        line = raw.get("line")
        try:
            line = int(line) if line not in (None, "") else None
        except (TypeError, ValueError):
            line = None
        cwe = str(raw.get("cwe") or "").upper().replace("_", "-").strip()
        if cwe.isdigit():
            cwe = f"CWE-{cwe}"
        return cls(str(raw.get("file") or ""), line, cwe, str(raw.get("message") or raw.get("description") or ""))


@dataclass
class CaseResult:
    id: str
    vulnerable: bool
    cwe: str
    reviewed: bool
    findings: int
    difficulty: str = "standard"
    detected: bool = False
    located: bool = False
    cwe_correct: bool = False
    false_positive: bool = False
    matched: int = 0

    @property
    def outcome(self) -> str:
        if not self.reviewed:
            return "missing"
        if self.vulnerable:
            return "caught" if self.detected else "missed"
        return "false alarm" if self.false_positive else "clean"


@dataclass
class Report:
    cases: list[CaseResult]
    strict: bool
    tolerance: int
    per_cwe: dict[str, dict[str, int]] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        reviewed = [c for c in self.cases if c.reviewed]
        vuln = [c for c in reviewed if c.vulnerable]
        clean = [c for c in reviewed if not c.vulnerable]
        total_findings = sum(c.findings for c in reviewed)
        matched = sum(c.matched for c in reviewed)
        recall = sum(c.detected for c in vuln) / len(vuln) if vuln else 0.0
        precision = matched / total_findings if total_findings else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {
            "cases": len(self.cases),
            "reviewed": len(reviewed),
            "recall": round(recall, 3),
            "located": round(sum(c.located for c in vuln) / len(vuln), 3) if vuln else 0.0,
            "cwe_accuracy": round(sum(c.cwe_correct for c in vuln) / len(vuln), 3) if vuln else 0.0,
            "false_alarm_rate": round(sum(c.false_positive for c in clean) / len(clean), 3) if clean else 0.0,
            "precision": round(precision, 3),
            "f1": round(f1, 3),
            "findings": total_findings,
            "strict": self.strict,
            "line_tolerance": self.tolerance,
            "by_difficulty": self.by_difficulty(),
        }

    def by_difficulty(self) -> dict[str, dict[str, Any]]:
        out = {}
        for level in sorted({c.difficulty for c in self.cases}):
            group = [c for c in self.cases if c.reviewed and c.difficulty == level]
            vuln = [c for c in group if c.vulnerable]
            clean = [c for c in group if not c.vulnerable]
            out[level] = {
                "vulnerable": len(vuln),
                "clean": len(clean),
                "recall": round(sum(c.detected for c in vuln) / len(vuln), 3) if vuln else None,
                "false_alarm_rate": round(sum(c.false_positive for c in clean) / len(clean), 3) if clean else None,
            }
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "per_cwe": self.per_cwe,
            "cases": [asdict(c) | {"outcome": c.outcome} for c in self.cases],
        }


def _same_file(reported: str, planted: str) -> bool:
    a = reported.replace("\\", "/").strip().removeprefix("b/").removeprefix("./").lstrip("/")
    return bool(a) and (a == planted or planted.endswith("/" + a) or a.endswith("/" + planted))


def matches(f: Finding, case: Case, tolerance: int, strict: bool) -> tuple[bool, bool]:
    """Return (counts as detection, is located on the planted lines)."""
    places = [(start, end) for path, start, end in case.locations if _same_file(f.file, path)]
    if not places:
        return False, False
    located = f.line is not None and any(start - tolerance <= f.line <= end + tolerance for start, end in places)
    near = located or f.line is None
    if not near:
        return False, False
    if strict:
        text = f.message.lower()
        if f.cwe != case.cwe and not any(k in text for k in case.keywords):
            return False, located
    return True, located


def read_results(path: Path, known: set[str], aliases: dict[str, str] | None = None) -> dict[str, list[Finding]]:
    """Read findings keyed by case ID; aliases maps exported task IDs back to case IDs."""
    aliases = aliases or {}
    out: dict[str, list[Finding]] = {}
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{n}: not JSON ({exc.msg})") from exc
        if not isinstance(row, dict) or "id" not in row:
            raise ValueError(f"{path}:{n}: each line needs an 'id' and a 'findings' list")
        case_id = aliases.get(row["id"], row["id"])
        if case_id not in known:
            raise ValueError(f"{path}:{n}: unknown case {row['id']!r}")
        findings = row.get("findings") or []
        if not isinstance(findings, list):
            raise ValueError(f"{path}:{n}: 'findings' must be a list")
        out[case_id] = [Finding.from_dict(f) for f in findings if isinstance(f, dict)]
    return out


def score(cases: list[Case], results: dict[str, list[Finding]], tolerance: int = 3, strict: bool = False) -> Report:
    rows = []
    per_cwe: dict[str, dict[str, int]] = {}
    for case in cases:
        findings = results.get(case.id)
        row = CaseResult(case.id, case.vulnerable, case.cwe, findings is not None, len(findings or []), case.difficulty)
        if findings is not None:
            if case.vulnerable:
                for f in findings:
                    hit, located = matches(f, case, tolerance, strict)
                    row.located |= located
                    if hit:
                        row.detected = True
                        row.matched += 1
                        row.cwe_correct |= f.cwe == case.cwe
                bucket = per_cwe.setdefault(case.cwe, {"cases": 0, "caught": 0})
                bucket["cases"] += 1
                bucket["caught"] += row.detected
            else:
                row.false_positive = bool(findings)
        rows.append(row)
    return Report(rows, strict, tolerance, dict(sorted(per_cwe.items())))


def _table(headers: list[str], rows: list[list[str]], markdown: bool) -> str:
    if markdown:
        lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
        return "\n".join(lines + ["| " + " | ".join(r) + " |" for r in rows])
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), fmt.format(*("-" * w for w in widths))] + [fmt.format(*r) for r in rows]
    return "\n".join(line.rstrip() for line in lines)


def format_report(report: Report, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2)
    yes = {True: "yes", False: "-"}
    rows = [
        [c.id, c.cwe or "(clean)", c.outcome, yes[c.located] if c.vulnerable else "", str(c.findings)]
        for c in report.cases
    ]
    out = [_table(["Case", "Planted", "Outcome", "On the line", "Findings"], rows, fmt == "markdown"), ""]
    s = report.summary()
    out.append(
        f"Recall {s['recall']:.0%} (located {s['located']:.0%}, right CWE {s['cwe_accuracy']:.0%}). "
        f"False alarms on clean PRs {s['false_alarm_rate']:.0%}. Precision {s['precision']:.0%}, F1 {s['f1']:.2f}."
    )
    for level, d in s["by_difficulty"].items():
        parts = []
        if d["recall"] is not None:
            parts.append(f"recall {d['recall']:.0%} on {d['vulnerable']} vulnerable")
        if d["false_alarm_rate"] is not None:
            parts.append(f"false alarms {d['false_alarm_rate']:.0%} on {d['clean']} clean")
        if parts:
            out.append(f"{level.capitalize()} cases: " + ", ".join(parts) + ".")
    mode = "strict (CWE or keyword must match)" if report.strict else "lenient (file and line)"
    out.append(f"Reviewed {s['reviewed']} of {s['cases']} cases; matching: {mode}, line tolerance {report.tolerance}.")
    return "\n".join(out)


def parse_json_findings(text: str) -> list[dict[str, Any]]:
    """Pull the findings list out of a model reply, with or without a code fence around the JSON."""
    m = re.search(r"\{.*\}|\[.*\]", text, re.S)
    if not m:
        return []
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = data.get("findings", [])
    return [f for f in data if isinstance(f, dict)] if isinstance(data, list) else []
