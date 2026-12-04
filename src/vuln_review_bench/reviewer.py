"""A reference reviewer for any OpenAI-compatible chat endpoint, so the benchmark can be tried end to end."""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from vuln_review_bench.cases import Case
from vuln_review_bench.score import parse_json_findings

PROMPT = """You are reviewing a pull request for security problems.

Report only security vulnerabilities that this change introduces. Do not report style, performance or problems that
existed before the change. If the change is safe, report nothing.

Reply with JSON only, in this shape:
{"findings": [{"file": "path/in/diff", "line": 12, "cwe": "CWE-89", "severity": "high", "message": "..."}]}
Use the line number in the new version of the file.

Pull request title: {title}
Description: {body}

Diff:
{diff}"""


@dataclass
class ReviewerConfig:
    endpoint: str
    model: str
    api_key: str = ""
    timeout: float = 120.0
    temperature: float = 0.0


def prompt_for(case: Case) -> str:
    task = case.task()
    return PROMPT.replace("{title}", task["title"]).replace("{body}", task["body"]).replace("{diff}", task["diff"])


def _post(cfg: ReviewerConfig, payload: dict[str, Any]) -> dict[str, Any]:
    url = cfg.endpoint.rstrip("/") + "/chat/completions"
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"endpoint must be http or https: {cfg.endpoint}")
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"
    req = urllib.request.Request(url, json.dumps(payload).encode(), headers, method="POST")
    with urllib.request.urlopen(req, timeout=cfg.timeout) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def review(case: Case, cfg: ReviewerConfig) -> dict[str, Any]:
    payload = {
        "model": cfg.model,
        "temperature": cfg.temperature,
        "messages": [{"role": "user", "content": prompt_for(case)}],
    }
    reply = _post(cfg, payload)
    text = reply["choices"][0]["message"].get("content") or ""
    return {"id": case.id, "findings": parse_json_findings(text)}


def run(cases: list[Case], cfg: ReviewerConfig) -> list[dict[str, Any]]:
    return [review(c, cfg) for c in cases]
