"""A reference reviewer for any OpenAI-compatible chat endpoint, so the benchmark can be tried end to end."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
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
    retries: int = 4
    retry_wait: float = 5.0


class EndpointError(RuntimeError):
    """The model endpoint refused or failed a request, after any retries."""


RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRY_DELAY = 120.0


def prompt_for(case: Case) -> str:
    task = case.task()
    return PROMPT.replace("{title}", task["title"]).replace("{body}", task["body"]).replace("{diff}", task["diff"])


def _error_message(exc: urllib.error.HTTPError) -> tuple[str, float]:
    """The provider's error message, and how long it asks us to wait before retrying (0 if it does not say)."""
    try:
        body = json.loads(exc.read().decode("utf-8", "replace"))
        body = body[0] if isinstance(body, list) and body else body
        error = body["error"]
        delay = 0.0
        for detail in error.get("details", []):
            if isinstance(detail, dict) and str(detail.get("retryDelay", "")).endswith("s"):
                delay = float(detail["retryDelay"][:-1])
        return f"HTTP {exc.code}: {error['message'].splitlines()[0]}", delay
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return f"HTTP {exc.code}: {exc.reason}", 0.0


def _post(cfg: ReviewerConfig, payload: dict[str, Any]) -> dict[str, Any]:
    url = cfg.endpoint.rstrip("/") + "/chat/completions"
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"endpoint must be http or https: {cfg.endpoint}")
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"
    data = json.dumps(payload).encode()
    for attempt in range(cfg.retries + 1):
        req = urllib.request.Request(url, data, headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=cfg.timeout) as resp:  # nosec B310
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            message, delay = _error_message(exc)
            if exc.code not in RETRY_STATUS or delay > MAX_RETRY_DELAY:
                # A long requested delay means a daily quota is used up; retrying now only wastes time.
                raise EndpointError(message) from exc
        except (TimeoutError, urllib.error.URLError) as exc:
            message = f"request failed: {exc}"
        if attempt < cfg.retries:
            time.sleep(cfg.retry_wait * 2**attempt)
    raise EndpointError(message)


def review(case: Case, cfg: ReviewerConfig) -> dict[str, Any]:
    payload = {
        "model": cfg.model,
        "temperature": cfg.temperature,
        "messages": [{"role": "user", "content": prompt_for(case)}],
    }
    reply = _post(cfg, payload)
    text = reply["choices"][0]["message"].get("content") or ""
    return {"id": case.id, "findings": parse_json_findings(text)}


def run(
    cases: list[Case], cfg: ReviewerConfig, on_result: Callable[[str, dict[str, Any] | None, str], None] | None = None
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Review each case. Returns the results and, separately, the cases the endpoint failed on.

    on_result, if given, is called after each case with (case id, result or None, error message or "").
    """
    results, failed = [], {}
    for case in cases:
        try:
            result = review(case, cfg)
        except EndpointError as exc:
            failed[case.id] = str(exc)
            if on_result:
                on_result(case.id, None, str(exc))
            continue
        results.append(result)
        if on_result:
            on_result(case.id, result, "")
    return results, failed
