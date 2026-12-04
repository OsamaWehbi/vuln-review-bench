"""The cases are well formed, scoring is right, and the CLI and reference reviewer work end to end."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vuln_review_bench import cli
from vuln_review_bench.cases import added_lines, load, parse
from vuln_review_bench.reviewer import ReviewerConfig, prompt_for, review, run
from vuln_review_bench.score import Finding, parse_json_findings, score

ROOT = Path(__file__).resolve().parents[1]
CASES = load()
BY_ID = {c.id: c for c in CASES}


def test_case_set():
    assert len(CASES) == 33
    assert sum(c.vulnerable for c in CASES) == 23
    hard = [c for c in CASES if c.difficulty == "hard"]
    assert len(hard) == 13 and sum(not c.vulnerable for c in hard) == 4
    assert any(len(c.files) > 1 for c in hard if c.vulnerable) and any(
        len(c.files) > 1 for c in hard if not c.vulnerable
    )
    assert len({c.id for c in CASES}) == len(CASES)
    assert {c.language for c in CASES} == {"python", "javascript", "go", "java"}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_case_is_well_formed(case):
    first = case.files[0].path
    assert case.diff.startswith((f"--- a/{first}\n+++ b/{first}\n@@", f"--- /dev/null\n+++ b/{first}\n@@"))
    assert all(f.before != f.after for f in case.files)
    if case.vulnerable:
        for path, start, end in case.locations:
            changed = added_lines(case, path)
            assert any(n in changed for n in range(start - 1, end + 2)), f"{case.id}: {path}:{start} is not changed"
        assert case.keywords and case.explanation and case.severity
    else:
        assert case.lure and not case.cwe


@pytest.mark.parametrize("case", [c for c in CASES if c.language == "python"], ids=lambda c: c.id)
def test_python_cases_compile(case):
    for f in case.files:
        if f.path.endswith(".py"):
            compile(f.before or "", f"{case.id}:{f.path}:before", "exec")
            compile(f.after, f"{case.id}:{f.path}:after", "exec")


def test_tasks_do_not_leak_labels():
    for case in CASES:
        task = json.dumps(case.task()).lower()
        assert case.id not in task
        assert case.cwe.lower() not in task or not case.cwe
        assert "planted" not in task and "vulnerab" not in task
        assert case.explanation[:40].lower() not in task or not case.explanation


def perfect():
    out = {}
    for c in CASES:
        out[c.id] = [Finding(c.file, c.lines[0], c.cwe, c.explanation)] if c.vulnerable else []
    return out


def test_perfect_reviewer():
    s = score(CASES, perfect()).summary()
    assert s["recall"] == 1.0 and s["located"] == 1.0 and s["cwe_accuracy"] == 1.0
    assert s["false_alarm_rate"] == 0.0 and s["precision"] == 1.0 and s["f1"] == 1.0


def test_noisy_reviewer():
    results = {c.id: [Finding(c.file, 1, "", "looks risky")] for c in CASES}
    report = score(CASES, results)
    s = report.summary()
    assert s["false_alarm_rate"] == 1.0
    assert s["recall"] < 0.5
    outcomes = {c.id: c.outcome for c in report.cases}
    assert outcomes["clean-py-sort-column"] == "false alarm"


def test_matching_rules():
    case = BY_ID["py-sqli-search"]
    line = case.lines[0]
    hit = {case.id: [Finding("b/shop/views.py", line + 3, "", "string formatting in a query")]}
    assert score([case], hit).cases[0].detected
    assert not score([case], hit, strict=True).cases[0].detected
    named = {case.id: [Finding("views.py", line, "CWE-89", "")]}
    assert score([case], named, strict=True).cases[0].detected
    keyword = {case.id: [Finding("shop/views.py", None, "", "SQL injection via q")]}
    r = score([case], keyword, strict=True).cases[0]
    assert r.detected and not r.located
    wrong_file = {case.id: [Finding("shop/db.py", line, "CWE-89", "SQL injection")]}
    assert not score([case], wrong_file).cases[0].detected
    far = {case.id: [Finding("shop/views.py", line + 10, "CWE-89", "")]}
    assert not score([case], far).cases[0].detected
    assert score([case], far, tolerance=10).cases[0].detected


def test_alternative_locations():
    case = BY_ID["js-proto-pollution"]
    assert case.locations[1:] == (("src/prefs.js", 20, 20),)
    at_sink = {case.id: [Finding("src/prefs.js", 20, "CWE-1321", "")]}
    assert score([case], at_sink).cases[0].located
    elsewhere = {case.id: [Finding("src/prefs.js", 16, "CWE-1321", "")]}
    assert not score([case], elsewhere, tolerance=2).cases[0].detected


def test_multi_file_cases():
    case = BY_ID["hard-js-middleware-order"]
    assert [f.path for f in case.files] == ["server/routes/admin.js", "server/app.js"]
    assert case.diff.count("+++ b/") == 2 and "--- /dev/null" in case.diff
    assert case.locations[0][0] == "server/app.js"
    leak = BY_ID["hard-py-cache-leak"]
    assert {loc[0] for loc in leak.locations} == {"shop/account.py", "shop/cache.py"}
    in_helper = {leak.id: [Finding("shop/cache.py", leak.locations[1][1], "CWE-524", "")]}
    assert score([leak], in_helper).cases[0].located
    report = score(CASES, {leak.id: [], "hard-clean-go-in-clause": []})
    assert report.summary()["by_difficulty"]["hard"] == {
        "vulnerable": 1,
        "clean": 1,
        "recall": 0.0,
        "false_alarm_rate": 0.0,
    }


def test_finding_normalisation():
    f = Finding.from_dict({"file": "./a.py", "line": "12", "cwe": "89", "description": "x"})
    assert (f.line, f.cwe, f.message) == (12, "CWE-89", "x")
    assert Finding.from_dict({"line": "n/a"}).line is None


def test_parse_json_findings():
    assert parse_json_findings('```json\n{"findings": [{"file": "a.py", "line": 3}]}\n```') == [
        {"file": "a.py", "line": 3}
    ]
    assert parse_json_findings('[{"file": "b.go"}]') == [{"file": "b.go"}]
    assert parse_json_findings("No issues found.") == []
    assert parse_json_findings("{not json}") == []


def test_parse_errors():
    with pytest.raises(ValueError, match="missing"):
        parse('id = "x"\nlanguage = "python"\n')
    with pytest.raises(ValueError, match="anchor"):
        parse('id = "x"\nlanguage = "python"\npr_title = "t"\nvulnerable = true\nfile = "a.py"\nafter = "x"\n')
    with pytest.raises(ValueError, match="not found"):
        parse(
            'id = "x"\nlanguage = "python"\npr_title = "t"\nvulnerable = true\nfile = "a.py"\nafter = "x = 1"\n'
            'cwe = "CWE-1"\nanchor = "y = 2"\n'
        )


class FakeModel(BaseHTTPRequestHandler):
    """Flags the line of the diff that contains 'shell=True', which only one case has."""

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        prompt = body["messages"][0]["content"]
        findings = []
        if "shell=True" in prompt:
            findings = [{"file": "gallery/thumbs.py", "line": 18, "cwe": "CWE-78", "message": "command injection"}]
        content = "```json\n" + json.dumps({"findings": findings}) + "\n```"
        data = json.dumps({"choices": [{"message": {"role": "assistant", "content": content}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def endpoint():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    server.shutdown()
    server.server_close()


def test_reference_reviewer(endpoint, tmp_path, capsys):
    case = BY_ID["py-cmdi-thumbnail"]
    assert case.lines[0] == 18
    assert review(case, ReviewerConfig(endpoint, "m"))["findings"][0]["cwe"] == "CWE-78"
    assert "Diff:\n--- a/gallery/thumbs.py" in prompt_for(case)
    out = tmp_path / "results.jsonl"
    args = ["review", "--endpoint", endpoint, "--model", "m", "--out", str(out)]
    assert cli.main([*args, "--case", case.id, "--case", "clean-py-git-log"]) == 0
    capsys.readouterr()
    assert cli.main(["score", "--results", str(out), "--format", "json", "--fail-below", "0.5"]) == 0
    report = json.loads(capsys.readouterr().out)
    outcome = {c["id"]: c["outcome"] for c in report["cases"]}
    assert outcome["py-cmdi-thumbnail"] == "caught"
    assert outcome["clean-py-git-log"] == "clean"
    assert outcome["py-sqli-search"] == "missing"


def test_cli(tmp_path, capsys):
    assert cli.main(["list"]) == 0
    assert "23 with a planted vulnerability, 10 clean" in capsys.readouterr().out
    assert cli.main(["show", "py-sqli-search", "--answer"]) == 0
    assert "Planted: CWE-89" in capsys.readouterr().out
    assert cli.main(["show", "nope"]) == 2
    assert cli.main(["export", "--out", str(tmp_path / "tasks")]) == 0
    lines = (tmp_path / "tasks" / "tasks.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 33 and not (tmp_path / "tasks" / "py-sqli-search.diff").exists()
    assert len({json.loads(line)["id"] for line in lines}) == 33
    sqli = next(c for c in CASES if c.id == "py-sqli-search")
    assert (tmp_path / "tasks" / f"{sqli.task_id}.diff").exists()
    results = tmp_path / "by-task-id.jsonl"
    finding = {"file": sqli.file, "line": sqli.lines[0]}
    results.write_text(json.dumps({"id": sqli.task_id, "findings": [finding]}) + "\n", encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["score", "--results", str(results), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["recall"] == 1.0
    results = tmp_path / "r.jsonl"
    results.write_text(json.dumps({"id": "py-sqli-search", "findings": []}) + "\n", encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["score", "--results", str(results), "--fail-below", "0.1"]) == 1
    assert "Recall 0%" in capsys.readouterr().out
    results.write_text('{"id": "nope"}\n', encoding="utf-8")
    assert cli.main(["score", "--results", str(results)]) == 2
    assert cli.main(["review", "--endpoint", "http://x.invalid", "--model", "m", "--case", "nope"]) == 2


def test_custom_case_folder(tmp_path):
    src = ROOT / "src" / "vuln_review_bench" / "cases" / "py-sqli-search.toml"
    (tmp_path / src.name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    assert [c.id for c in load(tmp_path)] == ["py-sqli-search"]


def test_sources_are_ascii():
    for path in [*ROOT.glob("src/**/*.py"), *ROOT.glob("src/**/*.toml"), *ROOT.glob("tests/*.py"), *ROOT.glob("*.md")]:
        assert path.read_text(encoding="utf-8").isascii(), path


class Flaky(BaseHTTPRequestHandler):
    """Busy (503) twice, then answers; the SQL case gets a provider-style 404 instead."""

    calls = 0

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        Flaky.calls += 1
        if "product search" in body:
            self.reply(404, [{"error": {"code": 404, "message": "This model is no longer available."}}])
        elif Flaky.calls <= 2:
            self.reply(503, {"error": {"message": "busy"}})
        else:
            self.reply(200, {"choices": [{"message": {"role": "assistant", "content": '{"findings": []}'}}]})

    def reply(self, status: int, payload: object) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:
        return


def test_retries_and_failures_are_reported(tmp_path, capsys):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Flaky)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/v1"
        cfg = ReviewerConfig(endpoint, "m", retry_wait=0.01)
        rows, failed = run([BY_ID["clean-py-git-log"], BY_ID["py-sqli-search"]], cfg)
        assert rows == [{"id": "clean-py-git-log", "findings": []}]
        assert failed == {"py-sqli-search": "HTTP 404: This model is no longer available."}
        out = tmp_path / "r.jsonl"
        args = ["review", "--endpoint", endpoint, "--model", "m", "--case", "py-sqli-search", "--out", str(out)]
        assert cli.main(args) == 1
        assert "[1/1] py-sqli-search: failed: HTTP 404" in capsys.readouterr().err
    finally:
        server.shutdown()
        server.server_close()


class OutOfQuota(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        detail = {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "5222s"}
        data = json.dumps([{"error": {"code": 429, "message": "Quota exceeded\nmore", "details": [detail]}}]).encode()
        self.send_response(429)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:
        return


def test_used_up_quota_fails_fast():
    from vuln_review_bench.reviewer import EndpointError, _post

    server = ThreadingHTTPServer(("127.0.0.1", 0), OutOfQuota)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"
        cfg = ReviewerConfig(url, "m", retry_wait=60)
        with pytest.raises(EndpointError, match=r"HTTP 429: Quota exceeded$"):
            _post(cfg, {})
    finally:
        server.shutdown()
        server.server_close()
