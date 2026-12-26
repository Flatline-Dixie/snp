import csv
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import ssl
import threading
import time
from datetime import date, timedelta

import pytest

from silentnight.cli import main
from silentnight.config import DetectionPattern, load_allowed_hosts
from silentnight.probe import (
    DEFAULT_WORDLIST,
    ProbeResult,
    ProbeSpec,
    _digest,
    _is_soft_404,
    _looks_real,
    _probe_base_url,
    probe_wellknown,
)
from silentnight.resource_discovery import retrieve_resources
from silentnight.source_view import render_sources, save_public_sources
from silentnight.url_validation import URLValidationError, display_url
from silentnight.web_fetch import FetchedResponse, SafeFetcher, UA_PRESETS, URLScope, WebFetchError
from silentnight.web_models import SourceResource, WebScanResult
from silentnight.web_reporting import write_web_report
from silentnight.web_scanner import scan_resources


@dataclass
class MockSite:
    base_url: str
    routes: dict[str, tuple[int, dict[str, str], bytes, float]] = field(default_factory=dict)
    requests: list[str] = field(default_factory=list)
    authorization_headers: list[str | None] = field(default_factory=list)
    request_times: list[float] = field(default_factory=list)
    user_agents: list[str | None] = field(default_factory=list)
    accept_encodings: list[str | None] = field(default_factory=list)


@pytest.fixture
def mock_site():
    site = MockSite("")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            site.requests.append(self.path)
            site.authorization_headers.append(self.headers.get("Authorization"))
            site.request_times.append(time.monotonic())
            site.user_agents.append(self.headers.get("User-Agent"))
            site.accept_encodings.append(self.headers.get("Accept-Encoding"))
            status, headers, body, delay = site.routes.get(
                self.path,
                (404, {"Content-Type": "text/plain"}, b"not found", 0),
            )
            if delay:
                time.sleep(delay)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

        def log_message(self, _format: str, *_args: object) -> None:
            del _format, _args
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    site.base_url = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield site
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _fetcher(
    url: str,
    *,
    local_lab: bool = True,
    allowed_hosts: set[str] | None = None,
    timeout: float = 1,
    max_bytes: int = 100_000,
) -> SafeFetcher:
    return SafeFetcher(
        URLScope(url, allow_local_networks=local_lab, allowed_hosts=allowed_hosts),
        timeout=timeout,
        max_bytes=max_bytes,
        request_delay=0.05,
    )


def test_scope_blocks_private_networks_without_local_lab(mock_site: MockSite) -> None:
    url = f"{mock_site.base_url}/"
    scope = URLScope(url)

    with pytest.raises(URLValidationError, match="--local-lab"):
        scope.validate(url)
    assert mock_site.requests == []


def test_credential_path_is_not_requested_or_exposed() -> None:
    scope = URLScope("https://example.com/")
    secret_url = "https://example.com/password/PathSecretValue"

    with pytest.raises(URLValidationError, match="credential-like path"):
        scope.validate(secret_url)
    assert "PathSecretValue" not in display_url(secret_url)
    assert "AbCdEf1234" not in display_url("https://example.com/api-key=AbCdEf1234/app.js")


def test_credential_urls_send_basic_auth_when_explicitly_allowed(mock_site: MockSite) -> None:
    url = f"{mock_site.base_url.replace('://', '://user:pass@')}/private?token=QuerySecret123"
    mock_site.routes["/private?token=QuerySecret123"] = (
        200,
        {"Content-Type": "text/plain"},
        b"source",
        0,
    )
    scope = URLScope(url, allow_local_networks=True, allow_credential_urls=True)
    fetcher = SafeFetcher(scope, request_delay=0.05)

    response = fetcher.fetch(url)

    assert response.body == b"source"
    assert mock_site.authorization_headers == ["Basic dXNlcjpwYXNz"]
    assert "user:pass" not in fetcher._display(url)
    assert "QuerySecret123" in fetcher._display(url)


def test_inspect_cli_allows_credential_urls(mock_site: MockSite, capsys) -> None:
    url = f"{mock_site.base_url.replace('://', '://user:pass@')}/private?token=QuerySecret123"
    mock_site.routes["/private?token=QuerySecret123"] = (
        200,
        {"Content-Type": "text/plain"},
        b"source",
        0,
    )

    status = main(
        [
            "inspect",
            url,
            "--local-lab",
            "--allow-credential-urls",
            "--request-delay",
            "0.05",
        ]
    )
    capsys.readouterr()

    assert status == 0
    assert mock_site.authorization_headers == ["Basic dXNlcjpwYXNz"]


def test_redirects_are_checked_against_authorized_scope(mock_site: MockSite) -> None:
    external = f"http://localhost:{mock_site.base_url.rsplit(':', 1)[1]}/private"
    mock_site.routes["/redirect"] = (
        302,
        {"Location": external},
        b"",
        0,
    )
    url = f"{mock_site.base_url}/redirect"

    with pytest.raises(WebFetchError, match="outside the authorized scope"):
        _fetcher(url).fetch(url)
    assert mock_site.requests == ["/redirect"]


def test_redirect_within_scope_and_additional_host_authorization(mock_site: MockSite) -> None:
    mock_site.routes["/redirect"] = (
        302,
        {"Location": "/page"},
        b"",
        0,
    )
    mock_site.routes["/page"] = (200, {"Content-Type": "text/html"}, b"<html/>", 0)
    initial = f"{mock_site.base_url}/redirect"
    response = _fetcher(initial).fetch(initial)
    assert response.url.endswith("/page")

    mock_site.routes["/index.html"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script src="http://localhost:'
        + mock_site.base_url.rsplit(":", 1)[1].encode()
        + b'/public.js"></script>',
        0,
    )
    mock_site.routes["/public.js"] = (
        200,
        {"Content-Type": "application/javascript"},
        b"const visible = true;",
        0,
    )
    root_url = f"{mock_site.base_url}/index.html"
    result = retrieve_resources(
        root_url,
        _fetcher(root_url, allowed_hosts={"localhost"}),
    )
    assert not result.errors, result.errors
    assert [resource.kind for resource in result.resources] == ["html", "javascript"]
    assert "/public.js" in mock_site.requests


def test_timeout_and_response_size_limit_are_reported(mock_site: MockSite) -> None:
    mock_site.routes["/slow"] = (
        200,
        {"Content-Type": "text/plain"},
        b"slow",
        0.2,
    )
    mock_site.routes["/large"] = (
        200,
        {"Content-Type": "text/plain"},
        b"x" * 100,
        0,
    )
    slow_url = f"{mock_site.base_url}/slow"
    with pytest.raises(WebFetchError, match="timed out"):
        _fetcher(slow_url, timeout=0.05).fetch(slow_url)

    large_url = f"{mock_site.base_url}/large"
    with pytest.raises(WebFetchError, match="size limit"):
        _fetcher(large_url, max_bytes=20).fetch(large_url)


def test_binary_resources_are_skipped_without_scanning(mock_site: MockSite) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script src="/app.js"></script>',
        0,
    )
    mock_site.routes["/app.js"] = (
        200,
        {"Content-Type": "application/javascript"},
        b"\0binary",
        0,
    )
    url = mock_site.base_url + "/"

    result = retrieve_resources(url, _fetcher(url))

    assert [resource.kind for resource in result.resources] == ["html"]
    assert result.errors == [
        {"url": mock_site.base_url + "/app.js", "reason": "binary response was not inspected"}
    ]


def test_assets_source_maps_comments_and_deduplicated_masked_findings(mock_site: MockSite) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html; charset=utf-8"},
        b"""<!doctype html>
<script src="/app.js"></script>
<link rel="stylesheet" href="/site.css">
<script>const password = "InlineSecret-1234";</script>
""",
        0,
    )
    js = (
        "const password='SuperSecretPassword-48';"
        "const password='SuperSecretPassword-48';"
        + "const label='"
        + ("z" * 180)
        + "';\n"
        "// TODO remove exposed API key from this comment\n"
        "//# sourceMappingURL=/app.js.map\n"
    )
    mock_site.routes["/app.js"] = (
        200,
        {"Content-Type": "application/javascript"},
        js.encode(),
        0,
    )
    mock_site.routes["/site.css"] = (
        200,
        {"Content-Type": "text/css"},
        b".x { color: red; }",
        0,
    )
    source_map = {
        "version": 3,
        "sources": ["src/app.ts"],
        "sourcesContent": ["const API_TOKEN = 'SourceMapSecret-123';\n"],
    }
    mock_site.routes["/app.js.map"] = (
        200,
        {"Content-Type": "application/json"},
        json.dumps(source_map).encode(),
        0,
    )

    root_url = mock_site.base_url + "/"
    result = retrieve_resources(root_url, _fetcher(root_url))
    findings = scan_resources(result.resources)
    assert any(
        item.finding_type == "hardcoded password"
        and item.resource_url.endswith("/")
        and item.line == 4
        for item in findings
    )
    js_findings = [
        item for item in findings
        if item.resource_url.endswith("/app.js") and item.finding_type == "hardcoded password"
    ]
    assert len(js_findings) == 1
    assert js_findings[0].line == 1
    assert any(item.finding_type == "potentially sensitive comment" for item in findings)
    assert any(item.resource_url.endswith("sourcesContent[0]") for item in findings)
    assert "SuperSecretPassword-48" not in repr(findings)
    assert "InlineSecret-1234" not in repr(findings)
    from silentnight.web_scanner import scan_observations

    assert any(
        item.finding_type == "Public source map exposed"
        for item in scan_observations(result.resources)
    )

    source_view = io.StringIO()
    render_sources(result.resources, stream=source_view)
    assert "formatted view; numbers refer to original response lines" in source_view.getvalue()
    assert "SuperSecretPassword-48" not in source_view.getvalue()
    assert "InlineSecret-1234" not in source_view.getvalue()

    json_report = io.StringIO()
    write_web_report(
        WebScanResult(result.resources, findings),
        "json",
        stream=json_report,
    )
    assert "SuperSecretPassword-48" not in json_report.getvalue()
    assert "SourceMapSecret-123" not in json_report.getvalue()

    csv_report = io.StringIO()
    write_web_report(WebScanResult(result.resources, findings), "csv", stream=csv_report)
    assert "remediation" in csv_report.getvalue().splitlines()[0]
    assert "SuperSecretPassword-48" not in csv_report.getvalue()

    terminal_report = io.StringIO()
    write_web_report(WebScanResult(result.resources, findings), "terminal", stream=terminal_report)
    assert "Remediation:" in terminal_report.getvalue()
    assert "SuperSecretPassword-48" not in terminal_report.getvalue()


def test_multiline_sensitive_comments_keep_original_line_numbers() -> None:
    source = SourceResource(
        "https://example.test/index.html",
        "<!--\nReview the confidential password handling here\nShortSecret\n-->\n",
        "html",
        "text/html",
    )

    findings = scan_resources([source])

    assert [item.line for item in findings] == [2, 3]
    assert all(item.finding_type == "potentially sensitive comment" for item in findings)
    assert "confidential password handling" not in findings[0].masked_evidence
    view = io.StringIO()
    render_sources([source], stream=view)
    assert "ShortSecret" not in view.getvalue()


def test_source_view_search_and_terminal_syntax_highlighting() -> None:
    class TTYBuffer(io.StringIO):
        def isatty(self) -> bool:
            return True

    source = SourceResource(
        "https://example.test/index.html",
        "<h1>Title</h1>\n<p>password='MaskedValue-42'</p>\n",
        "html",
        "text/html",
    )
    output = TTYBuffer()
    render_sources([source], search="password", stream=output)

    assert "Title" not in output.getvalue()
    assert "MaskedValue-42" not in output.getvalue()
    assert "\033[36m" in output.getvalue()


def test_additional_patterns_are_redacted_in_inspector_view(mock_site: MockSite) -> None:
    secret = "ACME-ABCDEF123456"
    resource = SourceResource(
        mock_site.base_url + "/app.js",
        f"const value = '{secret}';",
        "javascript",
        "application/javascript",
    )
    pattern = DetectionPattern(
        "internal-key",
        "internal key",
        re.compile(r"ACME-(?P<secret>[A-Z0-9]{12})"),
        0.9,
        "secret",
    )

    output = io.StringIO()
    render_sources([resource], custom_patterns=[pattern], stream=output)

    assert secret not in output.getvalue()


def test_reports_redact_query_values_and_save_sources_safely(
    mock_site: MockSite,
    tmp_path: Path,
) -> None:
    mock_site.routes["/index.html?version=QuerySecretValue"] = (
        200,
        {"Content-Type": "text/html"},
        b"<p>public source</p>",
        0,
    )
    url = mock_site.base_url + "/index.html?version=QuerySecretValue"
    result = retrieve_resources(url, _fetcher(url))
    assert "QuerySecretValue" not in result.resources[0].url

    saved = save_public_sources(result.resources, tmp_path / "sources")
    assert len(saved) == 1
    assert saved[0].read_text(encoding="utf-8") == "<p>public source</p>"
    assert saved[0].is_relative_to(tmp_path / "sources")

    report = io.StringIO()
    write_web_report(result, "csv", stream=report)
    assert "QuerySecretValue" not in report.getvalue()


def test_discovered_credential_query_is_never_requested(mock_site: MockSite) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script src="/app.js?api_key=QuerySecretValue"></script>',
        0,
    )
    url = mock_site.base_url + "/"

    result = retrieve_resources(url, _fetcher(url))

    assert mock_site.requests == ["/"]
    assert any("credential-like" in error["reason"] for error in result.errors)


def test_resource_limit_and_request_rate_are_enforced(mock_site: MockSite) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script src="/a.js"></script><script src="/b.js"></script>',
        0,
    )
    mock_site.routes["/a.js"] = (200, {"Content-Type": "application/javascript"}, b"a()", 0)
    mock_site.routes["/b.js"] = (200, {"Content-Type": "application/javascript"}, b"b()", 0)
    url = mock_site.base_url + "/"

    result = retrieve_resources(url, _fetcher(url), max_resources=2)
    assert mock_site.requests == ["/", "/a.js"]
    assert any("resource limit" in error["reason"] for error in result.errors)

    mock_site.request_times.clear()
    fetcher = _fetcher(url)
    fetcher.fetch(url)
    fetcher.fetch(mock_site.base_url + "/a.js")
    assert mock_site.request_times[1] - mock_site.request_times[0] >= 0.045


def test_web_cli_exposes_fetcher_transport_options(
    mock_site: MockSite,
    monkeypatch,
) -> None:
    from silentnight import cli

    original_fetcher = cli.SafeFetcher
    fetcher_options: list[dict[str, object]] = []

    def recording_fetcher(scope, **kwargs):
        fetcher_options.append(kwargs)
        return original_fetcher(scope, **kwargs)

    monkeypatch.setattr(cli, "SafeFetcher", recording_fetcher)
    mock_site.routes["/"] = (200, {"Content-Type": "text/plain"}, b"ok", 0)

    status = main(
        [
            "web",
            mock_site.base_url + "/",
            "--local-lab",
            "--ua",
            "chrome",
            "--accept-encoding",
            "gzip",
            "--insecure",
            "--retries",
            "2",
            "--request-delay",
            "0.05",
        ]
    )

    assert status == 0
    assert fetcher_options == [
        {
            "timeout": 10.0,
            "max_bytes": 2 * 1024 * 1024,
            "request_delay": 0.05,
            "user_agent": UA_PRESETS["chrome"],
            "accept_encoding": "gzip",
            "insecure": True,
            "retries": 2,
        }
    ]
    assert mock_site.user_agents == [UA_PRESETS["chrome"]]
    assert mock_site.accept_encodings == ["gzip"]


def test_probe_cli_discovers_paths_relative_to_page_directory_and_keeps_observations(
    mock_site: MockSite,
    tmp_path: Path,
) -> None:
    mock_site.routes["/panel"] = (200, {"Content-Type": "text/html"}, b"<html/>", 0)
    mock_site.routes["/panel/.env"] = (
        200,
        {"Content-Type": "text/plain"},
        b"PASSWORD=ProbeSecret-42",
        0,
    )
    output = tmp_path / "probe.json"

    status = main(
        [
            "web",
            mock_site.base_url + "/panel",
            "--local-lab",
            "--probe",
            "--max-resources",
            "1",
            "--probe-max",
            "1",
            "--probe-concurrency",
            "1",
            "--request-delay",
            "0.05",
            "--format",
            "json",
            "--output",
            str(output),
        ]
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    wellknown = [
        item for item in report["observations"]
        if item["finding_type"] == "Well-known path present: /.env"
    ]
    assert status == 0
    assert "/panel/.env" in mock_site.requests
    assert wellknown and wellknown[0]["confidence"] == 0.9
    assert wellknown[0]["resource_url"].endswith("/panel/.env")


def test_probe_uses_redirected_page_url_for_relative_paths(
    mock_site: MockSite,
    tmp_path: Path,
) -> None:
    mock_site.routes["/"] = (302, {"Location": "/app/"}, b"", 0)
    mock_site.routes["/app/"] = (200, {"Content-Type": "text/html"}, b"<html/>", 0)
    mock_site.routes["/app/.env"] = (
        200,
        {"Content-Type": "text/plain"},
        b"PASSWORD=RedirectedEnvSecret-42",
        0,
    )
    output = tmp_path / "redirect-probe.json"

    status = main(
        [
            "web",
            mock_site.base_url + "/",
            "--local-lab",
            "--probe",
            "--probe-max",
            "1",
            "--probe-concurrency",
            "1",
            "--request-delay",
            "0.05",
            "--format",
            "json",
            "--output",
            str(output),
        ]
    )

    assert status == 0
    assert "/app/.env" in mock_site.requests
    assert "/.env" not in mock_site.requests


def test_probe_cli_has_independent_path_and_concurrency_budgets(
    mock_site: MockSite,
    monkeypatch,
) -> None:
    from silentnight import cli

    observed: list[tuple[int | None, int, tuple[ProbeSpec, ...]]] = []
    mock_site.routes["/"] = (200, {"Content-Type": "text/plain"}, b"ok", 0)

    def recording_probe(_url, _fetcher, *, max_resources, concurrency, wordlist):
        observed.append((max_resources, concurrency, wordlist))
        return ProbeResult()

    monkeypatch.setattr(cli, "probe_wellknown", recording_probe)
    status = main(
        [
            "web",
            mock_site.base_url + "/",
            "--local-lab",
            "--probe",
            "--max-resources",
            "1",
            "--request-delay",
            "0.05",
        ]
    )

    assert status == 0
    assert observed == [(None, 4, DEFAULT_WORDLIST)]


def test_probe_cli_appends_custom_wordlist_and_caps_combined_paths(
    mock_site: MockSite,
    monkeypatch,
    tmp_path: Path,
) -> None:
    from silentnight import cli

    observed: list[tuple[int | None, tuple[ProbeSpec, ...]]] = []
    mock_site.routes["/"] = (200, {"Content-Type": "text/plain"}, b"ok", 0)
    custom_wordlist = tmp_path / "paths.txt"
    custom_wordlist.write_text(
        "# extra paths\n/custom/admin\n\ncustom/health\n",
        encoding="utf-8",
    )

    def recording_probe(_url, _fetcher, *, max_resources, concurrency, wordlist):
        observed.append((max_resources, wordlist))
        return ProbeResult()

    monkeypatch.setattr(cli, "probe_wellknown", recording_probe)
    status = main(
        [
            "web",
            mock_site.base_url + "/",
            "--local-lab",
            "--probe",
            "--probe-wordlist",
            str(custom_wordlist),
            "--request-delay",
            "0.05",
        ]
    )

    custom_specs = observed[0][1][len(DEFAULT_WORDLIST):]
    assert status == 0
    assert observed[0][0] is None
    assert [spec.path for spec in custom_specs] == ["custom/admin", "custom/health"]
    assert all(spec.kind == "custom" for spec in custom_specs)


def test_probe_uses_full_default_wordlist_and_accepts_binary_ds_store() -> None:
    class RecordingFetcher:
        def __init__(self) -> None:
            self.urls: list[str] = []

        def fetch(self, url: str) -> FetchedResponse:
            self.urls.append(url)
            if ".probe-" in url:
                body = b"x" * 350
                content_type = "text/plain"
            elif url.endswith("/.DS_Store"):
                body = b"\x00\x00\x00\x01Bud1data"
                content_type = "application/octet-stream"
            else:
                body = b"exposed resource at " + url.encode() + b" " + b"x" * 400
                content_type = "text/plain"
            return FetchedResponse(url, body, content_type)

    fetcher = RecordingFetcher()
    custom_specs = (
        ProbeSpec("custom/path", "custom", "medium", "custom path"),
        ProbeSpec("custom/other", "custom", "medium", "custom path"),
    )
    result = probe_wellknown(
        "http://example.test/",
        fetcher,
        wordlist=(*DEFAULT_WORDLIST, *custom_specs),
    )

    assert result.attempted == len(DEFAULT_WORDLIST) + len(custom_specs)
    assert any(url.endswith("/crossdomain.xml") for url in fetcher.urls)
    assert any(url.endswith("/custom/path") for url in fetcher.urls)
    assert any(url.endswith("/custom/other") for url in fetcher.urls)
    capped_fetcher = RecordingFetcher()
    capped_result = probe_wellknown(
        "http://example.test/",
        capped_fetcher,
        max_resources=len(DEFAULT_WORDLIST) + 1,
        wordlist=(*DEFAULT_WORDLIST, *custom_specs),
    )
    assert capped_result.attempted == len(DEFAULT_WORDLIST) + 1
    assert any(url.endswith("/custom/path") for url in capped_fetcher.urls)
    assert not any(url.endswith("/custom/other") for url in capped_fetcher.urls)
    ds_store = next(item for item in result.resources if item.kind == "listing")
    assert ds_store.raw_bytes == b"\x00\x00\x00\x01Bud1data"


def test_real_env_is_not_rejected_by_short_soft_404_length_match() -> None:
    class VaryingNotFoundFetcher:
        def __init__(self) -> None:
            self.urls: list[str] = []

        def fetch(self, url: str) -> FetchedResponse:
            self.urls.append(url)
            if ".probe-" in url:
                body = b"N" * 340
            else:
                body = b"PASSWORD=ShortErrorWindowSecret-42".ljust(348, b"x")
            return FetchedResponse(url, body, "text/plain")

    fetcher = VaryingNotFoundFetcher()
    result = probe_wellknown(
        "http://example.test/index.php",
        fetcher,
        max_resources=1,
        concurrency=1,
        wordlist=(ProbeSpec(".env", "env", "high", "environment file"),),
    )

    assert result.soft_404 is True
    assert len(result.resources) == 1
    assert fetcher.urls[-1] == "http://example.test/.env"
    assert _probe_base_url("http://example.test:8080/panel") == "http://example.test:8080/panel/"


def test_exact_350_byte_soft_404_is_rejected() -> None:
    body = b"Not found " + b"x" * 340

    assert len(body) == 350
    assert _is_soft_404(body, "text/plain", {_digest(body)}, [350, 350])


def test_43_byte_resource_survives_40_byte_soft_404_tolerance() -> None:
    baseline = b"Not found".ljust(40, b".")
    real_env = b"PASSWORD=real".ljust(43, b"x")

    assert not _is_soft_404(
        real_env,
        "text/plain",
        {_digest(baseline)},
        [len(baseline), len(baseline)],
    )


@pytest.mark.parametrize(
    ("kind", "body", "content_type"),
    [
        ("info", b"<html><title>phpinfo()</title></html>", "text/html"),
        ("info", b"<html><h1>Apache Server Status</h1></html>", "text/html"),
        ("info", b"<html><title>Adminer</title></html>", "text/html"),
        ("info", b"<html>Symfony Profiler</html>", "text/html"),
        ("info", b"<html>SQL syntax error near</html>", "text/html"),
        ("listing", b"\x00\x00\x00\x01Bud1data", "application/octet-stream"),
        ("env", b"FROM python:3.11", "text/plain"),
        ("env", b"export API_KEY=example", "text/plain"),
        ("vcs", b"12\n", "text/plain"),
    ],
)
def test_probe_kind_signals_and_generic_non_html_responses(
    kind: str,
    body: bytes,
    content_type: str,
) -> None:
    assert _looks_real(ProbeSpec("candidate", kind, "low", "test"), body, content_type, 200)


def test_probe_soft_404_flag_accepts_varying_baseline_lengths(monkeypatch) -> None:
    monkeypatch.setattr(
        "silentnight.probe._baseline",
        lambda *_args: ({"first", "second"}, [10, 17]),
    )

    result = probe_wellknown("http://example.test/panel", object(), wordlist=())

    assert result.soft_404 is True


def test_probe_base_url_handles_file_names_and_dotted_directories() -> None:
    assert _probe_base_url("http://example.test/index.php") == "http://example.test/"
    assert _probe_base_url("http://example.test:8080/v1.2") == "http://example.test:8080/v1.2/"


def test_custom_configuration_loads_explicit_additional_hosts(tmp_path: Path) -> None:
    config_path = tmp_path / "scanner.json"
    config_path.write_text(
        json.dumps({"allowed_hosts": ["static.example.test"], "patterns": []}),
        encoding="utf-8",
    )

    assert load_allowed_hosts(config_path) == {"static.example.test"}


def test_web_cli_infers_json_for_report_json_output(mock_site: MockSite, tmp_path: Path) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b'<p>password="WebOnlySecret-1234"</p>',
        0,
    )
    report_path = tmp_path / "report.json"
    status = main(
        [
            "web",
            mock_site.base_url + "/",
            "--local-lab",
            "--output",
            str(report_path),
            "--request-delay",
            "0.05",
        ]
    )

    report_text = report_path.read_text(encoding="utf-8")
    report = json.loads(report_text)
    assert status == 1
    assert report["findings"][0]["finding_type"] == "hardcoded password"
    assert "WebOnlySecret-1234" not in report_text


def test_inspect_cli_writes_masked_json_report(mock_site: MockSite, tmp_path: Path) -> None:
    secret = "InlineSecret-1234"
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        f"<p>password='{secret}'</p>".encode(),
        0,
    )
    output = tmp_path / "report.json"
    status = main(
        [
            "inspect",
            mock_site.base_url + "/",
            "--local-lab",
            "--scan",
            "--output",
            str(output),
            "--request-delay",
            "0.05",
        ]
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert status == 0
    assert report["findings"][0]["line"] == 1
    assert secret not in output.read_text(encoding="utf-8")
    assert report["findings"][0]["masked_evidence"] != secret


def test_inspect_cli_search_shows_only_matching_original_lines(
    mock_site: MockSite,
    capsys,
) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b"<p>public line</p>\n<p>password='SearchSecret-123'</p>\n<p>other line</p>",
        0,
    )
    status = main(
        [
            "inspect",
            mock_site.base_url + "/",
            "--local-lab",
            "--search",
            "password",
            "--request-delay",
            "0.05",
        ]
    )
    output = capsys.readouterr().out

    assert status == 0
    assert "2 |" in output
    assert "public line" not in output
    assert "other line" not in output
    assert "SearchSecret-123" not in output


def test_scan_and_web_exit_statuses_distinguish_findings_and_errors(
    mock_site: MockSite,
    tmp_path: Path,
    capsys,
) -> None:
    local = tmp_path / "app.py"
    local.write_text('password = "LocalSecret-42"\n', encoding="utf-8")
    assert main(["scan", str(tmp_path)]) == 1
    assert main(["scan", str(tmp_path / "missing")]) == 2

    mock_site.routes["/clean"] = (200, {"Content-Type": "text/plain"}, b"clean", 0)
    mock_site.routes["/secret"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script>password="WebSecret-42"</script>',
        0,
    )
    assert main(["web", mock_site.base_url + "/clean", "--local-lab"]) == 0
    assert main(["web", mock_site.base_url + "/secret", "--local-lab"]) == 1
    assert main(["web", "http://127.0.0.1:1/", "--local-lab", "--timeout", "0.1"]) == 2
    assert "WebSecret-42" not in capsys.readouterr().out


def test_passive_observations_and_source_disclosures_do_not_fetch_endpoints(
    mock_site: MockSite,
) -> None:
    mock_site.routes["/"] = (
        200,
        {
            "Content-Type": "text/html",
            "Server": "MockServer/1.2",
            "Set-Cookie": "session=synthetic; Path=/",
        },
        b"""<form action="http://example.test/submit"><input name="email"></form>
<script>
// TODO remove internal endpoint
const route = '/api/v1/users';
const host = 'db.internal.example';
const contact = 'dev@example.test';
</script>
""",
        0,
    )
    url = mock_site.base_url + "/"
    fetched = retrieve_resources(url, _fetcher(url))
    result = WebScanResult(fetched.resources)
    result.findings = scan_resources(fetched.resources)

    from silentnight.web_scanner import scan_disclosures, scan_observations

    result.observations = scan_observations(fetched.resources)
    result.disclosures = scan_disclosures(fetched.resources)
    assert mock_site.requests == ["/"]
    assert any("security header" in item.finding_type.lower() for item in result.observations)
    assert any("cookie" in item.finding_type.lower() for item in result.observations)
    assert any("version banner" in item.finding_type.lower() for item in result.observations)
    assert any(item.disclosure_type == "API endpoint" and item.line == 4 for item in result.disclosures)
    assert any(item.disclosure_type == "internal hostname" and item.line == 5 for item in result.disclosures)
    assert any(item.disclosure_type == "email address" and item.line == 6 for item in result.disclosures)
    assert any(item.disclosure_type == "developer comment" and item.line == 3 for item in result.disclosures)
    assert all(item.observation for item in result.observations)

    report = io.StringIO()
    write_web_report(result, "json", stream=report)
    parsed = json.loads(report.getvalue())
    assert parsed["observations"]
    assert parsed["disclosures"]
    assert "observation" in report.getvalue().lower()
    csv_output = io.StringIO()
    write_web_report(result, "csv", stream=csv_output)
    records = list(csv.DictReader(io.StringIO(csv_output.getvalue())))
    assert any(record["record_type"] == "observation" for record in records)
    assert any(
        record["record_type"] == "disclosure"
        and record["disclosure_type"] == "API endpoint"
        for record in records
    )


def test_scope_file_expiry_enforcement_and_report_metadata(
    mock_site: MockSite,
    tmp_path: Path,
    capsys,
) -> None:
    scope_path = tmp_path / "scope.json"
    expiry = (date.today() + timedelta(days=5)).isoformat()
    scope_path.write_text(
        json.dumps({"targets": ["127.0.0.1"], "expires": expiry}),
        encoding="utf-8",
    )
    mock_site.routes["/"] = (200, {"Content-Type": "text/plain"}, b"clean", 0)
    url = mock_site.base_url + "/"
    status = main(["web", url, "--local-lab", "--scope-file", str(scope_path), "--format", "json"])
    report = json.loads(capsys.readouterr().out)
    assert status == 0
    assert report["scope"]["targets"] == ["127.0.0.1"]
    assert report["scope"]["expires"] == expiry
    assert report["scan_time"]
    csv_report = io.StringIO()
    write_web_report(
        WebScanResult(
            scan_time=report["scan_time"],
            scope=report["scope"],
            selected_scheme=report["selected_scheme"],
        ),
        "csv",
        stream=csv_report,
    )
    metadata = next(csv.DictReader(io.StringIO(csv_report.getvalue())))
    assert metadata["record_type"] == "metadata"
    assert metadata["scan_time"] == report["scan_time"]
    assert expiry in metadata["scope"]
    terminal_report = io.StringIO()
    write_web_report(
        WebScanResult(
            scan_time=report["scan_time"],
            scope=report["scope"],
            selected_scheme=report["selected_scheme"],
        ),
        "terminal",
        stream=terminal_report,
    )
    assert "Scan time (UTC)" in terminal_report.getvalue()
    assert "Authorized scope" in terminal_report.getvalue()
    assert "Protocol used: HTTP" in terminal_report.getvalue()

    scope_path.write_text(
        json.dumps({"targets": ["example.org"], "expires": expiry}),
        encoding="utf-8",
    )
    assert main(["web", url, "--local-lab", "--scope-file", str(scope_path)]) == 2
    assert mock_site.requests == ["/"]

    scope_path.write_text(
        json.dumps({"targets": ["127.0.0.1"], "expires": "2000-01-01"}),
        encoding="utf-8",
    )
    assert main(["web", url, "--local-lab", "--scope-file", str(scope_path)]) == 2
    scope_path.write_text(
        json.dumps(
            {
                "targets": ["https://scope-user:ScopeSecret@example.test"],
                "expires": expiry,
            }
        ),
        encoding="utf-8",
    )
    assert main(["web", url, "--local-lab", "--scope-file", str(scope_path)]) == 2
    assert "ScopeSecret" not in capsys.readouterr().err
    scope_path.write_text(
        json.dumps({"targets": ["*.example.test"], "expires": expiry}),
        encoding="utf-8",
    )
    assert main(["web", url, "--local-lab", "--scope-file", str(scope_path)]) == 2


def test_bare_ip_uses_https_then_http_and_reports_selected_scheme(
    mock_site: MockSite,
    capsys,
) -> None:
    mock_site.routes["/"] = (200, {"Content-Type": "text/plain"}, b"clean", 0)
    host_port = mock_site.base_url.removeprefix("http://")
    status = main(
        [
            "web",
            host_port,
            "--local-lab",
            "--timeout",
            "0.5",
            "--request-delay",
            "0.05",
            "--format",
            "json",
        ]
    )
    report = json.loads(capsys.readouterr().out)
    assert status == 0
    assert report["selected_scheme"] == "http"
    assert mock_site.requests == ["/"]


def test_audit_sorts_observations_by_severity(mock_site: MockSite, capsys) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html", "Set-Cookie": "session=x; Path=/"},
        b'<form action="http://example.test/submit"><input></form>\n'
        b'<script>password="AuditSecret-42"</script>\n',
        0,
    )
    status = main(["audit", mock_site.base_url + "/", "--local-lab"])
    output = capsys.readouterr().out
    assert status == 1
    assert "AuditSecret-42" not in output
    assert output.index("hardcoded password") < output.index("Observation:")
    assert "Manual check:" in output
    assert "#L2" in output


def test_bare_target_does_not_downgrade_after_certificate_failure(
    monkeypatch,
    capsys,
) -> None:
    requested_schemes: list[str] = []

    class FailingHTTPSConnection:
        def __init__(
            self,
            destination,
            _address: str,
            _timeout: float,
            _insecure: bool = False,
        ) -> None:
            requested_schemes.append(destination.scheme)
            self.sock = None

        def request(self, *_args, **_kwargs) -> None:
            raise ssl.SSLCertVerificationError("certificate verify failed")

        def close(self) -> None:
            return

    monkeypatch.setattr(
        "silentnight.web_fetch._PinnedHTTPSConnection",
        FailingHTTPSConnection,
    )
    status = main(["web", "127.0.0.1", "--local-lab", "--format", "json"])

    captured = capsys.readouterr()
    assert status == 2
    assert requested_schemes == ["https"]
    assert "TLS certificate verification failed" in captured.err
