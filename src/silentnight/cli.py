"""Command-line interface for Silent Night."""

import argparse
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import sys
from urllib.parse import urlsplit, urlunsplit

from .config import load_allowed_hosts, load_custom_patterns
from .reporting import write_report
from .scanner import scan_directory
from .scope_file import load_scope_file
from .source_view import render_findings, render_sources, save_public_sources
from .url_validation import URLScope, URLValidationError, normalize_host
from .web_fetch import SafeFetcher, UA_PRESETS
from .web_reporting import write_web_report, write_web_report_file
from .web_scanner import scan_disclosures, scan_observations, scan_resources
from .web_models import WebScanResult
from .resource_discovery import retrieve_resources
from .probe import (
    DEFAULT_WORDLIST,
    ProbeResult,
    ProbeSpec,
    load_probe_wordlist,
    probe_wellknown,
)


def _add_local_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("directory", type=Path, help="directory to scan recursively")
    parser.add_argument(
        "--format",
        choices=("terminal", "json", "csv"),
        default="terminal",
        help="report format (default: terminal)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="exclude a directory or relative path pattern (repeatable)",
    )
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=0.0,
        metavar="0..1",
        help="omit findings below this confidence threshold",
    )
    parser.add_argument("--config", type=Path, help="JSON file containing additional detection patterns")
    parser.add_argument("--max-file-size", type=int, default=2 * 1024 * 1024, metavar="BYTES")


def _add_web_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="website URL to inspect")
    parser.add_argument("--format", choices=("terminal", "json", "csv"))
    parser.add_argument("--output", type=Path, help="write the masked report to this file")
    parser.add_argument("--config", type=Path, help="JSON detection and allowed-host configuration")
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="explicitly authorize an additional host (repeatable)",
    )
    parser.add_argument("--local-lab", action="store_true", help="allow private/loopback destinations")
    parser.add_argument(
        "--allow-credential-urls",
        action="store_true",
        help="fetch URLs carrying credentials or credential-like path/query data",
    )
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS")
    parser.add_argument("--request-delay", type=float, default=0.2, metavar="SECONDS")
    parser.add_argument("--max-bytes", type=int, default=2 * 1024 * 1024, metavar="BYTES")
    parser.add_argument("--max-resources", type=int, default=50, metavar="COUNT")
    parser.add_argument(
        "--ua",
        choices=tuple(UA_PRESETS),
        default="silent-night",
        help="User-Agent preset (default: silent-night)",
    )
    parser.add_argument(
        "--accept-encoding",
        choices=("identity", "gzip", "deflate"),
        default="identity",
        help="HTTP response compression to request (default: identity)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="disable TLS certificate verification (unsafe; authorized testing only)",
    )
    parser.add_argument("--retries", type=int, default=0, metavar="COUNT", help="network retries")
    parser.add_argument(
        "--probe",
        action="store_true",
        help="also request common well-known paths (inspect displays retrieved bodies)",
    )
    parser.add_argument(
        "--probe-max",
        type=int,
        default=None,
        metavar="COUNT",
        help="maximum candidate paths to probe (default: no limit)",
    )
    parser.add_argument(
        "--probe-concurrency",
        type=int,
        default=4,
        metavar="COUNT",
        help="concurrent probe workers (default: 4)",
    )
    parser.add_argument(
        "--probe-wordlist",
        type=Path,
        metavar="PATH",
        help="append newline-separated base-relative paths to the default probe list",
    )
    parser.add_argument("--min-confidence", type=float, default=0.0, metavar="0..1")
    parser.add_argument(
        "--scope-file",
        type=Path,
        help="JSON file listing authorized target hosts and an expiry date",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="silent-night",
        description="Scan local source files or passively inspect authorized website source.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    local = commands.add_parser("scan", help="scan a local directory")
    _add_local_options(local)
    web = commands.add_parser("web", help="passively scan an authorized website")
    _add_web_options(web)
    audit = commands.add_parser("audit", help="run all passive checks for an authorized website")
    _add_web_options(audit)
    inspect = commands.add_parser("inspect", help="view public source from an authorized website")
    _add_web_options(inspect)
    inspect.add_argument("--scan", action="store_true", help="include a masked security report")
    inspect.add_argument("--search", metavar="KEYWORD", help="show source lines containing a keyword")
    inspect.add_argument("--save", type=Path, metavar="DIRECTORY", help="save fetched source files unchanged")
    inspect.add_argument(
        "--no-pretty",
        action="store_true",
        help="show minified JavaScript/CSS without the formatted view",
    )
    return parser


def _scan_local(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not 0 <= args.min_confidence <= 1:
        parser.error("--min-confidence must be between 0 and 1")
    if args.max_file_size < 1:
        parser.error("--max-file-size must be a positive number")
    try:
        patterns = load_custom_patterns(args.config)
    except ValueError as exc:
        parser.error(str(exc))

    result = scan_directory(
        args.directory,
        exclusions=set(args.exclude),
        custom_patterns=patterns,
        max_file_bytes=args.max_file_size,
    )
    result.findings = [
        finding for finding in result.findings if finding.confidence >= args.min_confidence
    ]
    write_report(result, args.format)
    if args.format == "terminal":
        for item in result.skipped_files:
            print(f"Skipped {item['path']}: {item['reason']}", file=sys.stderr)
        for item in result.errors:
            print(f"Could not scan {item['path']}: {item['reason']}", file=sys.stderr)
    if result.errors:
        return 2
    return 1 if result.findings else 0


def _scan_web(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    suffix = args.output.suffix.lower() if args.output else ""
    file_format = args.format or (
        suffix.lstrip(".") if suffix in {".json", ".csv"} else "terminal"
    )
    display_terminal = args.format in {None, "terminal"}
    if not 0 <= args.min_confidence <= 1:
        parser.error("--min-confidence must be between 0 and 1")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.request_delay < 0.05:
        parser.error("--request-delay must be at least 0.05 seconds")
    if args.max_bytes < 1 or args.max_resources < 1:
        parser.error("--max-bytes and --max-resources must be positive")
    if args.retries < 0:
        parser.error("--retries must not be negative")
    if (args.probe_max is not None and args.probe_max < 1) or args.probe_concurrency < 1:
        parser.error("--probe-max must be positive when set; --probe-concurrency must be positive")
    try:
        if args.probe_wordlist and not args.probe:
            parser.error("--probe-wordlist requires --probe")
        probe_wordlist = (
            (*DEFAULT_WORDLIST, *load_probe_wordlist(args.probe_wordlist))
            if args.probe_wordlist
            else DEFAULT_WORDLIST
        )
        initial_url, is_bare_target = _normalize_target(args.url)
        patterns = load_custom_patterns(args.config)
        configured_hosts = load_allowed_hosts(args.config)
        authorization = load_scope_file(args.scope_file) if args.scope_file else None
        target_host = normalize_host(urlsplit(initial_url).hostname or "")
        requested_hosts = {
            normalize_host(host) for host in (*args.allow_host, *configured_hosts)
        }
        if authorization:
            if not authorization.includes(target_host):
                raise ValueError("target is not listed in the authorized scope file")
            outside_scope = requested_hosts - authorization.targets
            if outside_scope:
                raise ValueError(
                    "additional hosts are not listed in the authorized scope file: "
                    + ", ".join(sorted(outside_scope))
                )
            allowed_hosts = set(authorization.targets)
            report_scope: dict[str, object] = {
                "targets": sorted(authorization.targets),
                "expires": authorization.expires,
            }
        else:
            allowed_hosts = requested_hosts
            report_scope = {
                "targets": sorted({target_host, *requested_hosts}),
                "expires": None,
            }
        url_scope = URLScope(
            initial_url,
            allowed_hosts=allowed_hosts,
            allow_local_networks=args.local_lab,
            allow_credential_urls=args.allow_credential_urls,
        )
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2 if args.command in {"web", "audit"} else 1

    result, selected_scheme, probe_result = _retrieve_with_fallback(
        initial_url,
        is_bare_target,
        url_scope,
        allowed_hosts,
        args,
        probe_wordlist,
    )
    if probe_result:
        existing_resources = {
            resource.fetch_url or resource.url for resource in result.resources
        }
        result.resources.extend(
            resource
            for resource in probe_result.resources
            if (resource.fetch_url or resource.url) not in existing_resources
        )
    result.scan_time = datetime.now(timezone.utc).isoformat()
    result.scope = report_scope
    result.selected_scheme = selected_scheme
    result.findings = scan_resources(
        result.resources,
        custom_patterns=patterns,
        min_confidence=args.min_confidence,
    )
    result.observations = [
        *(probe_result.observations if probe_result else []),
        *scan_observations(result.resources),
    ]
    result.disclosures = scan_disclosures(result.resources, custom_patterns=patterns)
    result.audit = args.command == "audit"

    if args.command == "inspect":
        if args.save:
            try:
                written = save_public_sources(result.resources, args.save)
            except OSError as exc:
                print(f"Could not save source files: {exc.strerror or type(exc).__name__}", file=sys.stderr)
                return 1
            print(f"Saved {len(written)} public source file(s) to {args.save}", file=sys.stderr)

        if args.output and not _write_report(result, file_format, args.output):
            return 1
        if display_terminal:
            render_sources(
                result.resources,
                search=args.search,
                pretty=not args.no_pretty,
                custom_patterns=patterns,
            )
            if args.scan or args.output:
                render_findings(result.findings)
        elif not args.output and not _write_report(result, file_format, None):
            return 1
    else:
        if not _write_report(result, file_format, args.output):
            return 2 if args.command in {"web", "audit"} else 1

    for error in result.errors:
        print(f"Could not retrieve {error['url']}: {error['reason']}", file=sys.stderr)
    if result.errors:
        return 2 if args.command in {"web", "audit"} else 1
    if args.command in {"web", "audit"}:
        return 1 if result.findings else 0
    return 0


def _normalize_target(value: str) -> tuple[str, bool]:
    """Normalize a bare host/IP to HTTPS while retaining whether fallback applies."""
    if "://" in value:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"}:
            raise URLValidationError("only http and https URLs are supported")
        return (
            urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, "")),
            False,
        )
    candidate = value.strip()
    if not candidate:
        raise URLValidationError("target host is empty")
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        parsed = urlsplit(f"https://{candidate}")
        if not parsed.hostname:
            raise URLValidationError("target must be a bare domain or IP address")
        _ = parsed.port
        return f"https://{candidate}", True
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"https://{host}", True


def _retrieve_with_fallback(
    initial_url: str,
    is_bare_target: bool,
    initial_scope: URLScope,
    allowed_hosts: set[str],
    args: argparse.Namespace,
    probe_wordlist: tuple[ProbeSpec, ...],
) -> tuple[WebScanResult, str, ProbeResult | None]:
    fetcher_options = {
        "timeout": args.timeout,
        "max_bytes": args.max_bytes,
        "request_delay": args.request_delay,
        "user_agent": UA_PRESETS[args.ua],
        "accept_encoding": args.accept_encoding,
        "insecure": args.insecure,
        "retries": args.retries,
    }
    fetcher = SafeFetcher(
        initial_scope,
        **fetcher_options,
    )
    result = retrieve_resources(initial_url, fetcher, max_resources=args.max_resources)
    selected_scheme = urlsplit(initial_url).scheme.lower()
    certificate_error = any(
        "TLS certificate verification failed" in error["reason"]
        for error in result.errors
    )
    if not is_bare_target or result.resources or not result.errors or certificate_error:
        probe_target = (
            result.resources[0].fetch_url
            if result.resources and result.resources[0].fetch_url
            else initial_url
        )
        probe_result = (
            probe_wellknown(
                probe_target,
                fetcher,
                max_resources=args.probe_max,
                concurrency=args.probe_concurrency,
                wordlist=probe_wordlist,
            )
            if args.probe and result.resources
            else None
        )
        return result, selected_scheme, probe_result

    fallback_url = initial_url.replace("https://", "http://", 1)
    fallback_scope = URLScope(
        fallback_url,
        allowed_hosts=allowed_hosts,
        allow_local_networks=args.local_lab,
        allow_credential_urls=args.allow_credential_urls,
    )
    fallback_fetcher = SafeFetcher(
        fallback_scope,
        **fetcher_options,
    )
    fallback_result = retrieve_resources(
        fallback_url,
        fallback_fetcher,
        max_resources=args.max_resources,
    )
    if fallback_result.resources:
        probe_target = (
            fallback_result.resources[0].fetch_url
            if fallback_result.resources[0].fetch_url
            else fallback_url
        )
        probe_result = (
            probe_wellknown(
                probe_target,
                fallback_fetcher,
                max_resources=args.probe_max,
                concurrency=args.probe_concurrency,
                wordlist=probe_wordlist,
            )
            if args.probe
            else None
        )
        return fallback_result, "http", probe_result
    fallback_result.errors = [*result.errors, *fallback_result.errors]
    return fallback_result, "http", None


def _write_report(
    result: WebScanResult,
    output_format: str,
    output_path: Path | None,
) -> bool:
    if output_path:
        try:
            write_web_report_file(result, output_format, output_path)
        except OSError as exc:
            print(f"Could not write report: {exc.strerror or type(exc).__name__}", file=sys.stderr)
            return False
        print(f"Wrote masked report to {output_path}", file=sys.stderr)
    else:
        write_web_report(result, output_format)
    return True


def main(argv: list[str] | None = None) -> int:
    """Run a local scan, passive website scan, or source inspection."""
    values = list(sys.argv[1:] if argv is None else argv)
    if values and values[0] not in {"scan", "web", "inspect", "audit", "-h", "--help"}:
        values.insert(0, "scan")
    parser = _parser()
    args = parser.parse_args(values)
    if args.command in {"web", "inspect", "audit"}:
        return _scan_web(args, parser)
    return _scan_local(args, parser)


if __name__ == "__main__":
    raise SystemExit(main())
