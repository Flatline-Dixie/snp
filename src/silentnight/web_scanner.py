"""Secret and sensitive-comment detection for retrieved website sources."""

import hashlib
import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .config import DetectionPattern
from .detection import Candidate, find_candidates, find_candidates_in_text, mask_secret
from .web_models import SourceResource, WebDisclosure, WebFinding
from .url_validation import display_url


_SENSITIVE_COMMENT = re.compile(
    r"\b(?:password|passwd|credential|api[\s_-]*key|access[\s_-]*token|"
    r"auth(?:entication)?[\s_-]*(?:secret|token|key)|secret|token|private[\s_-]*key|"
    r"sensitive|confidential)\b",
    re.IGNORECASE,
)
_API_ENDPOINT = re.compile(
    r"(?i)(?P<endpoint>(?:https?://[A-Za-z0-9.-]+(?::\d+)?|)"
    r"/(?:api|graphql|rest|v[0-9]+)(?:/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*)?)"
)
_API_HOST_ENDPOINT = re.compile(
    r"(?i)(?P<endpoint>https?://(?:api|graphql)[A-Za-z0-9.-]*(?::\d+)?/"
    r"[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*)"
)
_EMAIL_ADDRESS = re.compile(
    r"(?i)(?<![A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![A-Z0-9.-])"
)
_HOSTNAME = re.compile(
    r"(?i)(?<![A-Z0-9.-])(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+"
    r"[A-Z]{2,63}|localhost)(?![A-Z0-9.-])"
)
_IPV4_ADDRESS = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_INTERNAL_LABELS = {"internal", "local", "localhost", "lan", "corp", "test"}


class _FormParser(HTMLParser):
    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.http_form_lines: list[int] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "form":
            return
        attributes = dict(attrs)
        action = attributes.get("action")
        page_is_http = urlsplit(self.page_url).scheme.lower() == "http"
        action_scheme = urlsplit(action).scheme.lower() if action else ""
        if (action and action_scheme == "http") or (
            page_is_http and action_scheme in {"", "http"}
        ):
            self.http_form_lines.append(self.getpos()[0])


def _comment_segments(
    line: str,
    comment_state: str | None = None,
) -> tuple[list[tuple[str, int, int]], str | None]:
    comments: list[tuple[str, int, int]] = []
    index = 0
    quote: str | None = None
    escaped = False
    while index < len(line):
        if comment_state:
            comment_kind = comment_state.removeprefix("sensitive_")
            terminator = "-->" if comment_kind == "html" else "*/"
            end = line.find(terminator, index)
            if end < 0:
                comments.append((line[index:], index, len(line)))
                return comments, comment_state
            finish = end + len(terminator)
            comments.append((line[index:finish], index, finish))
            comment_state = None
            index = finish
            continue

        character = line[index]
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            index += 1
            continue
        if character in {"'", '"', "`"}:
            quote = character
            index += 1
            continue

        if line.startswith("<!--", index):
            comment_state = "html"
            index += 4
        elif line.startswith("/*", index):
            comment_state = "block"
            index += 2
        elif line.startswith("//", index):
            comments.append((line[index:], index, len(line)))
            break
        elif character == "#" and not line[:index].strip():
            comments.append((line[index:], index, len(line)))
            break
        else:
            index += 1
    return comments, comment_state


def find_sensitive_comment_candidates(
    line: str,
    line_number: int,
    comment_state: str | None = None,
) -> tuple[list[Candidate], str | None]:
    """Find potentially sensitive comment text on one source line."""
    comments, next_state = _comment_segments(line, comment_state)
    already_sensitive = bool(comment_state and comment_state.startswith("sensitive_"))
    contains_sensitive_marker = any(_SENSITIVE_COMMENT.search(text) for text, _, _ in comments)
    candidates = _comment_candidates_from_segments(
        [
            item for item in comments
            if _comment_payload(item[0])
            and (already_sensitive or _SENSITIVE_COMMENT.search(item[0]))
        ],
        line_number,
    )
    if next_state and (already_sensitive or contains_sensitive_marker):
        if not next_state.startswith("sensitive_"):
            next_state = f"sensitive_{next_state}"
    return candidates, next_state


def scan_resources(
    resources: list[SourceResource],
    *,
    custom_patterns: list[DetectionPattern] | None = None,
    min_confidence: float = 0.0,
) -> list[WebFinding]:
    """Scan source resources, deduplicating findings and masking all evidence."""
    findings: list[WebFinding] = []
    seen: set[tuple[str, int, str, bytes]] = set()
    for resource in resources:
        comment_state: str | None = None
        candidates = find_candidates_in_text(
            resource.content,
            custom_patterns,
            allow_block_scalars=True,
        )
        for line_number, line in enumerate(resource.content.splitlines(), start=1):
            comment_candidates, comment_state = find_sensitive_comment_candidates(
                line,
                line_number,
                comment_state,
            )
            candidates.extend(comment_candidates)
        for candidate in candidates:
            if candidate.confidence < min_confidence:
                continue
            masked = mask_secret(candidate.value)
            evidence_digest = hashlib.sha256(candidate.value.encode("utf-8")).digest()
            key = (
                resource.url,
                candidate.line,
                candidate.secret_type,
                evidence_digest,
            )
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                WebFinding(
                    resource.url,
                    candidate.line,
                    candidate.secret_type,
                    candidate.confidence,
                    masked,
                    _remediation(candidate.secret_type),
                    _finding_severity(candidate.secret_type),
                )
            )
    return findings


def scan_observations(resources: list[SourceResource]) -> list[WebFinding]:
    """Report passive response and source observations, not proven vulnerabilities."""
    observations: list[WebFinding] = []
    for resource in resources:
        if resource.kind == "html":
            headers = {
                name.lower(): value.strip()
                for name, value in resource.headers
            }
            missing_headers = [
                header
                for header in (
                    "Content-Security-Policy",
                    "X-Content-Type-Options",
                    "Referrer-Policy",
                )
                if not headers.get(header.lower())
            ]
            has_frame_ancestors = bool(
                re.search(r"(?i)(?:^|;)\s*frame-ancestors\b", headers.get("content-security-policy", ""))
            )
            if not headers.get("x-frame-options") and not has_frame_ancestors:
                missing_headers.append("X-Frame-Options or CSP frame-ancestors")
            if (
                urlsplit(resource.fetch_url).scheme.lower() == "https"
                and not headers.get("strict-transport-security")
            ):
                missing_headers.append("Strict-Transport-Security")
            for header in missing_headers:
                observations.append(
                    _observation(
                        resource,
                        1,
                        f"Missing security header: {header}",
                        "Header not present",
                        f"Manually check whether {header} is appropriate for this application and configure it if needed.",
                        "low",
                    )
                )

        for name, value in resource.headers:
            normalized = name.lower()
            if normalized == "set-cookie":
                flags = {
                    part.split("=", 1)[0].strip().lower()
                    for part in value.split(";")[1:]
                    if part.strip()
                }
                for flag in ("secure", "httponly", "samesite"):
                    if flag not in flags:
                        observations.append(
                            _observation(
                                resource,
                                1,
                                f"Cookie missing {flag.title()} flag",
                                "Set-Cookie flag absent",
                                f"Manually check whether this cookie requires the {flag.title()} attribute.",
                                "medium",
                            )
                        )
            elif (
                normalized in {"server", "x-powered-by"}
                and re.search(r"\b\d+(?:\.\d+){0,3}\b", value)
            ):
                observations.append(
                    _observation(
                        resource,
                        1,
                        "Version banner disclosed",
                        f"{name} header present",
                        "Manually check whether the reported server or framework version is current and whether the banner is needed.",
                        "low",
                    )
                )

        if resource.kind == "source map":
            observations.append(
                _observation(
                    resource,
                    1,
                    "Public source map exposed",
                    "Source map was publicly referenced",
                    "Manually check whether this source map should be publicly accessible and whether it embeds sensitive source.",
                    "medium",
                )
            )

        if resource.kind == "html":
            parser = _FormParser(resource.fetch_url)
            try:
                parser.feed(resource.content)
            except ValueError:
                pass
            for line_number in parser.http_form_lines:
                observations.append(
                    _observation(
                        resource,
                        line_number,
                        "Form submits over HTTP",
                        "Form action uses HTTP",
                        "Manually verify the submission destination and ensure sensitive form data is sent only over HTTPS.",
                        "medium",
                    )
                )
    return observations


def scan_disclosures(
    resources: list[SourceResource],
    *,
    custom_patterns: list[DetectionPattern] | None = None,
) -> list[WebDisclosure]:
    """Inventory endpoints, internal names, email addresses, and comments by source line."""
    disclosures: list[WebDisclosure] = []
    seen: set[tuple[str, int, str, str]] = set()
    for resource in resources:
        comment_state: str | None = None
        for line_number, line in enumerate(resource.content.splitlines(), start=1):
            secret_values = {
                candidate.value
                for candidate in find_candidates(line, line_number, custom_patterns)
            }

            def safe_value(value: str) -> str:
                for secret in sorted(secret_values, key=len, reverse=True):
                    value = value.replace(secret, mask_secret(secret))
                return value

            for match in _API_ENDPOINT.finditer(line):
                _add_disclosure(
                    disclosures,
                    seen,
                    resource,
                    line_number,
                    "API endpoint",
                    safe_value(_safe_endpoint(match.group("endpoint"))),
                )
            for match in _API_HOST_ENDPOINT.finditer(line):
                _add_disclosure(
                    disclosures,
                    seen,
                    resource,
                    line_number,
                    "API endpoint",
                    safe_value(_safe_endpoint(match.group("endpoint"))),
                )
            for match in _EMAIL_ADDRESS.finditer(line):
                _add_disclosure(
                    disclosures,
                    seen,
                    resource,
                    line_number,
                    "email address",
                    safe_value(match.group()),
                )
            for match in _HOSTNAME.finditer(line):
                hostname = match.group().lower()
                if _is_internal_hostname(hostname):
                    _add_disclosure(
                        disclosures,
                        seen,
                        resource,
                        line_number,
                        "internal hostname",
                        safe_value(hostname),
                    )
            for match in _IPV4_ADDRESS.finditer(line):
                try:
                    address = ipaddress.ip_address(match.group())
                except ValueError:
                    continue
                if not address.is_global:
                    _add_disclosure(
                        disclosures,
                        seen,
                        resource,
                        line_number,
                        "internal hostname",
                        safe_value(match.group()),
                    )

            comments, comment_state = _comment_segments(line, comment_state)
            for text, _, _ in comments:
                payload = _comment_payload(text)
                if payload:
                    _add_disclosure(
                        disclosures,
                        seen,
                        resource,
                        line_number,
                        "developer comment",
                        mask_secret(payload),
                    )
    return disclosures


def _add_disclosure(
    disclosures: list[WebDisclosure],
    seen: set[tuple[str, int, str, str]],
    resource: SourceResource,
    line: int,
    disclosure_type: str,
    value: str,
) -> None:
    key = (resource.url, line, disclosure_type, value)
    if key not in seen:
        seen.add(key)
        disclosures.append(WebDisclosure(resource.url, line, disclosure_type, value))


def _safe_endpoint(value: str) -> str:
    is_absolute = value.lower().startswith(("http://", "https://"))
    safe = display_url(value if is_absolute else f"https://disclosure.invalid{value}")
    parts = urlsplit(safe)
    endpoint = safe if is_absolute else parts.path
    return f"{endpoint}?[redacted]" if parts.query else endpoint


def _is_internal_hostname(hostname: str) -> bool:
    labels = set(hostname.split("."))
    return bool(labels & _INTERNAL_LABELS)


def _observation(
    resource: SourceResource,
    line: int,
    finding_type: str,
    evidence: str,
    remediation: str,
    severity: str,
) -> WebFinding:
    return WebFinding(
        resource.url,
        line,
        finding_type,
        1.0,
        evidence,
        remediation,
        severity,
        True,
    )


def _finding_severity(finding_type: str) -> str:
    if finding_type == "private key header":
        return "critical"
    if finding_type in {
        "hardcoded password",
        "hardcoded username",
        "API key",
        "access token",
        "authentication secret",
        "database connection string",
        "GitHub token",
        "Slack token",
        "Stripe secret key",
        "Google API key",
        "Discord bot token",
        "JWT",
    }:
        return "high"
    if finding_type == "AWS access key ID":
        return "medium"
    if finding_type == "high-entropy string":
        return "medium"
    return "low"


def _comment_candidates_from_segments(
    comments: list[tuple[str, int, int]],
    line_number: int,
) -> list[Candidate]:
    return [
        Candidate(
            line_number,
            "potentially sensitive comment",
            0.72,
            text,
            start,
            end,
        )
        for text, start, end in comments
    ]


def _comment_payload(text: str) -> str:
    return (
        text.replace("<!--", "")
        .replace("-->", "")
        .replace("/*", "")
        .replace("*/", "")
        .removeprefix("//")
        .removeprefix("#")
        .strip()
    )


def _remediation(finding_type: str) -> str:
    if finding_type == "AWS access key ID":
        return "Check whether the ID is paired with an active secret access key; rotate or disable the associated credentials if exposed."
    if finding_type in {"hardcoded password", "hardcoded username"}:
        return "Remove the hardcoded credential; rotate it and load it from a secret manager."
    if finding_type == "database connection string":
        return "Rotate the database credential and inject the connection string securely at runtime."
    if finding_type == "private key header":
        return "Remove the private key, revoke or rotate it, and store key material outside public assets."
    if finding_type == "potentially sensitive comment":
        return "Review and remove sensitive details from the public comment."
    if finding_type == "high-entropy string":
        return "Verify whether this value is a secret; if so, rotate it and move it to a secret manager."
    return "Revoke or rotate the exposed value and load it from a secret manager."
