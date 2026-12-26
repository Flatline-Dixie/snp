"""Secret candidate detection, filtering, classification, and masking."""

from dataclasses import dataclass, field
import re

from .config import DetectionPattern
from .entropy import shannon_entropy


@dataclass(frozen=True)
class Candidate:
    """A detected value and its source location, before report masking."""

    line: int
    secret_type: str
    confidence: float
    value: str = field(repr=False)
    start: int
    end: int


_KEYS = (
    r"username|user|login|password|passwd|pwd|"
    r"api[_-]?key|access[_-]?(?:key|token)|refresh[_-]?token|auth(?:entication)?[_-]?"
    r"(?:token|secret|key)|client[_-]?secret|secret|token|"
    r"private[_-]?key|signing[_-]?key"
)
_BUILTIN_PATTERNS = (
    DetectionPattern(
        "aws-access-key-id",
        "AWS access key ID",
        re.compile(r"(?<![A-Z0-9])(?P<secret>AKIA[0-9A-Z]{16})(?![A-Z0-9])"),
        0.99,
        "secret",
    ),
    DetectionPattern(
        "github-token",
        "GitHub token",
        re.compile(r"(?<![A-Za-z0-9_])(?P<secret>(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}))(?![A-Za-z0-9_])"),
        0.97,
        "secret",
    ),
    DetectionPattern(
        "slack-token",
        "Slack token",
        re.compile(r"(?P<secret>(?:xox[baprs]|xapp|xwfp)-[A-Za-z0-9-]{24,})"),
        0.96,
        "secret",
    ),
    DetectionPattern(
        "stripe-secret-key",
        "Stripe secret key",
        re.compile(r"(?P<secret>(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})"),
        0.97,
        "secret",
    ),
    DetectionPattern(
        "google-api-key",
        "Google API key",
        re.compile(r"(?<![A-Za-z0-9_-])(?P<secret>AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])"),
        0.94,
        "secret",
    ),
    DetectionPattern(
        "discord-bot-token",
        "Discord bot token",
        re.compile(r"(?P<secret>[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27})"),
        0.90,
        "secret",
    ),
    DetectionPattern(
        "jwt",
        "JWT",
        re.compile(r"(?P<secret>eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{16,})"),
        0.90,
        "secret",
    ),
    DetectionPattern(
        "database-connection-string",
        "database connection string",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|"
            r"amqp|mssql)://(?P<secret>[^/\s:@]+:[^/\s@]+)@"
        ),
        0.96,
        "secret",
    ),
    DetectionPattern(
        "private-key-header",
        "private key header",
        re.compile(
            r"(?P<secret>-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----)"
        ),
        1.0,
        "secret",
    ),
    DetectionPattern(
        "credential-assignment",
        "credential",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9])(?:[\"'](?P<quoted_key>{_KEYS})[\"']|(?P<key>{_KEYS}))(?![A-Za-z0-9])"
            r"\s*(?:=|:=|:|=>)\s*[\"']"
            r"(?P<secret>[^\"'\r\n]{1,512})[\"']"
        ),
        0.88,
        "secret",
    ),
    DetectionPattern(
        "credential-assignment-unquoted",
        "credential",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9])(?P<key>{_KEYS})(?![A-Za-z0-9])\s*(?:=|:|=>)\s*"
            r"(?P<secret>[^\s\"'`#;,}\]]{4,512})"
        ),
        0.84,
        "secret",
    ),
)
_ENTROPY_PATTERN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9_+/=-]{20,}(?![A-Za-z0-9])")
_PLACEHOLDERS = {
    "123456",
    "abc123",
    "changeme",
    "default",
    "dummy",
    "example",
    "foo",
    "password",
    "placeholder",
    "sample",
    "secret",
    "test",
    "testing",
    "token",
    "your_api_key",
    "your_password",
    "your_secret",
}
_PLACEHOLDER_PREFIXES = ("<", "${", "your_", "replace_", "insert_", "example_", "test_")
_PLACEHOLDER_MARKERS = ("placeholder", "changeme", "notasecret", "redacted", "xxxx")
_PUBLIC_STRIPE_KEY = re.compile(r"(?i)^pk_(?:test|live)_")
_PEM_BLOCK = re.compile(
    r"(?P<secret>-----BEGIN (?P<label>(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY)-----"
    r"[\"']{0,3}[ \t]*\r?\n.*?-----END (?P=label)-----)",
    re.DOTALL,
)
_WRAPPED_CREDENTIAL = re.compile(
    rf"(?i)(?<![A-Za-z0-9])(?:[\"'](?P<quoted_key>{_KEYS})[\"']|(?P<key>{_KEYS}))"
    r"(?![A-Za-z0-9])\s*(?:=|:=|:|=>)\s*(?:\r?\n[ \t]*)+[\"']"
    r"(?P<secret>[^\"'\r\n]{1,512})[\"']"
)
_BLOCK_CREDENTIAL = re.compile(
    rf"(?i)^(?P<indent>[ \t]*)(?P<key>{_KEYS})(?![A-Za-z0-9])"
    r"\s*(?::|=)\s*[|>][+-]?[ \t]*$"
)


def is_placeholder(value: str) -> bool:
    """Return whether a candidate looks like an example or conventional dummy."""
    normalized = value.strip().lower()
    compact = re.sub(r"[^a-z0-9]", "", normalized)
    return (
        not normalized
        or normalized in _PLACEHOLDERS
        or normalized.startswith(_PLACEHOLDER_PREFIXES)
        or any(marker in compact for marker in _PLACEHOLDER_MARKERS)
        or (len(set(normalized)) <= 2 and len(normalized) >= 4)
    )


def mask_secret(value: str) -> str:
    """Mask a value so no complete secret is present in a report."""
    if len(value) <= 6:
        return "*" * max(4, len(value))
    return f"{value[:2]}{'*' * min(12, len(value) - 4)}{value[-2:]}"


def _classify_key(key: str) -> str:
    normalized = key.lower().replace("-", "_")
    if normalized in {"username", "user", "login"}:
        return "hardcoded username"
    if normalized in {"password", "passwd", "pwd"}:
        return "hardcoded password"
    if ("api" in normalized or "access" in normalized) and "key" in normalized:
        return "API key"
    if "token" in normalized:
        return "access token"
    if "secret" in normalized:
        return "authentication secret"
    if "private" in normalized or "signing" in normalized:
        return "private key"
    return "credential"


def find_candidates(
    line_text: str,
    line_number: int,
    custom_patterns: list[DetectionPattern] | None = None,
    *,
    allow_unquoted: bool = False,
) -> list[Candidate]:
    """Find non-placeholder secret candidates on one source line."""
    candidates: list[Candidate] = []
    occupied: list[tuple[int, int]] = []
    patterns = tuple(
        pattern for pattern in _BUILTIN_PATTERNS
        if allow_unquoted or pattern.name != "credential-assignment-unquoted"
    )
    for pattern in (*patterns, *(custom_patterns or [])):
        for match in pattern.regex.finditer(line_text):
            value = match.group(pattern.secret_group)
            if not value or is_placeholder(value):
                continue
            if pattern.name.startswith("credential-assignment") and _PUBLIC_STRIPE_KEY.match(value):
                continue
            start, end = match.span(pattern.secret_group)
            if any(start < right and end > left for left, right in occupied):
                continue
            secret_type = pattern.secret_type
            if pattern.name in {"credential-assignment", "credential-assignment-unquoted"}:
                key = match.groupdict().get("key") or match.groupdict().get("quoted_key")
                if key is not None:
                    secret_type = _classify_key(key)
            candidates.append(
                Candidate(line_number, secret_type, pattern.confidence, value, start, end)
            )
            occupied.append((start, end))

    for match in _ENTROPY_PATTERN.finditer(line_text):
        value = match.group()
        start, end = match.span()
        if (
            is_placeholder(value)
            or _PUBLIC_STRIPE_KEY.match(value)
            or any(start < right and end > left for left, right in occupied)
        ):
            continue
        entropy = shannon_entropy(value)
        if entropy < 4.2:
            continue
        confidence = min(0.95, 0.65 + (entropy - 4.0) * 0.12)
        candidates.append(Candidate(line_number, "high-entropy string", confidence, value, start, end))
        occupied.append((start, end))

    return candidates


def _multiline_secret_spans(
    text: str,
    *,
    allow_block_scalars: bool,
) -> list[tuple[int, int, Candidate]]:
    """Find bounded multiline constructs and their absolute source spans."""
    matches: list[tuple[int, int, Candidate]] = []

    for match in _PEM_BLOCK.finditer(text):
        start, end = match.span("secret")
        line = text.count("\n", 0, start) + 1
        line_start = text.rfind("\n", 0, start) + 1
        header_end = text.find("\n", start, end)
        candidate = Candidate(
            line,
            "private key header",
            1.0,
            re.sub(r"\s+", "", match.group("secret")),
            start - line_start,
            (header_end if header_end >= 0 else end) - line_start,
        )
        matches.append((start, end, candidate))

    for match in _WRAPPED_CREDENTIAL.finditer(text):
        start, end = match.span("secret")
        line = text.count("\n", 0, start) + 1
        line_start = text.rfind("\n", 0, start) + 1
        key = match.group("key") or match.group("quoted_key")
        candidate = Candidate(
            line,
            _classify_key(key or ""),
            0.88,
            match.group("secret"),
            start - line_start,
            end - line_start,
        )
        matches.append((start, end, candidate))

    if allow_block_scalars:
        lines = text.splitlines(keepends=True)
        offset = 0
        index = 0
        while index < len(lines):
            raw_line = lines[index]
            line_text = raw_line.rstrip("\r\n")
            match = _BLOCK_CREDENTIAL.match(line_text)
            if match is not None:
                base_indent = len(match.group("indent").expandtabs(8))
                block_start = offset + len(raw_line)
                block_end = block_start
                next_index = index + 1
                while next_index < len(lines):
                    following = lines[next_index]
                    content = following.rstrip("\r\n")
                    if content.strip() and len(content) - len(content.lstrip(" \t")) <= base_indent:
                        break
                    block_end += len(following)
                    next_index += 1
                value = text[block_start:block_end].rstrip("\r\n")
                if value.strip():
                    key = match.group("key")
                    candidate = Candidate(
                        index + 1,
                        _classify_key(key),
                        0.88,
                        " ".join(value.split()),
                        len(match.group("indent")),
                        len(line_text),
                    )
                    if not any(
                        block_start < existing_end and block_end > existing_start
                        for existing_start, existing_end, _ in matches
                    ):
                        matches.append((block_start, block_end, candidate))
                offset = block_end
                index = next_index
            else:
                offset += len(raw_line)
                index += 1

    return [item for item in matches if not is_placeholder(item[2].value)]


def find_candidates_in_text(
    text: str,
    custom_patterns: list[DetectionPattern] | None = None,
    *,
    allow_unquoted: bool = False,
    allow_block_scalars: bool = False,
) -> list[Candidate]:
    """Find candidates in bounded source text, including multiline constructs."""
    lines = text.splitlines()
    candidates = [
        candidate
        for line_number, line in enumerate(lines, start=1)
        for candidate in find_candidates(
            line,
            line_number,
            custom_patterns,
            allow_unquoted=allow_unquoted,
        )
    ]
    multiline = _multiline_secret_spans(text, allow_block_scalars=allow_block_scalars)
    pem_line_ranges = [
        (candidate.line, candidate.line + text.count("\n", start, end))
        for start, end, candidate in multiline
        if candidate.secret_type == "private key header"
    ]
    candidates = [
        candidate for candidate in candidates
        if not (
            (
                candidate.secret_type == "private key header"
                and any(first == candidate.line for first, _ in pem_line_ranges)
            )
            or (
                candidate.secret_type == "high-entropy string"
                and any(first <= candidate.line <= last for first, last in pem_line_ranges)
            )
        )
    ]
    candidates.extend(candidate for _, _, candidate in multiline)
    return candidates


def mask_multiline_values(text: str) -> str:
    """Mask multiline secret spans while preserving original line structure."""
    chars = list(text)
    for start, end, _ in _multiline_secret_spans(text, allow_block_scalars=True):
        for index in range(start, end):
            if chars[index] not in "\r\n\t ":
                chars[index] = "*"
    return "".join(chars)
