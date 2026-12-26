"""Well-known path probing for exposed configuration, VCS, and backup files."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import secrets
from urllib.parse import urljoin, urlsplit, urlunsplit

from .web_fetch import SafeFetcher, WebFetchError, decode_response
from .web_models import SourceResource, WebFinding
from .url_validation import display_url


_STATUS_IN_ERROR = re.compile(r"HTTP status (\d{3})$")
_GIT_HEAD = re.compile(r"^(?:ref: refs/|\[core\]|[0-9a-f]{40}\s*$)", re.MULTILINE)
_ENV_LINE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=", re.MULTILINE)
_SQL_DUMP = re.compile(r"(?i)(?:CREATE TABLE|INSERT INTO|-- (?:MySQL|PostgreSQL) dump)")
_DIRECTORY_LISTING = re.compile(r"(?i)<title>\s*Index of\b|<h1>\s*Index of\b")
_SQL_ERROR = re.compile(r"(?i)(?:SQL syntax|mysql_fetch|pg_query|ORA-\d{5}|SQLite3::)")
_INFO_PAGE = re.compile(
    r"(?is)(?:phpinfo\s*\(\)|Apache (?:Server )?Status|Apache Server Information|"
    r"<title[^>]*>\s*Adminer\b|Adminer \d|sf-toolbar|Symfony Profiler)"
)
_FILE_LIKE_SEGMENT = re.compile(r"[^/]*[A-Za-z][^/]*\.[A-Za-z]{1,5}")
_BINARY_TYPES = (
    "application/zip",
    "application/gzip",
    "application/x-tar",
    "application/octet-stream",
)
_CONFIDENCE = {"high": 0.9, "medium": 0.7, "low": 0.5}


@dataclass(frozen=True)
class ProbeSpec:
    """One candidate path and how to judge whether the response is real."""

    path: str
    kind: str
    severity: str
    note: str


@dataclass
class ProbeResult:
    """Hits from a probe run, plus counters for reporting."""

    resources: list[SourceResource] = field(default_factory=list)
    observations: list[WebFinding] = field(default_factory=list)
    attempted: int = 0
    soft_404: bool = False


def _spec(path: str, kind: str, severity: str, note: str) -> ProbeSpec:
    return ProbeSpec(path, kind, severity, note)


def load_probe_wordlist(path: Path) -> tuple[ProbeSpec, ...]:
    """Read newline-separated paths as generic, base-relative probe candidates."""
    entries: list[ProbeSpec] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        candidate = line.strip().lstrip("/")
        if not candidate or candidate.startswith("#"):
            continue
        parts = urlsplit(candidate)
        if parts.scheme or parts.netloc:
            raise ValueError(f"probe wordlist line {line_number} must contain a path, not a URL")
        entries.append(
            _spec(candidate, "custom", "medium", "Custom probe path responded")
        )
    return tuple(entries)


DEFAULT_WORDLIST: tuple[ProbeSpec, ...] = (
    _spec(".env", "env", "high", "Environment file may hold live credentials"),
    _spec(".env.local", "env", "high", "Environment file may hold live credentials"),
    _spec(".env.production", "env", "high", "Production environment file"),
    _spec(".env.backup", "env", "high", "Backup environment file"),
    _spec(".env.dev", "env", "medium", "Development environment file"),
    _spec(".git/HEAD", "git", "high", "Git metadata is publicly served"),
    _spec(".git/config", "git", "high", "Git config may expose remote URLs and user identity"),
    _spec(".git/COMMIT_EDITMSG", "git", "medium", "Last commit message is readable"),
    _spec(".git/logs/HEAD", "git", "medium", "Git reflog exposes commit history"),
    _spec(".git/index", "git", "medium", "Git index enumerates tracked files"),
    _spec(".svn/entries", "vcs", "medium", "Subversion metadata is publicly served"),
    _spec(".hg/requires", "vcs", "low", "Mercurial metadata is publicly served"),
    _spec(".DS_Store", "listing", "low", "macOS directory metadata enumerates filenames"),
    _spec(".bash_history", "env", "high", "Shell history may contain credentials"),
    _spec(".npmrc", "env", "high", "npm config may hold a registry token"),
    _spec(".netrc", "env", "high", "netrc may hold plaintext machine credentials"),
    _spec(".aws/credentials", "env", "high", "AWS credential file"),
    _spec("id_rsa", "key", "high", "Private key material"),
    _spec("credentials.json", "json", "high", "Credential document"),
    _spec("serviceAccount.json", "json", "high", "Google service account key"),
    _spec("backup.zip", "archive", "high", "Site backup archive"),
    _spec("site.zip", "archive", "high", "Site backup archive"),
    _spec("www.zip", "archive", "high", "Site backup archive"),
    _spec("backup.tar.gz", "archive", "high", "Site backup archive"),
    _spec("db.sql", "sql", "high", "Database dump"),
    _spec("dump.sql", "sql", "high", "Database dump"),
    _spec("database.sql", "sql", "high", "Database dump"),
    _spec("config.php.bak", "config", "high", "Backup of PHP configuration"),
    _spec("config.php~", "config", "high", "Editor backup of PHP configuration"),
    _spec("wp-config.php.bak", "config", "high", "Backup of WordPress configuration"),
    _spec("settings.py.bak", "config", "high", "Backup of Django settings"),
    _spec("config/database.yml", "config", "high", "Rails database configuration"),
    _spec("app/etc/env.php", "config", "high", "Magento environment configuration"),
    _spec("storage/logs/laravel.log", "log", "medium", "Application log may leak paths and tokens"),
    _spec("composer.json", "json", "low", "Dependency manifest"),
    _spec("composer.lock", "json", "low", "Exact dependency versions"),
    _spec("package.json", "json", "low", "Dependency manifest"),
    _spec("package-lock.json", "json", "low", "Exact dependency versions"),
    _spec("requirements.txt", "env", "low", "Python dependency list"),
    _spec("Dockerfile", "env", "low", "Container build recipe"),
    _spec("docker-compose.yml", "env", "medium", "Compose file may hold service credentials"),
    _spec(".htaccess", "config", "low", "Apache configuration"),
    _spec("web.config", "config", "low", "IIS configuration"),
    _spec(".vscode/settings.json", "json", "low", "Editor configuration"),
    _spec(".idea/workspace.xml", "env", "low", "IDE workspace metadata"),
    _spec("phpinfo.php", "info", "medium", "PHP configuration disclosure"),
    _spec("info.php", "info", "medium", "PHP configuration disclosure"),
    _spec("server-status", "info", "medium", "Apache status handler"),
    _spec("server-info", "info", "medium", "Apache info handler"),
    _spec("actuator/env", "json", "high", "Spring Boot environment properties"),
    _spec("actuator/health", "json", "low", "Spring Boot health endpoint"),
    _spec("metrics", "info", "low", "Metrics endpoint"),
    _spec("swagger.json", "json", "medium", "API schema"),
    _spec("openapi.json", "json", "medium", "API schema"),
    _spec(".well-known/security.txt", "info", "low", "Security contact policy"),
    _spec("robots.txt", "info", "low", "Crawl policy often names hidden paths"),
    _spec("sitemap.xml", "info", "low", "Site map enumerates paths"),
    _spec("adminer.php", "info", "medium", "Adminer database client"),
    _spec("_profiler", "info", "medium", "Symfony profiler"),
    _spec("crossdomain.xml", "info", "low", "Flash cross-domain policy"),
)


def _digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _baseline(fetcher: SafeFetcher, page_url: str) -> tuple[set[str], list[int]]:
    """Fetch a guaranteed-missing path to learn what the site returns for a 404."""
    digests: set[str] = set()
    lengths: list[int] = []
    for _ in range(2):
        target = urljoin(page_url, f".probe-{secrets.token_hex(8)}")
        try:
            response = fetcher.fetch(target)
        except WebFetchError:
            continue
        digests.add(_digest(response.body))
        lengths.append(len(response.body))
    return digests, lengths


def _is_soft_404(body: bytes, content_type: str, digests: set[str], lengths: list[int]) -> bool:
    """Detect a catch-all response that answers 200 for paths that do not exist."""
    if not digests:
        return False
    if _digest(body) in digests:
        return True
    text_type = content_type.split(";", 1)[0].strip().lower().startswith("text/")
    if not text_type or not lengths:
        return False
    reference = sum(lengths) / len(lengths)
    if reference <= 0:
        return False
    if reference < 128:
        tolerance = max(1, reference * 0.01)
    elif reference < 1024:
        tolerance = max(3, reference * 0.01)
    else:
        tolerance = max(8, reference * 0.02)
    return abs(len(body) - reference) <= tolerance


def _looks_real(spec: ProbeSpec, body: bytes, content_type: str, status: int) -> bool:
    """Accept useful non-HTML responses and recognize known HTML disclosures."""
    if status != 200 or not body:
        return False
    media_type = content_type.split(";", 1)[0].strip().lower()
    if spec.kind == "listing" and body.startswith(b"\x00\x00\x00\x01Bud1"):
        return True
    if spec.kind == "archive" and media_type in _BINARY_TYPES:
        return True
    try:
        text = decode_response(body, content_type)
    except ValueError:
        return media_type not in {"text/html", "application/xhtml+xml"}

    if not text.strip():
        return False
    lowered_prefix = text[:512].lstrip().lower()
    is_html = (
        media_type in {"text/html", "application/xhtml+xml"}
        or lowered_prefix.startswith(("<!doctype html", "<html"))
    )
    if not is_html:
        if spec.kind == "git" and _GIT_HEAD.search(text[:2048]):
            return True
        if spec.kind == "env" and _ENV_LINE.search(text):
            return True
        if spec.kind == "sql" and _SQL_DUMP.search(text[:8192]):
            return True
        if spec.kind == "json":
            try:
                json.loads(text)
            except (json.JSONDecodeError, ValueError):
                pass
            else:
                return True
        if spec.kind == "listing" and _DIRECTORY_LISTING.search(text[:4096]):
            return True
        if spec.kind == "key" and "PRIVATE KEY" in text[:512]:
            return True
        if spec.kind == "log" and re.search(r"\d{4}-\d{2}-\d{2}", text[:2048]):
            return True
        return True

    if _SQL_ERROR.search(text):
        return True
    if spec.kind == "custom":
        return True
    if spec.kind == "info" and (
        _INFO_PAGE.search(text) or _DIRECTORY_LISTING.search(text[:4096])
    ):
        return True
    return False


def _probe_one(
    spec: ProbeSpec,
    page_url: str,
    fetcher: SafeFetcher,
    digests: set[str],
    lengths: list[int],
) -> tuple[ProbeSpec, SourceResource | None, str]:
    """Fetch and classify a single probe path."""
    target = urljoin(page_url, spec.path)
    try:
        response = fetcher.fetch(target)
    except WebFetchError as exc:
        message = str(exc)
        match = _STATUS_IN_ERROR.search(message)
        status = int(match.group(1)) if match else 0
        if status in {401, 403}:
            return spec, None, f"present but guarded (HTTP {status})"
        return spec, None, ""
    status = 200
    if _is_soft_404(response.body, response.content_type, digests, lengths):
        return spec, None, ""
    if not _looks_real(spec, response.body, response.content_type, status):
        return spec, None, ""
    try:
        content = decode_response(response.body, response.content_type)
    except ValueError:
        content = ""
    return (
        spec,
        SourceResource(
            display_url(response.url),
            content,
            spec.kind,
            response.content_type,
            response.url,
            True,
            response.body,
            response.headers,
        ),
        f"HTTP {status}",
    )


def _probe_base_url(page_url: str) -> str:
    parts = urlsplit(page_url)
    base_path = parts.path or "/"
    if not base_path.endswith("/"):
        tail = base_path.rsplit("/", 1)[-1]
        base_path = (
            base_path + "/"
            if not _FILE_LIKE_SEGMENT.fullmatch(tail)
            else base_path.rsplit("/", 1)[0] + "/"
        )
    return urlunsplit((parts.scheme, parts.netloc, base_path, "", ""))


def probe_wellknown(
    page_url: str,
    fetcher: SafeFetcher,
    *,
    max_resources: int | None = None,
    concurrency: int = 4,
    wordlist: tuple[ProbeSpec, ...] = DEFAULT_WORDLIST,
) -> ProbeResult:
    """Probe well-known paths and return confirmed hits as scannable resources."""
    if (max_resources is not None and max_resources < 1) or concurrency < 1:
        raise ValueError("max_resources must be positive when set; concurrency must be positive")

    page_url = _probe_base_url(page_url)

    result = ProbeResult()
    specs = wordlist if max_resources is None else wordlist[:max_resources]
    digests, lengths = _baseline(fetcher, page_url)
    result.soft_404 = bool(digests)

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        outcomes = list(
            pool.map(
                lambda spec: _probe_one(spec, page_url, fetcher, digests, lengths),
                specs,
            )
        )

    for spec, resource, detail in outcomes:
        result.attempted += 1
        if resource is not None:
            result.resources.append(resource)
        if detail:
            result.observations.append(
                WebFinding(
                    display_url(urljoin(page_url, spec.path)),
                    1,
                    f"Well-known path present: /{spec.path}",
                    _CONFIDENCE[spec.severity],
                    detail,
                    spec.note,
                    spec.severity,
                    True,
                )
            )
    return result