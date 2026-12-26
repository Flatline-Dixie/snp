"""Data models shared by the passive website scanner and source inspector."""

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class SourceResource:
    """A fetched public resource or source-map-embedded source."""

    url: str
    content: str = field(repr=False, compare=False)
    kind: str
    media_type: str
    fetch_url: str = field(repr=False, compare=False, default="")
    saveable: bool = False
    raw_bytes: bytes | None = field(repr=False, compare=False, default=None)
    headers: tuple[tuple[str, str], ...] = field(repr=False, compare=False, default=())


@dataclass(frozen=True)
class WebFinding:
    """A report-safe website finding; evidence is always masked."""

    resource_url: str
    line: int
    finding_type: str
    confidence: float
    masked_evidence: str
    remediation: str
    severity: str = "medium"
    observation: bool = False


@dataclass(frozen=True)
class WebDisclosure:
    """A source inventory item with a safe, reportable value."""

    resource_url: str
    line: int
    disclosure_type: str
    value: str


@dataclass
class WebScanResult:
    """Fetched resources, findings, observations, disclosures, and safe diagnostics."""

    resources: list[SourceResource] = field(default_factory=list)
    findings: list[WebFinding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    observations: list[WebFinding] = field(default_factory=list)
    disclosures: list[WebDisclosure] = field(default_factory=list)
    scan_time: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    scope: dict[str, object] = field(default_factory=dict)
    selected_scheme: str = ""
    audit: bool = False
