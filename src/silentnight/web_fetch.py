"""Bounded HTTP GET requests pinned to validated destination addresses."""

from dataclasses import dataclass, field
import gzip
import http.client
import re
import socket
import ssl
import threading
import time
from urllib.parse import urljoin
import zlib

from .url_validation import URLScope, URLValidationError, ValidatedURL, display_url


class WebFetchError(RuntimeError):
    """Raised for safe, user-facing website retrieval failures."""


class _ConnectionAttemptError(RuntimeError):
    """Internal signal to try another already-validated destination address."""


UA_PRESETS = {
    "chrome": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "firefox": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) "
        "Gecko/20100101 Firefox/133.0"
    ),
    "iphone": (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
        "Mobile/15E148 Safari/604.1"
    ),
    "silent-night": "SilentNight/0.1 (passive source inspector)",
}


@dataclass(frozen=True)
class FetchedResponse:
    """A bounded response body and its final URL/content type."""

    url: str = field(repr=False)
    body: bytes = field(repr=False)
    content_type: str
    headers: tuple[tuple[str, str], ...] = ()


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, destination: ValidatedURL, address: str, timeout: float) -> None:
        super().__init__(destination.hostname, destination.port, timeout=timeout)
        self._destination_address = address

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._destination_address, self.port),
            self.timeout,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        destination: ValidatedURL,
        address: str,
        timeout: float,
        insecure: bool = False,
    ) -> None:
        super().__init__(destination.hostname, destination.port, timeout=timeout)
        self._destination_address = address
        self._insecure = insecure

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._destination_address, self.port),
            self.timeout,
        )
        context = (
            ssl._create_unverified_context()
            if self._insecure
            else ssl.create_default_context()
        )
        self.sock = context.wrap_socket(raw_socket, server_hostname=self.host)


def _decode_content(body: bytes, encoding: str | None, limit: int) -> bytes:
    """Inflate a compressed response, enforcing the byte limit after decompression."""
    kind = (encoding or "").strip().lower()
    if not kind or kind == "identity":
        return body
    try:
        if kind == "gzip":
            raw = gzip.decompress(body)
        elif kind == "deflate":
            raw = zlib.decompress(body)
        else:
            return body
    except (OSError, zlib.error) as exc:
        raise WebFetchError("compressed response could not be decoded") from exc
    if len(raw) > limit:
        raise WebFetchError("decompressed response exceeds the download size limit")
    return raw


class SafeFetcher:
    """Fetch scoped resources with redirects, timeouts, and byte limits."""

    _REDIRECT_STATUSES = {301, 302, 303, 307, 308}

    def __init__(
        self,
        scope: URLScope,
        *,
        timeout: float = 10.0,
        max_bytes: int = 2 * 1024 * 1024,
        request_delay: float = 0.2,
        max_redirects: int = 5,
        user_agent: str = UA_PRESETS["silent-night"],
        accept_encoding: str = "identity",
        insecure: bool = False,
        retries: int = 0,
    ) -> None:
        if timeout <= 0 or max_bytes <= 0 or request_delay <= 0 or max_redirects < 0:
            raise ValueError("timeout, max_bytes, and request_delay must be positive")
        if retries < 0:
            raise ValueError("retries must not be negative")
        self.scope = scope
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.request_delay = request_delay
        self.max_redirects = max_redirects
        self.user_agent = user_agent
        self.accept_encoding = accept_encoding
        self.insecure = insecure
        self.retries = retries
        self.redact = not scope.allow_credential_urls
        self._last_request = 0.0
        self._lock = threading.Lock()

    def _display(self, url: str) -> str:
        return display_url(url, redact=self.redact)

    def _throttle(self) -> None:
        """Wait out the minimum interval; safe across worker threads."""
        with self._lock:
            elapsed = time.monotonic() - self._last_request
            if self._last_request and elapsed < self.request_delay:
                time.sleep(self.request_delay - elapsed)
            self._last_request = time.monotonic()

    def fetch(self, url: str) -> FetchedResponse:
        """Fetch a resource, revalidating every redirect before connecting."""
        current_url = url
        visited: set[str] = set()
        for redirect_count in range(self.max_redirects + 1):
            try:
                destination = self.scope.validate(current_url)
            except URLValidationError as exc:
                raise WebFetchError(f"{self._display(current_url)}: {exc}") from exc
            if destination.url in visited:
                raise WebFetchError(f"{self._display(destination.url)}: redirect loop detected")
            visited.add(destination.url)
            status, headers, body = self._request(destination)
            if status in self._REDIRECT_STATUSES:
                location = headers.get("Location")
                if not location:
                    raise WebFetchError(f"{self._display(destination.url)}: redirect has no Location")
                if redirect_count == self.max_redirects:
                    raise WebFetchError(f"{self._display(destination.url)}: redirect limit exceeded")
                current_url = urljoin(destination.url, location)
                continue
            if status >= 400:
                raise WebFetchError(f"{self._display(destination.url)}: HTTP status {status}")
            if status < 200 or status >= 300:
                raise WebFetchError(f"{self._display(destination.url)}: unexpected HTTP status {status}")
            return FetchedResponse(
                destination.url,
                body,
                headers.get("Content-Type", "application/octet-stream"),
                tuple((name, value) for name, value in headers.items()),
            )
        raise WebFetchError(f"{self._display(current_url)}: redirect limit exceeded")

    def _request(self, destination: ValidatedURL) -> tuple[int, http.client.HTTPMessage, bytes]:
        self._throttle()

        last_failure: _ConnectionAttemptError | None = None
        for attempt in range(self.retries + 1):
            if attempt:
                time.sleep(min(2.0, 0.25 * (2 ** (attempt - 1))))
                self._throttle()
            last_failure = None
            for address in destination.addresses:
                try:
                    return self._request_address(destination, address)
                except _ConnectionAttemptError as exc:
                    last_failure = exc
        reason = (
            type(last_failure.__cause__).__name__
            if last_failure and last_failure.__cause__
            else "OSError"
        )
        raise WebFetchError(
            f"{self._display(destination.url)}: network request failed ({reason})"
        ) from last_failure

    def _request_address(
        self,
        destination: ValidatedURL,
        address: str,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        connection: http.client.HTTPConnection
        if destination.scheme == "https":
            connection = _PinnedHTTPSConnection(
                destination, address, self.timeout, self.insecure
            )
        else:
            connection = _PinnedHTTPConnection(destination, address, self.timeout)
        host_header = destination.hostname
        if ":" in host_header:
            host_header = f"[{host_header}]"
        default_port = 443 if destination.scheme == "https" else 80
        if destination.port != default_port:
            host_header = f"{host_header}:{destination.port}"

        compressed = self.accept_encoding.strip().lower() not in {"", "identity"}

        try:
            connection.request(
                "GET",
                destination.request_target,
                headers={
                    "Host": host_header,
                    "User-Agent": self.user_agent,
                    "Accept": "text/html,application/javascript,text/css,application/json,*/*;q=0.1",
                    "Accept-Encoding": self.accept_encoding,
                    "Accept-Language": "en-US,en;q=0.9",
                    "Connection": "close",
                    **(
                        {"Authorization": destination.authorization}
                        if destination.authorization
                        else {}
                    ),
                },
            )
            response = connection.getresponse()
            content_length = response.getheader("Content-Length")
            if (
                not compressed
                and content_length
                and content_length.isdigit()
                and int(content_length) > self.max_bytes
            ):
                raise WebFetchError(
                    f"{self._display(destination.url)}: response exceeds the download size limit"
                )

            body = bytearray()
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise WebFetchError(f"{self._display(destination.url)}: request timed out")
                if connection.sock is not None:
                    connection.sock.settimeout(remaining)
                chunk = response.read1(min(65536, self.max_bytes + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > self.max_bytes:
                    raise WebFetchError(
                        f"{self._display(destination.url)}: response exceeds the download size limit"
                    )
            decoded = _decode_content(
                bytes(body),
                response.getheader("Content-Encoding"),
                self.max_bytes,
            )
            return response.status, response.headers, decoded
        except WebFetchError:
            raise
        except ssl.SSLCertVerificationError as exc:
            message = getattr(exc, "verify_message", None) or "the server certificate could not be verified"
            raise WebFetchError(
                f"{self._display(destination.url)}: TLS certificate verification failed: "
                f"{message}; certificate verification remains enabled"
            ) from exc
        except (socket.timeout, TimeoutError) as exc:
            raise WebFetchError(f"{self._display(destination.url)}: request timed out") from exc
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            if connection.sock is None:
                raise _ConnectionAttemptError(type(exc).__name__) from exc
            raise WebFetchError(
                f"{self._display(destination.url)}: network request failed ({type(exc).__name__})"
            ) from exc
        finally:
            connection.close()


def decode_response(body: bytes, content_type: str) -> str:
    """Decode a text response using its declared charset or UTF-8 fallback."""
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type.startswith(("image/", "audio/", "video/", "font/")) or b"\0" in body[:8192]:
        raise ValueError("binary response was not inspected")
    match = re.search(r"(?i)(?:^|;)\s*charset\s*=\s*[\"']?([^;\"'\s]+)", content_type)
    encoding = match.group(1) if match else "utf-8"
    try:
        return body.decode(encoding, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")