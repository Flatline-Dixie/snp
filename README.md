# Silent Night

Silent Night is a read-only Python CLI for finding likely hardcoded credentials in local source/configuration files and inspecting public website source. It does not execute scanned code, submit forms, or upload source contents. Website requests are simple, rate-limited `GET`s; discovered credentials are never sent in requests. URL-supplied credentials are only sent when explicitly enabled with `--allow-credential-urls`. Secret evidence is masked, and reports never contain fetched source bodies.

## Installation

Requires Python 3.10 or newer. From this directory:

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e .
python -m pip install pytest
pytest
```

## Local file scanning

```bash
silent-night scan ./project
silent-night scan ./project --format json --min-confidence 0.75
silent-night scan ./project --format csv --exclude vendor --exclude "generated/*"
```

The previous `silent-night ./project` invocation remains supported. Local scanning covers Python, JavaScript/TypeScript, C/C++, Java, Go, PHP, Ruby, Bash, PowerShell, JSON, YAML, TOML, XML, INI, and `.env` files. `.git`, `node_modules`, `.venv`, `venv`, and `build` are excluded by default. Files larger than 2 MiB, binary files, and non-UTF-8 files are skipped; use `--max-file-size BYTES` to change the size limit.

## Website scanning

Only scan websites and hosts you own or are explicitly authorized to assess. By default, website commands fetch the entered URL and same-origin linked resources. `--probe` is the exception: it is off by default and adds requests for common paths. An additional host must be explicitly allow-listed, and every redirect is checked again before connecting.

```bash
silent-night web https://example.com
silent-night web https://example.com --format json
silent-night web https://example.com --output report.json
silent-night web https://example.com --allow-host static.example.com --format csv
silent-night web https://example.com --probe
silent-night web https://example.com --probe --probe-wordlist extra-paths.txt
silent-night web example.com
silent-night web 127.0.0.1 --local-lab
silent-night audit https://example.com
silent-night audit example.com --scope-file authorized-targets.json
```

The scanner fetches the HTML, linked JavaScript and stylesheets, CSS imports, externally referenced source maps, and source text embedded in those maps. It inspects inline HTML source without executing it. Cross-origin resources are not fetched unless their host is named with `--allow-host` or in the configuration. Allow-listed hosts are exact host names, not wildcard domains.

A bare domain or IP is tried over HTTPS first, then HTTP if HTTPS cannot be reached. A certificate verification failure is explained and stops the scan rather than downgrading to HTTP. TLS verification stays enabled unless `--insecure` is explicitly supplied; that option is intended only for authorized testing and makes HTTPS connections vulnerable to interception. The report records the protocol used.

When supplied, `--scope-file` restricts the initial target and additional linked hosts to an expiring authorization list. Entries are exact host names or IP addresses (or their `http(s)://` origins), not wildcard domains:

```json
{
  "targets": ["example.com", "static.example.com"],
  "expires": "2027-01-31"
}
```

The file must have a valid `YYYY-MM-DD` expiry date that has not passed. A supplied file is authoritative: `--allow-host` and configured hosts must also appear in `targets`. Scope, expiry, and UTC scan time are included in reports. Scope is host-based; it does not authorize sibling names.

Private, loopback, link-local, multicast, reserved, and unspecified destinations are blocked by default. Use `--local-lab` only for an authorized local test environment; it does not expand the host scope. Redirect destinations receive the same scope and IP-address checks. Validated DNS addresses are pinned for each connection to prevent a second DNS lookup from changing the destination.

Requests have a 10-second timeout, a 0.2-second minimum interval, a 2 MiB per-response limit, and a 50-resource limit by default. Adjust these with `--timeout`, `--request-delay` (minimum 0.05 seconds), `--max-bytes`, and `--max-resources`. `--ua` selects a built-in User-Agent preset; `--accept-encoding` can request identity, gzip, or deflate responses; and `--retries` controls retries after connection failures (default: none).

`--probe` opts into GET requests for common well-known paths and, optionally, extra paths from a newline-separated `--probe-wordlist` file. Wordlist entries are relative to the fetched page's directory; leading slashes are stripped. Its path budget is independent of `--max-resources`; `--probe-max` caps the combined built-in and custom paths when set (unlimited by default), while `--probe-concurrency` sets the worker count (default: 4). Probing can add roughly 60 built-in path requests, plus all custom paths and two random-path requests for soft-404 baselining, before redirects and retries. It sends requests to guarded paths too; 401/403 responses are reported as guarded without inspecting their bodies. A catch-all site can still confuse soft-404 heuristics, so verify hits against the site's actual behavior before treating them as exposed files. With `inspect --probe`, matching responses are included in the displayed source.

URLs containing userinfo or credential-like path/query data are rejected by default. `--allow-credential-urls` opts into fetching them; URL userinfo is sent as HTTP Basic authentication. Use this only for authorized credentials. Query values and secret-like path parts are redacted from displayed resource URLs by default.

`web` and `audit` also report passive response observations: missing security headers, weak cookie flags, publicly referenced source maps, server/framework version banners, and forms submitting over HTTP. These are labeled **Observation**, not proof of a vulnerability, and each includes a manual verification suggestion. The scanner inventories API endpoints, internal hostnames, email addresses, and developer comments in retrieved source with resource and line. It never requests discovered endpoints.

`audit` combines secret findings and observations, sorting terminal output by severity. Use it only against authorized targets; it does not request discovered endpoints, submit forms, or execute source.

For `scan` and `web`, exit status is `0` when there are no secret findings, `1` when at least one secret finding is reported, and `2` when an error prevents a complete scan. Observations and source disclosures are informational and do not change that status. `audit` follows the same status convention.

## Source Inspector

`inspect` displays masked source from the page and retrieved JavaScript/CSS. HTML is shown as a raw response view with line numbers; minified JavaScript/CSS can be pretty-printed using a conservative formatter. Formatted output is labeled, and each displayed number still points to the original response line. A terminal supporting ANSI colors gets syntax highlighting.

```bash
silent-night inspect https://example.com
silent-night inspect https://example.com --scan
silent-night inspect https://example.com --search password
silent-night inspect https://example.com --save ./source
silent-night inspect https://example.com --scan --format json --output report.json
```

`--search` displays matching source lines. `--scan` adds findings with resource URL and original line coordinates, so they can be located in the displayed source. `--output` writes a masked report (a `.json` or `.csv` extension selects that format unless `--format` is explicit). `--save` saves fetched public resources unchanged under a host-named directory. Saved source is intentionally unmodified and may contain secrets; unlike reports and terminal views, it is not masked.

## Website-scanner modules

`url_validation` enforces host scope and public-address rules; `scope_file` validates expiring authorization lists; `web_fetch` performs bounded, pinned HTTP `GET`s and rechecks redirects; `resource_discovery` parses linked assets, CSS imports, and public source maps without executing code; and `probe` optionally checks common exposed paths. `web_scanner` reuses the local detector and entropy analysis, adding observations and a source-disclosure inventory. `source_view` handles safe source display/search/formatting/saving, and `web_reporting` emits terminal, JSON, and CSV reports without source bodies.

## Detection configuration

The optional JSON config supports additional detection patterns and exact, explicitly authorized website hosts:

```json
{
  "allowed_hosts": ["static.example.com"],
  "patterns": [
    {
      "name": "internal-service-key",
      "secret_type": "internal API key",
      "regex": "ACME-(?P<secret>[A-Z0-9]{16})",
      "confidence": 0.9
    }
  ]
}
```

Patterns need a named `secret` capture group containing only the value to mask. Pass the same config to `scan` or `web`/`inspect` with `--config scanner-patterns.json`. Python's regular-expression engine does not impose a time limit on custom patterns, so only use trusted configuration files.

## Detection and reports

Built-in checks recognize common username/password/token/secret assignments, including values wrapped onto the next line, YAML credential block scalars, complete PEM private-key blocks, quoted JSON keys, Go `:=` assignments, AWS access key IDs, provider token formats, database URLs containing credentials, and suspicious high-entropy strings. Multiline findings retain their source line and are masked in reports and source display. Unquoted credential values are enabled for `.env`, YAML, INI, TOML, CFG, and CONF files, not general-purpose source code. Environment lookups and type annotations are not treated as literal credentials. Placeholder, example, and common test values are filtered. Entropy, token-shape, and comment checks are heuristics and can produce false positives.

Provider patterns are local format checks; they do not verify keys or contact providers:

| Pattern | Basis |
| --- | --- |
| AWS access key ID (`AKIA...`) | [AWS access-key documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) gives the ID form and an example. The ID alone is not the secret access key. |
| GitHub tokens | Prefix/length patterns for common classic and fine-grained token forms; see [GitHub supported secret-scanning patterns](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns). |
| Slack tokens | Recognized prefixes include `xoxb-`, `xoxp-`, `xapp-`, and `xwfp-`; see [Slack token documentation](https://docs.slack.dev/authentication/tokens/). The minimum-length rule is a scanner heuristic. |
| Stripe secret keys | Detects `sk_test_`, `sk_live_`, `rk_test_`, and `rk_live_`, while ignoring publishable `pk_test_`/`pk_live_` keys; see Stripe's [API keys](https://docs.stripe.com/keys) documentation. |
| Google API keys | Matches the documented `AIza`-prefixed example shape from [Google API keys](https://cloud.google.com/docs/authentication/api-keys); the length rule is example-based, not a guarantee of validity. |
| Discord bot tokens | A three-segment shape is heuristic. [Discord's bot authorization documentation](https://discord.com/developers/docs/topics/oauth2) describes bot tokens but does not publish a stable token regex. |
| JWTs | Detects a compact three-segment shape consistent with [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519#section-3.1). A JWT is not necessarily a credential or secret. |

Website terminal, JSON, and CSV reports include resource URL, original line, finding type, confidence, masked evidence, remediation, scope, scan time, and the selected protocol. JSON also includes safe resource metadata and retrieval errors; no report includes fetched source bodies. The local scanner's report format is unchanged.

## Limitations

Pattern scanning can still miss secrets split across lines in unsupported formats, encoded, dynamically generated, or stored in unsupported file types. Provider token patterns are not provider-side validity checks. Internal-hostname and API endpoint inventories use conservative text patterns and can miss unusual naming conventions or include examples. The source formatter is intentionally lightweight and is for readability, not semantic editing; inspect its raw-response view when exact formatting matters. HTTP content is decoded for display/scanning, while `--save` preserves downloaded response bytes. The scanner does not follow arbitrary page links or execute JavaScript, and it has no browser rendering, authentication, form submission, or exploit behavior. Website tests use only a local mock HTTP server.

GitHub Actions runs `pytest` on Python 3.10, 3.11, 3.12, and 3.13.
