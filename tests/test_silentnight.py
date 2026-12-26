import csv
import io
import json
from pathlib import Path

import pytest

from silentnight.cli import main
from silentnight.config import load_custom_patterns
from silentnight.detection import find_candidates, mask_secret
from silentnight.entropy import shannon_entropy
from silentnight.reporting import write_report
from silentnight.source_view import render_sources
from silentnight.scanner import scan_directory
from silentnight.web_models import SourceResource
from silentnight.web_scanner import scan_resources


def test_entropy_and_masking() -> None:
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
    secret = "super-secret-value"
    assert secret not in mask_secret(secret)
    assert mask_secret("tiny") == "****"


def test_detects_credentials_connection_string_and_private_key(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text(
        'username = "deploy-user"\n'
        'PASSWORD="S3cure-Password-42"\n'
        'DATABASE_URL = "postgres://dbuser:VerySecretPass@localhost/app"\n'
        'key = "-----BEGIN RSA PRIVATE KEY-----"\n',
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert [(item.line, item.secret_type) for item in result.findings] == [
        (1, "hardcoded username"),
        (2, "hardcoded password"),
        (3, "database connection string"),
        (4, "private key header"),
    ]
    for raw_secret in ("deploy-user", "S3cure-Password-42", "dbuser:VerySecretPass"):
        assert all(raw_secret not in item.masked_value for item in result.findings)


def test_detects_multiline_credentials_and_masks_pem_material(tmp_path: Path) -> None:
    wrapped_secret = "WrappedPassword-42"
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj"
    (tmp_path / "app.json").write_text(
        '{\n  "credentials": {\n    "password":\n      "' + wrapped_secret + '"\n  }\n}\n',
        encoding="utf-8",
    )
    pem_content = (
        "private_key: |\n"
        "  -----BEGIN PRIVATE KEY-----\n"
        f"  {pem_body}\n"
        "  -----END PRIVATE KEY-----\n"
    )
    yaml_secret = "YamlBlockSecret-42"
    yaml_content = f"password: |\n  {yaml_secret}\n"
    (tmp_path / "keys.yaml").write_text(pem_content, encoding="utf-8")
    (tmp_path / "settings.yaml").write_text(yaml_content, encoding="utf-8")

    result = scan_directory(tmp_path)

    assert [(item.filename, item.line, item.secret_type) for item in result.findings] == [
        ("app.json", 4, "hardcoded password"),
        ("keys.yaml", 2, "private key header"),
        ("settings.yaml", 1, "hardcoded password"),
    ]
    assert all(
        value not in item.masked_value
        for value in (wrapped_secret, pem_body, yaml_secret)
        for item in result.findings
    )

    source = SourceResource(
        "https://example.test/keys.yaml",
        pem_content,
        "source",
        "text/plain",
    )
    web_findings = scan_resources([source])
    assert [(item.line, item.finding_type) for item in web_findings] == [
        (2, "private key header"),
    ]
    yaml_source = SourceResource(
        "https://example.test/settings.yaml",
        yaml_content,
        "source",
        "text/plain",
    )
    yaml_findings = scan_resources([yaml_source])
    assert [(item.line, item.finding_type) for item in yaml_findings] == [
        (1, "hardcoded password"),
    ]
    wrapped_source = SourceResource(
        "https://example.test/settings.json",
        '{\n  "password":\n    "' + wrapped_secret + '"\n}\n',
        "source",
        "application/json",
    )
    wrapped_findings = scan_resources([wrapped_source])
    assert [(item.line, item.finding_type) for item in wrapped_findings] == [
        (3, "hardcoded password"),
    ]
    terminal = io.StringIO()
    render_sources([source, wrapped_source, yaml_source], stream=terminal)
    assert pem_body not in terminal.getvalue()
    assert wrapped_secret not in terminal.getvalue()
    assert yaml_secret not in terminal.getvalue()


def test_detects_underscore_separated_credential_names(tmp_path: Path) -> None:
    (tmp_path / "settings.yaml").write_text(
        'db_password: "Database-Password-77"\n'
        'aws_secret_access_key: "AbCdEfGhIjKlMnOpQrStUvWx"\n'
        'private_key: "-----BEGIN ENCRYPTED PRIVATE KEY-----"\n',
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert [item.secret_type for item in result.findings] == [
        "hardcoded password",
        "API key",
        "private key header",
    ]


def test_ignores_placeholders_and_finds_high_entropy(tmp_path: Path) -> None:
    source = tmp_path / ".env"
    source.write_text(
        'API_KEY="your_api_key"\n'
        'value = "j8F4kP2xQ9mL7vN3aB6cR1"\n'
        'test_token="testing"\n',
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert len(result.findings) == 1
    assert result.findings[0].secret_type == "high-entropy string"
    assert result.findings[0].line == 2


def test_exclusions_binary_and_large_file_handling(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config.json").write_text('{"password":"ignored-secret"}', encoding="utf-8")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "secrets.py").write_text('password="excluded-secret"', encoding="utf-8")
    (tmp_path / "binary.json").write_bytes(b"\0not-text")
    (tmp_path / "large.json").write_text(" " * 100, encoding="utf-8")
    (tmp_path / "ok.py").write_text('password="included-secret"', encoding="utf-8")

    result = scan_directory(tmp_path, exclusions={"vendor"}, max_file_bytes=40)

    assert len(result.findings) == 1
    assert result.findings[0].filename == "ok.py"
    assert {item["reason"] for item in result.skipped_files} == {"binary file", "file exceeds size limit"}


def test_custom_patterns_and_json_csv_reports(tmp_path: Path) -> None:
    config_path = tmp_path / "patterns.json"
    config_path.write_text(
        json.dumps(
            {
                "patterns": [
                    {
                        "name": "internal-id",
                        "secret_type": "internal credential",
                        "regex": r"ACME-(?P<secret>[A-Z0-9]{10})",
                        "confidence": 0.91,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    patterns = load_custom_patterns(config_path)
    candidates = find_candidates("value = ACME-ABCD123456", 1, patterns)
    assert len(candidates) == 1
    assert candidates[0].secret_type == "internal credential"
    (tmp_path / "app.py").write_text("value = ACME-ABCD123456\n", encoding="utf-8")

    result = scan_directory(tmp_path, custom_patterns=patterns)
    json_output = io.StringIO()
    write_report(result, "json", json_output)
    assert "ABCD123456" not in json_output.getvalue()
    json_findings = json.loads(json_output.getvalue())["findings"]
    assert len(json_findings) == 1
    assert json_findings[0]["filename"] == "app.py"

    csv_output = io.StringIO()
    write_report(result, "csv", csv_output)
    assert set(next(csv.DictReader(io.StringIO(csv_output.getvalue()))).keys()) == {
        "filename", "line", "secret_type", "confidence", "masked_value"
    }


def test_cli_confidence_threshold(tmp_path: Path, capsys) -> None:
    (tmp_path / "config.ini").write_text("username = deploy\n", encoding="utf-8")

    status = main([str(tmp_path), "--format", "json", "--min-confidence", "0.9"])

    report = json.loads(capsys.readouterr().out)
    assert status == 0
    assert report["findings"] == []


def test_detects_json_go_aws_and_named_env_credentials(tmp_path: Path) -> None:
    (tmp_path / "app.json").write_text(
        '{"password": "JsonPassword-42"}\n',
        encoding="utf-8",
    )
    (tmp_path / "main.go").write_text(
        'apiKey := "GoApiSecret-42"\n',
        encoding="utf-8",
    )
    (tmp_path / "prod.env").write_text(
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        "PASSWORD=ProductionSecret-42\n",
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert [(item.filename, item.line, item.secret_type) for item in result.findings] == [
        ("app.json", 1, "hardcoded password"),
        ("main.go", 1, "API key"),
        ("prod.env", 1, "AWS access key ID"),
        ("prod.env", 2, "hardcoded password"),
    ]
    assert all(
        raw not in item.masked_value
        for raw in ("JsonPassword-42", "GoApiSecret-42", "AKIAIOSFODNN7EXAMPLE", "ProductionSecret-42")
        for item in result.findings
    )


def test_ignores_environment_lookups_and_type_annotations() -> None:
    lines = [
        "password = getEnv('PASSWORD')",
        "token = os.environ['TOKEN']",
        "token: str",
    ]

    assert all(not find_candidates(line, 1) for line in lines)


def test_does_not_flag_documented_stripe_publishable_key() -> None:
    line = "token='pk_live_" + "A1b2" * 12 + "'"

    assert find_candidates(line, 1) == []


def test_unquoted_config_credentials_remain_detected_but_code_is_not_broadened(
    tmp_path: Path,
) -> None:
    (tmp_path / ".env").write_text("PASSWORD=UnquotedSecret-42\n", encoding="utf-8")
    (tmp_path / "settings.yaml").write_text("api_key: UnquotedApiSecret-42\n", encoding="utf-8")
    (tmp_path / "settings.ini").write_text("password = IniSecret-42\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("password = function_call()\n", encoding="utf-8")

    result = scan_directory(tmp_path)

    assert [(item.filename, item.secret_type) for item in result.findings] == [
        (".env", "hardcoded password"),
        ("settings.ini", "hardcoded password"),
        ("settings.yaml", "API key"),
    ]


@pytest.mark.parametrize(
    ("line", "secret_type"),
    [
        ("token='ghp_1234567890abcdefghij1234567890123456'", "GitHub token"),
        ("token='github_pat_" + "A1b2" * 20 + "A1'", "GitHub token"),
        ("token='xoxb-123456789012-123456789012-abcdefghijklmnop'", "Slack token"),
        ("token='xapp-1-1234567890-1234567890-abcdefghijklmnopqrst'", "Slack token"),
        ("token='sk_live_1234567890abcdefghijklmnop'", "Stripe secret key"),
        ("key='AIza" + "A1b2" * 8 + "A1b'", "Google API key"),
        ("token='MTAxMjM0NTY3ODkwMTIzNDU2.GhIjKl.AbCdEfGhIjKlMnOpQrWxYz01234'", "Discord bot token"),
        ("jwt='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signatureValue1234567890'", "JWT"),
    ],
)
def test_detects_provider_tokens_and_jwts(line: str, secret_type: str) -> None:
    candidates = find_candidates(line, 1)
    assert any(candidate.secret_type == secret_type for candidate in candidates)


@pytest.mark.parametrize(
    "line",
    [
        "token='ghp_short'",
        "token='xoxb-not-a-real-token'",
        "token='pk_live_publicpublishablekey'",
        "key='AIza-short'",
        "token='not.a.jwt'",
        "token='MTAxMjM0NTY3ODkwMTIzNDU2.short.short'",
    ],
)
def test_rejects_nonmatching_provider_token_shapes(line: str) -> None:
    candidates = find_candidates(line, 1)
    assert not any(candidate.secret_type in {
        "GitHub token", "Slack token", "Stripe secret key", "Google API key",
        "Discord bot token", "JWT"
    } for candidate in candidates)
