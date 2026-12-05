"""Unit tests for security.sensitive_data detection and log redaction."""

import copy
import json

import pytest

from app.security.sensitive_data import (
    SensitiveDataType,
    detect_sensitive_data,
    redact_for_log,
)


def test_detects_api_keys() -> None:
    secret_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    result = detect_sensitive_data(f"Use key {secret_key} for API calls.")
    assert result.detected is True
    assert result.secret_detected is True
    assert SensitiveDataType.API_KEY.value in result.detected_types
    # Ensure raw secret is never exposed in serialized findings
    assert secret_key not in json.dumps(result.to_dict())


def test_detects_passwords_inline_and_in_dict() -> None:
    inline = detect_sensitive_data("db_pass=Sup3rS3cret!99")
    assert inline.secret_detected is True
    assert SensitiveDataType.PASSWORD.value in inline.detected_types

    nested = detect_sensitive_data({"credentials": {"password": "my-vault-password"}})
    assert nested.secret_detected is True
    assert "payload.credentials.password" in nested.locations


def test_detects_tokens_and_jwts() -> None:
    jwt_val = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFyZ3VzIn0."
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    )
    bearer_res = detect_sensitive_data(f"Authorization: Bearer {jwt_val}")
    assert bearer_res.secret_detected is True
    assert SensitiveDataType.JWT.value in bearer_res.detected_types

    tok_res = detect_sensitive_data("access_token=tok_live_9876543210abcdef")
    assert tok_res.secret_detected is True
    assert SensitiveDataType.TOKEN.value in tok_res.detected_types


def test_detects_private_keys() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAnFakeKeyMaterialForUnitTestingOnly\n"
        "-----END RSA PRIVATE KEY-----"
    )
    result = detect_sensitive_data(pem)
    assert result.secret_detected is True
    assert SensitiveDataType.PRIVATE_KEY.value in result.detected_types
    assert "MIIEowIBAAKCAQEAn" not in json.dumps(result.to_dict())


def test_detects_email_addresses_as_pii() -> None:
    result = detect_sensitive_data("Contact alice.smith@example.com for details.")
    assert result.detected is True
    assert result.pii_detected is True
    assert result.secret_detected is False
    assert SensitiveDataType.EMAIL.value in result.detected_types


def test_redact_for_log_masks_all_categories_without_mutating() -> None:
    payload = {
        "headers": {"Authorization": "Bearer opaque_secret_token_123456"},
        "api_key": "AKIAIOSFODNN7EXAMPLE",
        "password": "correct-horse-battery",
        "contact": "user@example.com",
        "items": ["normal text", "-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----"],
    }
    original = copy.deepcopy(payload)
    redacted = redact_for_log(payload)

    assert payload == original
    serialized = json.dumps(redacted)
    assert "opaque_secret_token_123456" not in serialized
    assert "AKIAIOSFODNN7EXAMPLE" not in serialized
    assert "correct-horse-battery" not in serialized
    assert "user@example.com" not in serialized
    assert "-----BEGIN PRIVATE KEY-----" not in serialized
    assert "[REDACTED:TOKEN]" in serialized
    assert "[REDACTED:API_KEY]" in serialized
    assert "[REDACTED:PASSWORD]" in serialized
    assert "[REDACTED:EMAIL]" in serialized
    assert "[REDACTED:PRIVATE_KEY]" in serialized


def test_clean_payload_and_none_handling() -> None:
    assert detect_sensitive_data(None).detected is False
    clean = detect_sensitive_data({"summary": "Quarterly revenue grew by 12 percent."})
    assert clean.detected is False
    assert clean.findings == []


def test_invalid_payload_type_raises_type_error() -> None:
    with pytest.raises(TypeError):
        detect_sensitive_data(object())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        redact_for_log(object())
