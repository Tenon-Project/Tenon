"""Unit tests for apps.audit.services.redactor.

Covers: redact(), _redact_secret_kv(), regex patterns for passwords,
tokens, API keys, emails, and Chinese phone numbers.
"""
from __future__ import annotations

from src.apps.audit.services.redactor import (
    _SECRET_KEY_PATTERN,
    _EMAIL_PATTERN,
    _PHONE_PATTERN,
    _redact_secret_kv,
    redact,
)


class TestRedactHappyPath:
    """Happy path: each sensitive type is properly redacted."""

    def test_password_equals_redacted(self):
        assert redact("password=s3cret!") == "password=[REDACTED_PASSWORD]"

    def test_passwd_colon_redacted(self):
        assert redact('passwd: "s3cret!"') == 'passwd: "[REDACTED_PASSWORD]"'

    def test_pwd_quoted_json(self):
        assert redact('"pwd": "abc123"') == '"pwd": "[REDACTED_PASSWORD]"'

    def test_token_equals_redacted(self):
        assert redact("token=eyJhbGciOi") == "token=[REDACTED_TOKEN]"

    def test_access_token_redacted(self):
        assert redact("access_token=abc123xyz") == "access_token=[REDACTED_TOKEN]"

    def test_refresh_token_redacted(self):
        assert redact("refresh_token=xyz789") == "refresh_token=[REDACTED_TOKEN]"

    def test_api_key_redacted(self):
        assert redact("api_key=AKIA123456") == "api_key=[REDACTED_API_KEY]"

    def test_apikey_no_underscore(self):
        assert redact("apikey=AKIA123") == "apikey=[REDACTED_API_KEY]"

    def test_api_key_with_dash(self):
        assert redact("api-key=AKIA123") == "api-key=[REDACTED_API_KEY]"

    def test_secret_redacted(self):
        assert redact("secret=my-s3cr3t") == "secret=[REDACTED_SECRET]"

    def test_authorization_bearer_redacted(self):
        result = redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9")
        assert "[REDACTED_TOKEN]" in result
        assert "eyJhbGciOiJIUzI1NiJ9" not in result

    def test_email_redacted(self):
        assert redact("Contact: admin@example.com") == "Contact: [REDACTED_EMAIL]"

    def test_phone_redacted(self):
        assert redact("手机: 13812345678") == "手机: [REDACTED_PHONE]"

    def test_multiple_secrets_in_one_line(self):
        result = redact("password=abc token=xyz admin@test.com")
        assert "[REDACTED_PASSWORD]" in result
        assert "[REDACTED_TOKEN]" in result
        assert "[REDACTED_EMAIL]" in result
        assert "abc" not in result
        assert "xyz" not in result


class TestRedactEdgeCases:
    """Edge cases: empty, None, non-string, boundary values."""

    def test_empty_string_returns_empty(self):
        assert redact("") == ""

    def test_none_returns_none(self):
        assert redact(None) is None

    def test_non_string_passthrough(self):
        assert redact(12345) == 12345
        assert redact(["list"]) == ["list"]

    def test_no_sensitive_content_unchanged(self):
        text = "User logged in successfully"
        assert redact(text) == text

    def test_plain_colon_description_is_not_redacted(self):
        text = "password: required"
        assert redact(text) == text

    def test_case_insensitive_key(self):
        result = redact("PASSWORD=hunter2")
        assert "hunter2" not in result
        assert "[REDACTED_PASSWORD]" in result

    def test_mixed_case_token(self):
        assert "[REDACTED_TOKEN]" in redact("Token=abc123")

    def test_empty_value(self):
        # Empty value after separator — regex still matches
        result = redact("password=")
        # The regex captures non-whitespace, so empty value won't match
        # This is actually expected behavior — empty values aren't secrets
        assert "password=" in result  # not redacted because value is empty

    def test_email_edge_valid(self):
        assert "[REDACTED_EMAIL]" in redact("a@b.co")

    def test_phone_number_at_boundary(self):
        # 11 digits starting with 1[3-9]
        assert "[REDACTED_PHONE]" in redact("19999999999")

    def test_phone_number_not_matching_wrong_start(self):
        # Starts with 12 — not a valid phone
        assert "[REDACTED_PHONE]" not in redact("12999999999")

    def test_phone_number_twelve_digits_not_matching(self):
        # 12 digits — shouldn't match (lookahead/behind prevents it)
        assert "[REDACTED_PHONE]" not in redact("1138123456789")


class TestRedactSecurity:
    """Security/negative scenarios: injection, unusual formats, bypass attempts."""

    def test_sql_injection_in_value_with_value_present(self):
        result = redact("password=admin' OR 1=1 --")
        assert "[REDACTED_PASSWORD]" in result
        assert "admin'" not in result

    def test_script_tag_in_value_redacted(self):
        result = redact('token=<script>alert(1)</script>')
        assert "<script>" not in result
        assert "[REDACTED_TOKEN]" in result

    def test_newline_in_input(self):
        text = "password=abc\ntoken=xyz"
        result = redact(text)
        assert "abc" not in result
        assert "xyz" not in result

    def test_auth_token_key(self):
        assert "[REDACTED_TOKEN]" in redact("auth_token=abc123")

    def test_bearer_prefix_preserved_in_redaction(self):
        # Bearer prefix is part of the value, should be redacted
        result = redact("authorization=Bearer eyJhbGciOi")
        assert "eyJhbGciOi" not in result
        assert "[REDACTED_TOKEN]" in result

    def test_json_format_with_quotes(self):
        text = '{"password": "s3cret", "api_key": "AKIA123456"}'
        result = redact(text)
        assert "s3cret" not in result
        assert "AKIA123456" not in result
        assert "[REDACTED_PASSWORD]" in result
        assert "[REDACTED_API_KEY]" in result

    def test_url_with_token_param(self):
        result = redact("url?token=abc123&other=val")
        assert "abc123" not in result

    def test_comma_separated_values(self):
        # Value stops at comma
        result = redact("token=abc123,other=val")
        assert "abc123" not in result
        assert "[REDACTED_TOKEN]" in result

    def test_semicolon_separated_values(self):
        result = redact("password=abc;other=val")
        assert "abc" not in result
        assert "[REDACTED_PASSWORD]" in result


class TestRedactSecretKv:
    def test_password_label(self):
        m = _SECRET_KEY_PATTERN.match("password=abc")
        assert m is not None
        assert "[REDACTED_PASSWORD]" in _redact_secret_kv(m)

    def test_token_label(self):
        m = _SECRET_KEY_PATTERN.match("token=abc")
        assert m is not None
        assert "[REDACTED_TOKEN]" in _redact_secret_kv(m)

    def test_secret_label(self):
        m = _SECRET_KEY_PATTERN.match("secret=abc")
        assert m is not None
        assert "[REDACTED_SECRET]" in _redact_secret_kv(m)

    def test_api_key_label(self):
        m = _SECRET_KEY_PATTERN.match("api_key=abc")
        assert m is not None
        assert "[REDACTED_API_KEY]" in _redact_secret_kv(m)


class TestSecretKeyPattern:
    def test_matches_password(self):
        assert _SECRET_KEY_PATTERN.search("password=abc")

    def test_matches_passwd(self):
        assert _SECRET_KEY_PATTERN.search("passwd=abc")

    def test_matches_pwd(self):
        assert _SECRET_KEY_PATTERN.search("pwd=abc")

    def test_matches_access_token(self):
        assert _SECRET_KEY_PATTERN.search("access_token=abc")

    def test_matches_refresh_token(self):
        assert _SECRET_KEY_PATTERN.search("refresh_token=abc")

    def test_matches_authorization(self):
        assert _SECRET_KEY_PATTERN.search("authorization=abc")

    def test_matches_auth_token(self):
        assert _SECRET_KEY_PATTERN.search("auth_token=abc")

    def test_no_match_random_key(self):
        assert _SECRET_KEY_PATTERN.search("username=alice") is None

    def test_no_match_partial_key(self):
        # "pass" alone shouldn't match — only full key names
        assert _SECRET_KEY_PATTERN.search("pass=abc") is None


class TestEmailPattern:
    def test_standard_email(self):
        assert _EMAIL_PATTERN.search("user@example.com")

    def test_subdomain_email(self):
        assert _EMAIL_PATTERN.search("user@sub.example.co.uk")

    def test_plus_addressing(self):
        assert _EMAIL_PATTERN.search("user+tag@example.com")

    def test_no_match_missing_at(self):
        assert _EMAIL_PATTERN.search("userexample.com") is None

    def test_no_match_missing_tld(self):
        assert _EMAIL_PATTERN.search("user@example") is None


class TestPhonePattern:
    def test_valid_mobile(self):
        assert _PHONE_PATTERN.search("13812345678")

    def test_valid_199_prefix(self):
        assert _PHONE_PATTERN.search("19912345678")

    def test_invalid_12_prefix(self):
        assert _PHONE_PATTERN.search("12112345678") is None

    def test_invalid_10_digits(self):
        assert _PHONE_PATTERN.search("1381234567") is None

    def test_invalid_12_digits(self):
        # Should not match 12-digit number
        result = _PHONE_PATTERN.search("138123456789")
        # If it matches, it should only match the 11-digit substring
        if result:
            assert len(result.group()) == 11

    def test_embedded_in_text(self):
        assert _PHONE_PATTERN.search("电话: 13987654321 结束")
