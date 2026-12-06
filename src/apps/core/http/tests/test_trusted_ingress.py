from __future__ import annotations

from django.test import RequestFactory

from src.apps.core.http.trusted_ingress import (
    TRUSTED_INGRESS_TOKEN_META_KEY,
    TRUSTED_INGRESS_VERIFIED_META_KEY,
    TRUSTED_INGRESS_VERIFIED_VALUE,
)


def test_trusted_ingress_middleware_verifies_and_removes_proxy_secret(monkeypatch, tmp_path):
    from src.middleware.TrustedIngressMiddleware import TrustedIngressMiddleware

    secret_path = tmp_path / "trusted-ingress-secret"
    secret_path.write_text("A" * 48, encoding="ascii")
    monkeypatch.setenv("TRUSTED_INGRESS_SECRET_FILE", str(secret_path))
    captured = {}
    middleware = TrustedIngressMiddleware(lambda request: captured.setdefault("request", request))
    request = RequestFactory().get("/api/", HTTP_X_SM_TRUSTED_INGRESS_TOKEN="A" * 48)

    middleware(request)

    assert captured["request"].META[TRUSTED_INGRESS_VERIFIED_META_KEY] == (
        TRUSTED_INGRESS_VERIFIED_VALUE
    )
    assert TRUSTED_INGRESS_TOKEN_META_KEY not in captured["request"].META


def test_trusted_ingress_middleware_overwrites_client_verified_marker(monkeypatch, tmp_path):
    from src.middleware.TrustedIngressMiddleware import TrustedIngressMiddleware

    secret_path = tmp_path / "trusted-ingress-secret"
    secret_path.write_text("A" * 48, encoding="ascii")
    monkeypatch.setenv("TRUSTED_INGRESS_SECRET_FILE", str(secret_path))
    middleware = TrustedIngressMiddleware(lambda request: request)
    request = RequestFactory().get(
        "/api/",
        HTTP_X_SM_TRUSTED_INGRESS_VERIFIED="1",
        HTTP_X_SM_TRUSTED_INGRESS_TOKEN="forged",
    )

    middleware(request)

    assert request.META[TRUSTED_INGRESS_VERIFIED_META_KEY] == ""


def test_trusted_ingress_secret_accepts_urlsafe_generator_output(tmp_path):
    from src.apps.core.http.trusted_ingress import read_trusted_ingress_secret

    secret_path = tmp_path / "trusted-ingress-secret"
    secret_path.write_text("A" * 30 + "_-", encoding="ascii")

    assert read_trusted_ingress_secret(str(secret_path)).endswith("_-")
