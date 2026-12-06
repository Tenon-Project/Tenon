from __future__ import annotations

import os

from src.apps.core.http.trusted_ingress import (
    TRUSTED_INGRESS_SECRET_FILE_ENVIRONMENT,
    TRUSTED_INGRESS_TOKEN_META_KEY,
    TRUSTED_INGRESS_VERIFIED_META_KEY,
    TRUSTED_INGRESS_VERIFIED_VALUE,
    read_trusted_ingress_secret,
    verify_trusted_ingress_token,
)


class TrustedIngressMiddleware:
    """Verify and then remove the proxy secret before application code runs."""

    def __init__(self, get_response):
        self.get_response = get_response
        secret_file = os.getenv(TRUSTED_INGRESS_SECRET_FILE_ENVIRONMENT, "")
        self._secret = read_trusted_ingress_secret(secret_file) if secret_file else ""

    def __call__(self, request):
        meta = request.META
        token = meta.pop(TRUSTED_INGRESS_TOKEN_META_KEY, "")
        meta[TRUSTED_INGRESS_VERIFIED_META_KEY] = (
            TRUSTED_INGRESS_VERIFIED_VALUE
            if verify_trusted_ingress_token(self._secret, token)
            else ""
        )
        return self.get_response(request)
