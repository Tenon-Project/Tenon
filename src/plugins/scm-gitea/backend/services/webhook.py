from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from .external_url import require_public_url_scheme


ALLOWED_REPOSITORY_EVENTS = frozenset({"push", "create", "delete", "repository"})
_DELIVERY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HEX_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_GIT_COMMIT = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_WEBHOOK_PATH = "/api/plugins/scm-gitea/webhooks/repository"
_SECRET_REF_PREFIX = "plugin-secret://scm-gitea/"


class WebhookVerificationError(ValueError):
    pass


@dataclass(frozen=True)
class VerifiedRepositoryWebhook:
    delivery_id: str
    event: str
    event_type: str
    repository_id: int
    payload_sha256: str
    payload: dict


class RepositoryWebhookService:
    """Provision repository-scoped Gitea hooks without persisting plaintext secrets."""

    def __init__(
        self,
        *,
        client,
        store,
        store_secret,
        delete_secret,
        callback_url: str,
        secret_factory=None,
    ):
        self._client = client
        self._store = store
        self._store_secret = store_secret
        self._delete_secret = delete_secret
        self._callback_url = _callback_url(callback_url)
        self._secret_factory = secret_factory or (lambda: secrets.token_urlsafe(48))

    def ensure_webhook(self, binding: Mapping[str, object]) -> dict:
        current = dict(binding or {})
        if current.get("webhook_id") and current.get("webhook_secret_ref"):
            return current
        repository_id = _positive_int(current.get("gitea_repository_id"), "repository id")
        organization = _repository_segment(current.get("organization_name"), "organization")
        repository = _repository_segment(current.get("repository_name"), "repository")
        namespace = "repository-webhooks"
        key = f"repo-{repository_id}"
        secret = str(self._secret_factory() or "")
        if len(secret) < 32:
            raise ValueError("webhook secret is too short")
        reference = self._store_secret(
            namespace,
            key,
            secret,
            metadata={"gitea_repository_id": repository_id},
        )
        secret_ref = str(
            (
                reference.get("secret_ref")
                if isinstance(reference, Mapping)
                else reference.secret_ref
            )
            or ""
        )
        expected_ref = f"{_SECRET_REF_PREFIX}{namespace}/{key}"
        if secret_ref != expected_ref:
            self._delete_secret(namespace, key)
            raise ValueError("webhook secret reference is invalid")

        hook_id = None
        try:
            remote = self._client.request(
                "POST",
                f"/repos/{organization}/{repository}/hooks",
                json={
                    "type": "gitea",
                    "config": {
                        "url": self._callback_url,
                        "content_type": "json",
                        "secret": secret,
                    },
                    "events": ["push", "create", "delete", "repository"],
                    "branch_filter": "*",
                    "active": True,
                    "name": "Tenon SCM metadata sync",
                },
            )
            hook_id = _positive_int(
                remote.get("id") if isinstance(remote, dict) else None,
                "Gitea webhook response id",
            )
            if remote.get("type") != "gitea" or remote.get("active") is not True:
                raise ValueError("Gitea webhook response does not match request")
            current["webhook_id"] = hook_id
            current["webhook_secret_ref"] = secret_ref
            return self._store.save_repository_binding(current)
        except Exception:
            if hook_id is not None:
                try:
                    self._client.request(
                        "DELETE",
                        f"/repos/{organization}/{repository}/hooks/{hook_id}",
                    )
                except Exception:
                    pass
            self._delete_secret(namespace, key)
            raise


class RepositoryWebhookReceiver:
    """Resolve the repository mapping first, then verify and apply one delivery."""

    def __init__(self, *, store, resolve_secret, max_body_bytes: int = 1024 * 1024):
        self._store = store
        self._resolve_secret = resolve_secret
        self._max_body_bytes = max(1, int(max_body_bytes))

    def verify(self, *, headers: Mapping[str, object], body: bytes) -> VerifiedRepositoryWebhook:
        repository_id = _extract_repository_id(body, self._max_body_bytes)
        binding = self._store.get_repository_binding_by_gitea_id(repository_id)
        if not binding or str(binding.get("state") or "") != "active":
            raise LookupError("repository binding is unavailable")
        namespace, key = _parse_secret_ref(binding.get("webhook_secret_ref"))
        resolved = self._resolve_secret(namespace, key)
        secret = str(resolved.value or "")
        verified = verify_repository_webhook(
            headers=headers,
            body=body,
            secret=secret,
            max_body_bytes=self._max_body_bytes,
        )
        if verified.repository_id != repository_id:
            raise WebhookVerificationError("repository id changed during verification")
        return verified

    def apply(self, verified: VerifiedRepositoryWebhook) -> dict:
        if not isinstance(verified, VerifiedRepositoryWebhook):
            raise WebhookVerificationError("verified webhook is invalid")
        applied = self._store.apply_webhook_delivery(verified)
        return {"accepted": True, "duplicate": not bool(applied["created"])}

    def receive(self, *, headers: Mapping[str, object], body: bytes) -> dict:
        return self.apply(self.verify(headers=headers, body=body))


def verify_repository_webhook(
    *,
    headers: Mapping[str, object],
    body: bytes,
    secret: bytes | str,
    max_body_bytes: int = 1024 * 1024,
) -> VerifiedRepositoryWebhook:
    if not isinstance(body, bytes):
        raise WebhookVerificationError("body must be raw bytes")
    if len(body) > max(1, int(max_body_bytes)):
        raise WebhookVerificationError("webhook body is too large")
    normalized_headers = {str(key).lower(): str(value).strip() for key, value in headers.items()}
    delivery_id = normalized_headers.get("x-gitea-delivery", "")
    event = normalized_headers.get("x-gitea-event", "").lower()
    event_type = normalized_headers.get("x-gitea-event-type", "").lower()
    signature = normalized_headers.get("x-gitea-signature", "")
    if not _DELIVERY_ID.fullmatch(delivery_id):
        raise WebhookVerificationError("delivery id is invalid")
    if event not in ALLOWED_REPOSITORY_EVENTS:
        raise WebhookVerificationError("event is not allowed")
    if not event_type:
        raise WebhookVerificationError("event type is missing")
    if not _HEX_SHA256.fullmatch(signature):
        raise WebhookVerificationError("signature is invalid")

    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    if not isinstance(secret_bytes, bytes) or not secret_bytes:
        raise WebhookVerificationError("webhook secret is unavailable")
    expected = hmac.new(secret_bytes, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.lower()):
        raise WebhookVerificationError("signature mismatch")

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebhookVerificationError("payload is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise WebhookVerificationError("payload must be an object")
    repository = payload.get("repository")
    if not isinstance(repository, dict):
        raise WebhookVerificationError("repository is missing")
    repository_id = repository.get("id")
    if isinstance(repository_id, bool):
        raise WebhookVerificationError("repository id is invalid")
    try:
        repository_id = int(repository_id)
    except (TypeError, ValueError) as exc:
        raise WebhookVerificationError("repository id is invalid") from exc
    if repository_id <= 0:
        raise WebhookVerificationError("repository id is invalid")
    if event == "push":
        after = str(payload.get("after") or "")
        if not _GIT_COMMIT.fullmatch(after):
            raise WebhookVerificationError("push commit is invalid")

    return VerifiedRepositoryWebhook(
        delivery_id=delivery_id,
        event=event,
        event_type=event_type,
        repository_id=repository_id,
        payload_sha256=hashlib.sha256(body).hexdigest(),
        payload=payload,
    )


def _extract_repository_id(body: bytes, max_body_bytes: int) -> int:
    if not isinstance(body, bytes):
        raise WebhookVerificationError("body must be raw bytes")
    if len(body) > max_body_bytes:
        raise WebhookVerificationError("webhook body is too large")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebhookVerificationError("payload is not valid JSON") from exc
    repository = payload.get("repository") if isinstance(payload, dict) else None
    if not isinstance(repository, dict):
        raise WebhookVerificationError("repository is missing")
    return _positive_int(repository.get("id"), "repository id")


def _parse_secret_ref(value: object) -> tuple[str, str]:
    text = str(value or "")
    if not text.startswith(_SECRET_REF_PREFIX):
        raise WebhookVerificationError("webhook secret reference is invalid")
    parts = text[len(_SECRET_REF_PREFIX):].split("/")
    if len(parts) != 2 or any(not part or part in {".", ".."} for part in parts):
        raise WebhookVerificationError("webhook secret reference is invalid")
    return parts[0], parts[1]


def _positive_int(value: object, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{field} is invalid")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} is invalid") from exc
    if parsed <= 0:
        raise ValueError(f"{field} is invalid")
    return parsed


def _repository_segment(value: object, field: str) -> str:
    text = str(value or "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", text) or ".." in text:
        raise ValueError(f"{field} is invalid")
    return text


def _callback_url(value: object) -> str:
    text = str(value or "")
    parsed = urlsplit(text)
    if (
        not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path != _WEBHOOK_PATH
        or len(text) > 500
    ):
        raise ValueError("webhook callback URL must be the scm-gitea repository route")
    require_public_url_scheme(parsed, field="webhook callback URL")
    return text


__all__ = [
    "ALLOWED_REPOSITORY_EVENTS",
    "RepositoryWebhookReceiver",
    "RepositoryWebhookService",
    "VerifiedRepositoryWebhook",
    "WebhookVerificationError",
    "verify_repository_webhook",
]
