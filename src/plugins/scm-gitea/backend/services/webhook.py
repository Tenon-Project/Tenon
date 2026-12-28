"""仓库级 Gitea Webhook 的签发、校验与接收处理。

本模块提供两类能力：一是为仓库签发带密钥的 Gitea Webhook（不落盘明文密钥），
二是接收并校验来自 Gitea 的 Webhook 投递，验证签名后再应用。
"""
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
    """Webhook 校验失败时抛出的异常。"""
    pass


@dataclass(frozen=True)
class VerifiedRepositoryWebhook:
    """已通过签名校验的仓库 Webhook 投递结果。

    Attributes:
        delivery_id: Gitea 分配的投递唯一标识。
        event: 事件名称（如 push、create、delete、repository）。
        event_type: 事件子类型。
        repository_id: 关联的 Gitea 仓库 ID。
        payload_sha256: 原始请求体的 SHA256 十六进制摘要。
        payload: 解析后的 JSON 载荷字典。
    """

    delivery_id: str
    event: str
    event_type: str
    repository_id: int
    payload_sha256: str
    payload: dict


class RepositoryWebhookService:
    """签发仓库级 Gitea Webhook，且不持久化明文密钥。"""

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
        """初始化 Webhook 签发服务。

        Args:
            client: Gitea API 客户端，用于创建和删除原生 Webhook。
            store: 仓库绑定存储，提供绑定保存与查询能力。
            store_secret: 密钥存储回调，接收命名空间与键并返回密钥引用。
            delete_secret: 密钥删除回调，用于失败时清理已存密钥。
            callback_url: Webhook 回调 URL，必须指向 scm-gitea 仓库路由。
            secret_factory: 密钥生成工厂，缺省时使用 URL 安全的随机令牌。
        """
        self._client = client
        self._store = store
        self._store_secret = store_secret
        self._delete_secret = delete_secret
        self._callback_url = _callback_url(callback_url)
        self._secret_factory = secret_factory or (lambda: secrets.token_urlsafe(48))

    def ensure_webhook(self, binding: Mapping[str, object]) -> dict:
        """确保仓库已绑定可用的 Gitea Webhook，必要时新建并落库。

        若绑定已含 webhook_id 与密钥引用则直接返回；否则生成密钥、
        存储引用、创建原生 Webhook，并在失败时回滚已创建的钩子与密钥。

        Args:
            binding: 当前仓库绑定映射，至少需含 gitea_repository_id、
                organization_name 与 repository_name。

        Returns:
            更新后的仓库绑定字典，含 webhook_id 与 webhook_secret_ref。

        Raises:
            ValueError: 密钥过短、密钥引用非法，或 Gitea 响应与请求不符时抛出。
        """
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
    """先解析仓库映射，再校验并应用单次 Webhook 投递。"""

    def __init__(self, *, store, resolve_secret, max_body_bytes: int = 1024 * 1024):
        """初始化 Webhook 接收器。

        Args:
            store: 仓库绑定存储，按 Gitea 仓库 ID 查询绑定。
            resolve_secret: 密钥解析回调，按命名空间与键返回密钥对象。
            max_body_bytes: 允许的最大请求体字节数，至少为 1。
        """
        self._store = store
        self._resolve_secret = resolve_secret
        self._max_body_bytes = max(1, int(max_body_bytes))

    def verify(self, *, headers: Mapping[str, object], body: bytes) -> VerifiedRepositoryWebhook:
        """校验单次 Webhook 投递的签名与仓库归属。

        Args:
            headers: 请求头映射，需含 Gitea 投递、事件与签名头。
            body: 原始请求体字节。

        Returns:
            校验通过的 VerifiedRepositoryWebhook 实例。

        Raises:
            LookupError: 仓库绑定不可用或非活跃时抛出。
            WebhookVerificationError: 签名、仓库 ID 或载荷校验失败时抛出。
        """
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
        """应用一条已校验的 Webhook 投递到仓库绑定存储。

        Args:
            verified: 已通过校验的 Webhook 投递实例。

        Returns:
            包含 accepted 与 duplicate 标记的结果字典。

        Raises:
            WebhookVerificationError: 传入对象不是合法校验结果时抛出。
        """
        if not isinstance(verified, VerifiedRepositoryWebhook):
            raise WebhookVerificationError("verified webhook is invalid")
        applied = self._store.apply_webhook_delivery(verified)
        return {"accepted": True, "duplicate": not bool(applied["created"])}

    def receive(self, *, headers: Mapping[str, object], body: bytes) -> dict:
        """校验并应用单次 Webhook 投递的便捷入口。

        Args:
            headers: 请求头映射。
            body: 原始请求体字节。

        Returns:
            包含 accepted 与 duplicate 标记的结果字典。

        Raises:
            LookupError: 仓库绑定不可用时抛出。
            WebhookVerificationError: 校验失败时抛出。
        """
        return self.apply(self.verify(headers=headers, body=body))


def verify_repository_webhook(
    *,
    headers: Mapping[str, object],
    body: bytes,
    secret: bytes | str,
    max_body_bytes: int = 1024 * 1024,
) -> VerifiedRepositoryWebhook:
    """校验 Gitea 仓库 Webhook 请求的签名与载荷结构。

    Args:
        headers: 请求头映射，需含 x-gitea-delivery、x-gitea-event、
            x-gitea-event-type 与 x-gitea-signature。
        body: 原始请求体字节。
        secret: 用于 HMAC-SHA256 签名的共享密钥，可为字节或字符串。
        max_body_bytes: 允许的最大请求体字节数。

    Returns:
        校验通过的 VerifiedRepositoryWebhook 实例。

    Raises:
        WebhookVerificationError: 请求体、头、签名、JSON 或仓库字段不合法时抛出。
    """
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
    """从原始 Webhook 请求体中解析仓库 ID。

    Args:
        body: 原始请求体字节。
        max_body_bytes: 允许的最大请求体字节数。

    Returns:
        正整数仓库 ID。

    Raises:
        WebhookVerificationError: 请求体非法、过大、缺仓库字段或 ID 无效时抛出。
    """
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
    """解析密钥引用字符串为命名空间与键。

    Args:
        value: 形如 plugin-secret://scm-gitea/<namespace>/<key> 的引用。

    Returns:
        (命名空间, 键) 二元组。

    Raises:
        WebhookVerificationError: 引用前缀不匹配或分段非法时抛出。
    """
    text = str(value or "")
    if not text.startswith(_SECRET_REF_PREFIX):
        raise WebhookVerificationError("webhook secret reference is invalid")
    parts = text[len(_SECRET_REF_PREFIX):].split("/")
    if len(parts) != 2 or any(not part or part in {".", ".."} for part in parts):
        raise WebhookVerificationError("webhook secret reference is invalid")
    return parts[0], parts[1]


def _positive_int(value: object, field: str) -> int:
    """将输入解析为正整数，用于字段校验。

    Args:
        value: 待解析的输入值。
        field: 字段名称，用于错误信息。

    Returns:
        解析得到的正整数。

    Raises:
        ValueError: 值为布尔、无法转为整数或非正数时抛出。
    """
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
    """校验并返回安全的仓库 URL 分段（组织名或仓库名）。

    Args:
        value: 待校验的分段文本。
        field: 字段名称，用于错误信息。

    Returns:
        合法的 URL 分段字符串。

    Raises:
        ValueError: 分段不匹配允许字符集或包含路径穿越片段时抛出。
    """
    text = str(value or "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", text) or ".." in text:
        raise ValueError(f"{field} is invalid")
    return text


def _callback_url(value: object) -> str:
    """校验 Webhook 回调 URL 是否为合法的 scm-gitea 仓库路由。

    Args:
        value: 待校验的回调 URL。

    Returns:
        合法的回调 URL 字符串。

    Raises:
        ValueError: URL 缺主机、含凭据/查询/片段、路径不匹配、过长，
            或协议非公网安全协议时抛出。
    """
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
