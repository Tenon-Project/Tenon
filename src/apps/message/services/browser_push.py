"""用户主动订阅的端到端加密浏览器推送，消息预览由每个订阅独立授权。"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import socket
import time
from urllib.parse import urlsplit

import jwt
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from django.utils.html import strip_tags

from src.apps.core.crypto.symmetric import SymmetricCipher
from src.apps.message.models import BrowserPushSubscription, UserMessage
from src.apps.user_manager.models import User

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
MAX_SUBSCRIPTIONS = 10
PUSH_TTL = 300
_TUN_FAKE_IP_RANGE = ipaddress.ip_network("198.18.0.0/15")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HOST_RE = re.compile(r"^[a-z0-9.-]+$")


def _b64(data: bytes) -> str:
    """将字节序列编码为无填充的 URL 安全 Base64 字符串。

    Args:
        data: 原始字节序列。

    Returns:
        无填充的 URL 安全 Base64 ASCII 字符串。
    """
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode_key(value: str, length: int) -> bytes:
    """解码并严格校验规范的无填充 Base64url 密钥。

    Args:
        value: 编码后的密钥字符串。
        length: 期望的解码后字节长度。

    Returns:
        解码后的原始密钥字节。

    Raises:
        ValueError: 编码非法或解码长度不匹配时抛出。
    """
    if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value):
        raise ValueError("Invalid push encryption key")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error):
        raise ValueError("Invalid push encryption key") from None
    if len(decoded) != length or _b64(decoded) != value:
        raise ValueError("Invalid push encryption key")
    return decoded


def _private_key():
    """从安装级 ``SECRET_KEY`` 派生 VAPID P-256 私钥。

    Returns:
        派生的 SECP256R1 私钥对象。
    """
    # 使用独立域 HMAC 从安装级持久密钥派生 P-256 识别密钥，不复用 JWT 签名密钥。
    # Django SECRET_KEY 轮换时旧订阅会被标记为过期，浏览器可主动重新订阅。
    digest = hmac.digest(settings.SECRET_KEY.encode(), b"Tenon/WebPush/VAPID/P256/v1", "sha256")
    scalar = int.from_bytes(digest, "big") % (P256_ORDER - 1) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def public_key() -> str:
    """返回 Base64url 编码的未压缩 VAPID 公钥。

    Returns:
        无填充的 Base64url 公钥字符串。
    """
    return _b64(_private_key().public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
    ))


def endpoint_hash(endpoint: str) -> str:
    """计算推送服务端点 URL 的 SHA-256 十六进制摘要。

    Args:
        endpoint: 推送订阅端点 URL。

    Returns:
        64 位小写 SHA-256 十六进制摘要字符串。
    """
    return hashlib.sha256(endpoint.encode("utf-8")).hexdigest()


def validate_endpoint(endpoint: str) -> str:
    """只接受浏览器已知官方 Push Service 的 HTTPS 地址。

    禁止私网地址、代理重定向、URL 内嵌凭据及任意域名。

    Args:
        endpoint: 候选推送服务端点 URL。

    Returns:
        校验通过的端点 URL 字符串。

    Raises:
        ValueError: 端点格式非法或推送服务主机不受支持时抛出。
    """
    if not isinstance(endpoint, str) or not 1 <= len(endpoint) <= 2048:
        raise ValueError("Invalid push endpoint")
    if any(c.isspace() or ord(c) < 32 or ord(c) >= 127 or c == "\\" for c in endpoint):
        raise ValueError("Invalid push endpoint")
    try:
        parsed = urlsplit(endpoint)
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid push endpoint") from None
    if (parsed.scheme != "https" or parsed.username is not None or parsed.password is not None
            or port not in (None, 443) or parsed.fragment or not parsed.path.startswith("/")
            or parsed.path == "/" or not _HOST_RE.fullmatch(host)
            or parsed.netloc not in (host, f"{host}:443")):
        raise ValueError("Invalid push endpoint")
    known = host in {"fcm.googleapis.com", "updates.push.services.mozilla.com", "web.push.apple.com"}
    known = known or host.endswith(".push.apple.com") or host.endswith(".notify.windows.com")
    if not known:
        raise ValueError("Unsupported push service")
    return endpoint


def validate_subscription(endpoint: str, p256dh: str, auth: str) -> None:
    """校验浏览器推送订阅端点及客户端加密密钥。

    Args:
        endpoint: 推送服务端点 URL。
        p256dh: Base64url 编码的未压缩 P-256 公钥（65 字节）。
        auth: Base64url 编码的认证密钥（16 字节）。

    Raises:
        ValueError: 端点、公钥或认证密钥无效时抛出。
    """
    validate_endpoint(endpoint)
    point = _decode_key(p256dh, 65)
    if point[0] != 4:
        raise ValueError("Invalid push encryption key")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    except ValueError:
        raise ValueError("Invalid push encryption key") from None
    _decode_key(auth, 16)


def _credential_cipher():
    """返回绑定到浏览器推送订阅域的对称加密器。

    Returns:
        已配置的 ``SymmetricCipher`` 实例。
    """
    return SymmetricCipher(settings.SECRET_KEY, domain="browser_push_subscription")


def _credential_aad(user_id: int, digest: str, application_key: str) -> bytes:
    """构造将加密凭据绑定至所属用户的附加认证数据（AAD）。

    Args:
        user_id: 所属用户 ID。
        digest: 端点 SHA-256 摘要。
        application_key: 当前生效的 VAPID 公钥字符串。

    Returns:
        ASCII 编码的 AAD 字节串。
    """
    return f"{user_id}:{digest}:{application_key}".encode("ascii")


def _encrypt_credentials(user_id: int, digest: str, application_key: str,
                         endpoint: str, p256dh: str, auth: str) -> str:
    """使用绑定归属关系的 AAD 加密推送端点与客户端密钥。

    Args:
        user_id: 所属用户 ID。
        digest: 端点 SHA-256 摘要。
        application_key: 当前生效的 VAPID 公钥字符串。
        endpoint: 推送服务端点 URL。
        p256dh: 客户端 P-256 公钥。
        auth: 客户端认证密钥。

    Returns:
        可安全落库的密文字符串。
    """
    raw = json.dumps({"endpoint": endpoint, "p256dh": p256dh, "auth": auth}, separators=(",", ":"))
    return _credential_cipher().encrypt(raw, aad=_credential_aad(user_id, digest, application_key))


def _decrypt_credentials(subscription: BrowserPushSubscription) -> dict[str, str]:
    """解密并校验已存储的浏览器推送订阅凭据。

    Args:
        subscription: 已持久化的 ``BrowserPushSubscription`` 记录。

    Returns:
        包含 ``endpoint``、``p256dh`` 与 ``auth`` 的字典。

    Raises:
        ValueError: 解密校验或端点摘要比对失败时抛出。
    """
    raw = _credential_cipher().decrypt(
        subscription.credentials_ciphertext,
        aad=_credential_aad(subscription.user_id, subscription.endpoint_hash, subscription.application_key),
    )
    data = json.loads(raw)
    validate_subscription(data["endpoint"], data["p256dh"], data["auth"])
    if not hmac.compare_digest(endpoint_hash(data["endpoint"]), subscription.endpoint_hash):
        raise ValueError("Invalid push subscription")
    return data


def configuration(user_id: int) -> dict:
    """返回指定用户当前有效的 VAPID 公钥与订阅哈希列表。

    Args:
        user_id: 用户标识。

    Returns:
        包含 ``publicKey``、``subscriptionHashes`` 与 ``previewSubscriptionHashes`` 的字典。
    """
    key = public_key()
    subscriptions = list(BrowserPushSubscription.objects.filter(
        user_id=user_id, application_key=key,
    ).values_list("endpoint_hash", "show_preview"))
    return {"publicKey": key, "subscriptionHashes": [digest for digest, _ in subscriptions],
            "previewSubscriptionHashes": [digest for digest, show in subscriptions if show]}


def subscribe(*, user_id: int, endpoint: str, p256dh: str, auth: str, application_key: str,
              show_preview: bool | None = None) -> str:
    """为指定用户创建或更新浏览器推送订阅。

    Args:
        user_id: 订阅用户 ID。
        endpoint: 官方推送服务 HTTPS 端点 URL。
        p256dh: 客户端 P-256 公钥。
        auth: 客户端认证密钥。
        application_key: 客户端预期的 VAPID 公钥。
        show_preview: 可选的按订阅预览开关。

    Returns:
        订阅端点的 SHA-256 十六进制摘要。

    Raises:
        ValueError: 校验失败、公钥变更、用户禁用、归属冲突或超出订阅数量上限时抛出。
    """
    validate_subscription(endpoint, p256dh, auth)
    if show_preview is not None and type(show_preview) is not bool:
        raise ValueError("Invalid push preview preference")
    if (not isinstance(application_key, str) or not _TOKEN_RE.fullmatch(application_key)
            or not hmac.compare_digest(application_key, public_key())):
        raise ValueError("Push public key changed")
    digest = endpoint_hash(endpoint)
    # 按用户串行控制订阅数量；同一端点只能属于一个账户，不允许劫持已有绑定。
    with transaction.atomic():
        if not User.objects.select_for_update().filter(pk=user_id, disable=False).exists():
            raise ValueError("Push subscription unavailable")
        ciphertext = _encrypt_credentials(user_id, digest, application_key, endpoint, p256dh, auth)
        existing = BrowserPushSubscription.objects.filter(endpoint_hash=digest).first()
        if existing is not None:
            if existing.user_id != user_id:
                raise ValueError("Push subscription unavailable")
            try:
                unchanged = (existing.application_key == application_key and
                             _decrypt_credentials(existing) == {"endpoint": endpoint, "p256dh": p256dh, "auth": auth})
            except (ValueError, KeyError, TypeError):
                unchanged = False
            updates = {}
            if not unchanged:
                updates.update(credentials_ciphertext=ciphertext, application_key=application_key, created_at=timezone.now())
            if show_preview is not None:
                updates["show_preview"] = show_preview
            if updates:
                BrowserPushSubscription.objects.filter(pk=existing.pk, user_id=user_id).update(**updates)
            return digest
        subscriptions = BrowserPushSubscription.objects.filter(user_id=user_id)
        subscriptions.exclude(application_key=application_key).delete()
        if subscriptions.count() >= MAX_SUBSCRIPTIONS:
            raise ValueError("Push subscription limit reached")
        # 端点唯一约束同时防止不同账户并发创建同一端点。
        created, _ = BrowserPushSubscription.objects.get_or_create(
            endpoint_hash=digest,
            defaults={"user_id": user_id, "credentials_ciphertext": ciphertext,
                      "application_key": application_key, "show_preview": show_preview is True},
        )
        if created.user_id != user_id:
            raise ValueError("Push subscription unavailable")
    return digest


def set_preview(*, user_id: int, digest: str, show: bool) -> bool:
    """更新指定用户单个订阅的内容预览授权开关。

    Args:
        user_id: 所属用户 ID。
        digest: 端点 SHA-256 摘要选择器。
        show: 是否在端到端加密推送载荷中包含消息预览。

    Returns:
        命中并更新有效订阅时返回 ``True``，否则返回 ``False``。

    Raises:
        ValueError: ``show`` 不是布尔值时抛出。
    """
    if type(show) is not bool:
        raise ValueError("Invalid push preview preference")
    # 浏览器传入的哈希仅作订阅选择器，不作为授权凭据。
    return BrowserPushSubscription.objects.filter(
        user_id=user_id, endpoint_hash=digest, application_key=public_key(), user__disable=False,
    ).update(show_preview=show) == 1


def unsubscribe(*, user_id: int, digest: str | None = None) -> None:
    """删除指定用户的单个或全部浏览器推送订阅。

    Args:
        user_id: 所属用户 ID。
        digest: 可选端点哈希；为 ``None`` 时删除该用户全部订阅。
    """
    subscriptions = BrowserPushSubscription.objects.filter(user_id=user_id)
    if digest is not None:
        subscriptions = subscriptions.filter(endpoint_hash=digest)
    subscriptions.delete()


def subscribed_ids(message_id: int) -> list[int]:
    """返回有资格接收指定消息推送的有效订阅 ID 列表。

    Args:
        message_id: 新建站内信的主键 ID。

    Returns:
        符合条件的 ``BrowserPushSubscription`` 主键列表。
    """
    from src.apps.message.models import Message
    message = Message.objects.filter(pk=message_id).only("create_time").first()
    if message is None:
        return []
    recipients = UserMessage.objects.filter(message_id=message_id).values("user_id")
    return list(BrowserPushSubscription.objects.filter(
        user_id__in=recipients, user__disable=False, application_key=public_key(),
        created_at__lte=message.create_time,
    ).values_list("id", flat=True))


class _PushSession(requests.Session):
    """用于出站 Web Push 请求的加固 HTTP 会话。"""

    def __init__(self):
        """初始化会话，禁用环境变量隐式注入的代理或认证配置。"""
        super().__init__()
        # 不使用环境变量隐式注入的代理或认证配置。
        self.trust_env = False

    def post(self, url, **kwargs):
        """校验目标解析为公网地址后发起禁止重定向的 TLS 校验 POST 请求。

        Args:
            url: 官方推送服务端点 URL。
            **kwargs: 透传给 ``requests.Session.post`` 的附加关键字参数。

        Returns:
            HTTP ``requests.Response`` 响应对象。

        Raises:
            ValueError: 端点非法或解析到非公网地址时抛出。
        """
        validate_endpoint(url)
        host = urlsplit(url).hostname
        # 官方域名也必须解析为公开地址；TLS 始终按原主机名校验，禁止重定向。
        addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        # 仅在运营方显式确认可信 TUN 使用保留的 fake-IP 网段时启用。不会接受 RFC1918、
        # 回环、链路本地等私有地址；目的域名和 TLS 原主机名校验仍然必需。
        trusted_tun = os.environ.get("TENON_WEB_PUSH_TRUSTED_TUN_FAKE_IP", "") == "1"
        def allowed_address(value: str) -> bool:
            """检查解析出的 IP 地址是否允许用于推送投递。

            Args:
                value: IP 地址字符串。

            Returns:
                属于全局公网地址或显式放行的 fake-IP 网段时返回 ``True``。
            """
            address = ipaddress.ip_address(value)
            return address.is_global or (trusted_tun and address in _TUN_FAKE_IP_RANGE)
        if not addresses or any(not allowed_address(row[4][0]) for row in addresses):
            raise ValueError("Push service resolved to non-public address")
        kwargs["allow_redirects"] = False
        kwargs["verify"] = True
        return super().post(url, **kwargs)


def _preview_text(value: str, limit: int) -> str:
    """将原始标记与实体转换为经清洗且限长的纯文本预览。

    Args:
        value: 原始标题或正文文本。
        limit: 返回预览文本的最大字符长度。

    Returns:
        清洗后的纯文本预览字符串。
    """
    # 将 HTML 标签与实体转为纯文本，折叠空白并剔除控制字符和双向覆盖字符，并在加密前限制长度。
    value = strip_tags(html.unescape(str(value or "")[:12000]))
    value = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "", value)
    value = " ".join(value.split())
    return value if len(value) <= limit else value[:limit - 1].rstrip() + "…"


def push_payload(subscription: BrowserPushSubscription, message_id: int) -> str:
    """构建即将加密发送给浏览器推送订阅的 JSON 载荷。

    Args:
        subscription: 目标 ``BrowserPushSubscription`` 记录。
        message_id: 未读站内信的消息 ID。

    Returns:
        紧凑格式 JSON 载荷字符串（version 1 仅提醒，version 2 含预览）。
    """
    payload = {"version": 1, "messageId": str(message_id)}
    # 在投递阶段而非扇出阶段复核单浏览器预览授权与收件人状态；
    # 历史订阅与旧版客户端在未显式授权前保持仅发送通用提醒。
    if subscription.show_preview:
        row = UserMessage.objects.filter(
            user_id=subscription.user_id, message_id=message_id, read=False,
            user__disable=False,
        ).values("message__title", "message__content").first()
        if row:
            title = _preview_text(row["message__title"], 100)
            body = _preview_text(row["message__content"], 360)
            if title or body:
                payload.update(version=2, title=title, body=body)
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def push_to_subscription(subscription: BrowserPushSubscription, message_id: int) -> int:
    """发送端到端加密的 Web Push 通知并返回服务端状态码。

    内容预览仅通过该订阅的 Web Push 端到端加密通道传输。

    Args:
        subscription: 目标 ``BrowserPushSubscription`` 记录。
        message_id: 待推送消息的 ID。

    Returns:
        推送服务返回的 HTTP 状态码。
    """
    from pywebpush import WebPusher

    credentials = _decrypt_credentials(subscription)
    endpoint = urlsplit(credentials["endpoint"])
    claims = {"aud": f"{endpoint.scheme}://{endpoint.hostname}", "exp": int(time.time()) + 3600}
    # RFC 8292 的可选联系 URI 由部署管理员配置，不外发真实用户邮箱。
    contact = os.environ.get("TENON_WEB_PUSH_CONTACT", "").strip()
    if contact.startswith(("mailto:", "https://")) and len(contact) <= 250:
        claims["sub"] = contact
    token = jwt.encode(claims, _private_key(), algorithm="ES256")
    # WebPusher 使用订阅浏览器的 P-256 公钥与认证密钥加密载荷，推送服务商仅可见密文。
    payload = push_payload(subscription, message_id)
    with _PushSession() as session:
        response = WebPusher(
            {"endpoint": credentials["endpoint"], "keys": {"p256dh": credentials["p256dh"], "auth": credentials["auth"]}},
            requests_session=session,
        ).send(data=payload, headers={"Authorization": f"vapid t={token}, k={public_key()}",
                                      "Urgency": "normal"}, ttl=PUSH_TTL, timeout=5)
        return int(response.status_code)
