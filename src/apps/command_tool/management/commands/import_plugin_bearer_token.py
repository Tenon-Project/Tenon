"""将基于文件的 Bearer 令牌导入插件持有的 SecretRef。"""

from __future__ import annotations

import base64
import binascii
import hmac
import re

from django.core.management.base import BaseCommand, CommandError

from .import_plugin_s3_credentials import _read_secret_file


_AUTHENTICATED_HTTP_PERMISSION = "plugin.authenticated_http.request"
_SECRET_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_HEX_TOKEN_RE = re.compile(r"^[0-9A-Fa-f]+$")
_URLSAFE_BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_MIN_TOKEN_BYTES = 16


def _validate_secret_name(value: str, *, label: str, max_length: int) -> str:
    """校验密钥命名空间或键名的允许字符与长度上限。

    Args:
        value: 原始命名空间或键名字符串。
        label: 用于错误提示的字段标签。
        max_length: 允许的最大字符长度。

    Returns:
        校验通过的密钥名称字符串。

    Raises:
        CommandError: 当名称为空、首尾含空白、超长或包含非法字符时抛出。
    """
    if (
        not value
        or value != value.strip()
        or len(value) > max_length
        or not _SECRET_NAME_RE.fullmatch(value)
    ):
        raise CommandError(
            f"{label} must match [A-Za-z0-9_.-] and be at most "
            f"{max_length} characters"
        )
    return value


def _has_minimum_token_material(token: str) -> bool:
    """校验 Bearer 令牌为规范的十六进制或 URL 安全 Base64，且至少包含 128 位。

    Args:
        token: 待校验的 Bearer 令牌字符串。

    Returns:
        若令牌可规范解码为至少 ``_MIN_TOKEN_BYTES`` 字节，则返回 True。
    """
    if len(token) % 2 == 0 and _HEX_TOKEN_RE.fullmatch(token):
        try:
            if len(bytes.fromhex(token)) >= _MIN_TOKEN_BYTES:
                return True
        except ValueError:
            return False

    if not _URLSAFE_BASE64_TOKEN_RE.fullmatch(token):
        return False
    unpadded = token.rstrip("=")
    try:
        decoded = base64.b64decode(
            unpadded + "=" * (-len(unpadded) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError):
        return False
    canonical_padded = base64.urlsafe_b64encode(decoded).decode("ascii")
    canonical_unpadded = canonical_padded.rstrip("=")
    canonical = hmac.compare_digest(token, canonical_unpadded) or hmac.compare_digest(
        token,
        canonical_padded,
    )
    return len(decoded) >= _MIN_TOKEN_BYTES and canonical


class Command(BaseCommand):
    """将文件承载的 Bearer 令牌导入 SecretRef 存储的管理命令。"""

    help = "Import a file-backed Bearer token into a plugin-owned SecretRef"

    def add_arguments(self, parser):
        """注册插件 ID、密钥坐标与令牌文件路径参数。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument("--plugin-id", required=True)
        parser.add_argument("--namespace", required=True)
        parser.add_argument("--key", required=True)
        parser.add_argument("--token-file", required=True)

    def handle(self, *args, **options):
        """校验目标插件与令牌文件后，写入或复用对应的 SecretRef。

        Args:
            *args: 未使用的位置参数。
            **options: 包含插件与令牌文件参数的已解析选项。

        Raises:
            CommandError: 当插件、权限、密钥坐标或令牌内容非法时抛出。
        """
        from src.apps.plugin.core.port_adapters import SecretPortAdapter
        from src.apps.plugin.models import Plugin, PluginSecret
        from src.apps.plugin.ports.secrets import SecretLookupRequest, SecretWriteRequest

        plugin_id = str(options["plugin_id"] or "")
        namespace = _validate_secret_name(
            str(options["namespace"] or ""),
            label="namespace",
            max_length=120,
        )
        key = _validate_secret_name(
            str(options["key"] or ""),
            label="key",
            max_length=160,
        )
        try:
            plugin = Plugin.objects.only("permissions").get(name=plugin_id)
        except Plugin.DoesNotExist as exc:
            raise CommandError("target plugin is not registered") from exc
        if _AUTHENTICATED_HTTP_PERMISSION not in set(plugin.permissions or []):
            raise CommandError(
                "target plugin does not declare authenticated HTTP permission"
            )

        token = _read_secret_file(options["token_file"], label="Bearer token")
        if not _has_minimum_token_material(token):
            raise CommandError(
                "Bearer token must be canonical URL-safe base64 or hex "
                "encoding at least 128 bits"
            )

        metadata = {
            "managed_by": "deployment",
            "purpose": "bearer_token",
        }
        request = SecretWriteRequest(
            plugin_id=plugin_id,
            namespace=namespace,
            key=key,
            value=token,
            metadata=metadata,
        )
        adapter = SecretPortAdapter()
        prepared = adapter.prepare_write(request)
        existing = PluginSecret.objects.filter(
            plugin=plugin,
            namespace=namespace,
            key=key,
            revoked_at__isnull=True,
            claim_token="",
            expires_at__isnull=True,
            key_version=prepared.key_version,
            metadata=metadata,
        ).only("value_fingerprint").first()
        if (
            existing is not None
            and type(existing.value_fingerprint) is str
            and hmac.compare_digest(
                existing.value_fingerprint,
                prepared.value_fingerprint,
            )
        ):
            reference = adapter.describe(SecretLookupRequest(
                plugin_id=plugin_id,
                namespace=namespace,
                key=key,
            ))
        else:
            reference = adapter.store(request, prepared_value=prepared)
        self.stdout.write(reference.secret_ref)
