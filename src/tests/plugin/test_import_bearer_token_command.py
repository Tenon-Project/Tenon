"""导入插件 Bearer Token 管理命令的幂等性与输入校验测试。"""

from __future__ import annotations

from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import override_settings

from src.apps.plugin.core.port_adapters import SecretPortAdapter
from src.apps.plugin.ports.secrets import SecretLookupRequest


LOCMEM_CACHES = {
    "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}
}
VALID_TOKEN = "0123456789abcdef0123456789abcdef"


def _create_plugin(*, permissions: list[str], name: str = "bearer-fixture"):
    """创建一个带指定权限声明的测试插件行。"""
    from src.apps.plugin.models import Plugin

    return Plugin.objects.create(
        name=name,
        version="1.0.0",
        manifest={},
        directory_name=name,
        permissions=permissions,
        approved_permissions=permissions,
    )


def _run_import(token_path, *, stdout=None, **overrides):
    """执行 Token 导入管理命令，可指定标准输出捕获对象与覆盖选项。"""
    options = {
        "plugin_id": "bearer-fixture",
        "namespace": "service-auth",
        "key": "api-token",
        "token_file": str(token_path),
        "stdout": stdout,
    }
    options.update(overrides)
    call_command("import_plugin_bearer_token", **options)


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_command_imports_bearer_token_idempotently_without_printing_plaintext(tmp_path):
    """验证重复导入保持幂等、密文存储，且输出只含引用不含明文 Token。"""
    from src.apps.plugin.models import PluginSecret

    _create_plugin(permissions=["plugin.authenticated_http.request"])
    token_path = tmp_path / "service-token"
    token_path.write_text(f"{VALID_TOKEN}\n", encoding="utf-8")
    stdout = StringIO()

    _run_import(token_path, stdout=stdout)
    first_row = PluginSecret.objects.get(
        plugin__name="bearer-fixture",
        namespace="service-auth",
        key="api-token",
    )
    encrypted_value = first_row.encrypted_value
    updated_at = first_row.updated_at

    _run_import(token_path, stdout=stdout)

    assert PluginSecret.objects.filter(
        plugin__name="bearer-fixture",
        namespace="service-auth",
        key="api-token",
    ).count() == 1
    repeated_row = PluginSecret.objects.get(pk=first_row.pk)
    assert repeated_row.encrypted_value == encrypted_value
    assert repeated_row.updated_at == updated_at
    resolved = SecretPortAdapter().resolve(SecretLookupRequest(
        plugin_id="bearer-fixture",
        namespace="service-auth",
        key="api-token",
    ))
    assert resolved.value == VALID_TOKEN
    assert repeated_row.encrypted_value != VALID_TOKEN
    rendered = stdout.getvalue().splitlines()
    assert rendered == [
        "plugin-secret://bearer-fixture/service-auth/api-token",
        "plugin-secret://bearer-fixture/service-auth/api-token",
    ]
    assert all(VALID_TOKEN not in line for line in rendered)


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_command_accepts_canonical_unpadded_urlsafe_base64_token(tmp_path):
    """验证无填充的 URL-safe Base64 Token 被正常接受。"""
    _create_plugin(permissions=["plugin.authenticated_http.request"])
    token_path = tmp_path / "service-token"
    token_path.write_text("ABEiM0RVZneImaq7zN3u_w", encoding="utf-8")

    _run_import(token_path)

    resolved = SecretPortAdapter().resolve(SecretLookupRequest(
        plugin_id="bearer-fixture",
        namespace="service-auth",
        key="api-token",
    ))
    assert resolved.value == "ABEiM0RVZneImaq7zN3u_w"


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
@pytest.mark.parametrize(
    ("kind", "content", "error_match"),
    [
        ("relative", VALID_TOKEN, "absolute"),
        ("directory", None, "regular file"),
        ("oversized", "a" * 4097, "allowed size"),
        ("short", "0123456789abcdef", "at least 128 bits"),
        ("invalid-chars", "0123456789abcdef0123456789abcde+", "at least 128 bits"),
        ("whitespace", f" {VALID_TOKEN}", "invalid characters"),
        ("control", f"{VALID_TOKEN}\t", "invalid characters"),
        ("double-newline", f"{VALID_TOKEN}\n\n", "invalid characters"),
        ("partial-padding", "ABEiM0RVZneImaq7zN3u_w=", "at least 128 bits"),
        ("invalid-utf8", None, "valid UTF-8"),
    ],
)
def test_command_rejects_unsafe_file_or_token_input(
    tmp_path,
    kind,
    content,
    error_match,
):
    """验证不安全的路径形态与 Token 内容被拒绝，且错误信息不含 Token。"""
    _create_plugin(permissions=["plugin.authenticated_http.request"])
    token_path = tmp_path / "service-token"
    if kind == "relative":
        supplied_path = "relative-token"
    elif kind == "directory":
        token_path.mkdir()
        supplied_path = token_path
    elif kind == "invalid-utf8":
        token_path.write_bytes(b"\xff\xfe")
        supplied_path = token_path
    else:
        token_path.write_text(content, encoding="utf-8")
        supplied_path = token_path

    with pytest.raises(CommandError, match=error_match) as exc_info:
        _run_import(supplied_path)
    assert VALID_TOKEN not in str(exc_info.value)


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_command_rejects_symlink_without_leaking_token(tmp_path):
    """验证符号链接输入被拒绝且错误信息不泄露 Token。"""
    _create_plugin(permissions=["plugin.authenticated_http.request"])
    target = tmp_path / "service-token-target"
    target.write_text(VALID_TOKEN, encoding="utf-8")
    token_path = tmp_path / "service-token"
    token_path.symlink_to(target)

    with pytest.raises(CommandError, match="cannot be opened") as exc_info:
        _run_import(token_path)
    assert VALID_TOKEN not in str(exc_info.value)


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_command_requires_declared_authenticated_http_permission(tmp_path):
    """验证插件未声明认证 HTTP 权限时命令被拒绝。"""
    _create_plugin(permissions=[])
    token_path = tmp_path / "service-token"
    token_path.write_text(VALID_TOKEN, encoding="utf-8")

    with pytest.raises(CommandError, match="does not declare"):
        _run_import(token_path)


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_command_rejects_unregistered_plugin(tmp_path):
    """验证目标插件未注册时命令被拒绝。"""
    token_path = tmp_path / "service-token"
    token_path.write_text(VALID_TOKEN, encoding="utf-8")

    with pytest.raises(CommandError, match="not registered"):
        _run_import(token_path)


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
@pytest.mark.parametrize(
    ("option", "value", "error_match"),
    [
        ("namespace", "../service-auth", "namespace must match"),
        ("namespace", "n" * 121, "namespace must match"),
        ("key", "api/token", "key must match"),
        ("key", "k" * 161, "key must match"),
    ],
)
def test_command_rejects_unsafe_secret_identity(
    tmp_path,
    option,
    value,
    error_match,
):
    """验证命名空间与键名的路径穿越、超长形态被拒绝。"""
    _create_plugin(permissions=["plugin.authenticated_http.request"])
    token_path = tmp_path / "service-token"
    token_path.write_text(VALID_TOKEN, encoding="utf-8")

    with pytest.raises(CommandError, match=error_match):
        _run_import(token_path, **{option: value})
