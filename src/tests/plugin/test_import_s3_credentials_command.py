"""导入插件 S3 凭据管理命令的幂等性与脱敏测试。"""

from __future__ import annotations

import json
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


def _create_plugin(*, permissions: list[str]):
    """创建一个带指定权限声明的测试插件行。"""
    from src.apps.plugin.models import Plugin

    return Plugin.objects.create(
        name="inventory-fixture",
        version="1.0.0",
        manifest={},
        directory_name="inventory-fixture",
        permissions=permissions,
        approved_permissions=permissions,
    )


def _run_import(access_path, secret_path, *, stdout=None):
    """执行凭据导入管理命令，可指定标准输出捕获对象。"""
    call_command(
        "import_plugin_s3_credentials",
        plugin_id="inventory-fixture",
        namespace="s3-inventory",
        key="credentials",
        access_key_file=str(access_path),
        secret_key_file=str(secret_path),
        stdout=stdout,
    )


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_command_imports_file_backed_credentials_without_printing_plaintext(tmp_path):
    """验证重复导入保持幂等、可正常解析，且输出不泄露凭据明文。"""
    from src.apps.plugin.models import PluginSecret

    _create_plugin(permissions=["plugin.s3.inventory.read"])
    access_path = tmp_path / "access-key"
    secret_path = tmp_path / "secret-key"
    access_path.write_text("INVENTORYACCESS123\n", encoding="utf-8")
    secret_path.write_text("do-not-print-this-secret\n", encoding="utf-8")
    stdout = StringIO()

    _run_import(access_path, secret_path, stdout=stdout)
    first_row = PluginSecret.objects.get(
        plugin__name="inventory-fixture",
        namespace="s3-inventory",
        key="credentials",
    )
    first_encrypted_value = first_row.encrypted_value
    first_updated_at = first_row.updated_at

    _run_import(access_path, secret_path, stdout=stdout)

    assert PluginSecret.objects.filter(
        plugin__name="inventory-fixture",
        namespace="s3-inventory",
        key="credentials",
    ).count() == 1
    repeated_row = PluginSecret.objects.get(pk=first_row.pk)
    assert repeated_row.encrypted_value == first_encrypted_value
    assert repeated_row.updated_at == first_updated_at
    resolved = SecretPortAdapter().resolve(SecretLookupRequest(
        plugin_id="inventory-fixture",
        namespace="s3-inventory",
        key="credentials",
    ))
    assert json.loads(resolved.value) == {
        "access_key": "INVENTORYACCESS123",
        "secret_key": "do-not-print-this-secret",
    }
    rendered = stdout.getvalue()
    assert "plugin-secret://inventory-fixture/s3-inventory/credentials" in rendered
    assert "INVENTORYACCESS123" not in rendered
    assert "do-not-print-this-secret" not in rendered


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_command_requires_declared_inventory_permission(tmp_path):
    """验证插件未声明清单读取权限时命令被拒绝。"""
    _create_plugin(permissions=[])
    access_path = tmp_path / "access-key"
    secret_path = tmp_path / "secret-key"
    access_path.write_text("INVENTORYACCESS123\n", encoding="utf-8")
    secret_path.write_text("do-not-print-this-secret\n", encoding="utf-8")

    with pytest.raises(CommandError, match="does not declare"):
        _run_import(access_path, secret_path)


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_command_rejects_symlinks_and_oversized_files_without_leaking_values(tmp_path):
    """验证符号链接与超大文件被拒绝，且错误信息不含凭据内容。"""
    _create_plugin(permissions=["plugin.s3.inventory.read"])
    access_target = tmp_path / "access-target"
    access_target.write_text("INVENTORYACCESS123\n", encoding="utf-8")
    access_path = tmp_path / "access-key"
    access_path.symlink_to(access_target)
    secret_path = tmp_path / "secret-key"
    secret_path.write_text("x" * 4097, encoding="utf-8")

    with pytest.raises(CommandError) as symlink_error:
        _run_import(access_path, secret_path)
    assert "INVENTORYACCESS123" not in str(symlink_error.value)

    access_path.unlink()
    access_path.write_text("INVENTORYACCESS123\n", encoding="utf-8")
    with pytest.raises(CommandError, match="allowed size") as size_error:
        _run_import(access_path, secret_path)
    assert "x" * 64 not in str(size_error.value)
