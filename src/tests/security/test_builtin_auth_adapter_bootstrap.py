"""内置认证适配器自举的安全条件测试（宿主身份、清单校验与授权范围）。"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from django.test import override_settings

from src.apps.install.services.system_sync import sync_system_state
from src.apps.plugin.models import Plugin


pytestmark = [pytest.mark.django_db, pytest.mark.security]


_TEST_CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "builtin-auth-adapter-bootstrap",
    }
}


def _plugin(
    plugin_id: str,
    *,
    bootstrap: bool,
    validation_status: str = "valid",
    manifest_permissions: list[str] | None = None,
) -> Plugin:
    """创建指定自举标记与校验状态的插件行。"""
    manifest: dict = {
        "id": plugin_id,
        "bootstrap_auth_adapter": bootstrap,
    }
    if manifest_permissions is not None:
        manifest["permissions"] = manifest_permissions
    return Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        directory_name=plugin_id,
        status="disabled",
        permissions=["plugin.hook"],
        approved_permissions=[],
        validation_status=validation_status,
        manifest=manifest,
    )


def _sync_with_stubbed_manifest_discovery() -> None:
    """屏蔽真实插件目录扫描，聚焦内置适配器自举的安全语义。"""
    with patch(
        "src.apps.plugin.core.manager.plugin_manager.sync_plugin_manifests",
        return_value=["2fa-totp", "captcha-traditional", "third-party-auth"],
    ):
        sync_system_state()


@override_settings(CACHES=_TEST_CACHES)
def test_sync_requires_host_identity_manifest_flag_and_validation():
    """只有带自举标记且校验通过的内置适配器被自动启用授权。"""
    trusted = _plugin("2fa-totp", bootstrap=True)
    unmarked_builtin = _plugin("captcha-traditional", bootstrap=False)
    spoofed = _plugin("third-party-auth", bootstrap=True)

    _sync_with_stubbed_manifest_discovery()

    trusted.refresh_from_db()
    unmarked_builtin.refresh_from_db()
    spoofed.refresh_from_db()
    assert trusted.status == "enabled"
    assert trusted.approved_permissions == ["plugin.hook"]
    assert unmarked_builtin.status == "disabled"
    assert unmarked_builtin.approved_permissions == []
    assert spoofed.status == "disabled"
    assert spoofed.approved_permissions == []


@override_settings(CACHES=_TEST_CACHES)
def test_invalid_builtin_manifest_never_receives_automatic_permission_approval():
    """清单校验失败的内置适配器不获得自动权限授权。"""
    invalid = _plugin(
        "2fa-totp",
        bootstrap=True,
        validation_status="invalid",
    )

    _sync_with_stubbed_manifest_discovery()

    invalid.refresh_from_db()
    assert invalid.status == "disabled"
    assert invalid.approved_permissions == []


@override_settings(CACHES=_TEST_CACHES)
def test_bootstrap_approves_manifest_declared_permissions_so_load_keeps_adapter_enabled():
    """授权必须涵盖 manifest 声明的审批项，否则插件加载会因必要权限
    未审批把适配器自动禁用（fresh 部署首登前 2FA 依赖此路径存活）。"""
    _plugin(
        "2fa-totp",
        bootstrap=True,
        manifest_permissions=["plugin.hook", "data:UserTotpBinding:get"],
    )

    _sync_with_stubbed_manifest_discovery()

    trusted = Plugin.objects.get(name="2fa-totp")
    assert trusted.status == "enabled"
    assert "data:UserTotpBinding:get" in trusted.approved_permissions


@override_settings(CACHES=_TEST_CACHES)
def test_sync_is_idempotent_and_never_regrants_adjusted_permissions():
    """重复启动同步不重复授权，也不回滚宿主对适配器权限的人工调整。"""
    trusted = _plugin("2fa-totp", bootstrap=True)

    _sync_with_stubbed_manifest_discovery()
    trusted.refresh_from_db()
    assert trusted.status == "enabled"

    trusted.approved_permissions = []
    trusted.save(update_fields=["approved_permissions"])

    _sync_with_stubbed_manifest_discovery()

    trusted.refresh_from_db()
    # 已启用插件直接跳过：人工收窄的授权不会被自动扩回。
    assert trusted.approved_permissions == []
    assert trusted.status == "enabled"
