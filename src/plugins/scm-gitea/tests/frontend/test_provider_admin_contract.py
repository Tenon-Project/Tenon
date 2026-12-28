"""Provider 管理页与 API 的权限及凭据安全契约测试。"""
from src.tests.plugin_modules import plugin_paths_for
from pathlib import Path

from src.plugin_sdk.hook_registry import HookRegistry


def test_provider_administration_page_and_api_share_admin_permission():
    """校验管理页与 bootstrap API 共享同一管理员权限。"""
    from backend import hooks
    manifest = HookRegistry.to_manifest_dict(HookRegistry.collect(hooks))
    pages = manifest["frontend"]
    page = next(item for item in pages if item["name"] == "GiteaProviderAdmin")
    route = next(item for item in manifest["api_routes"] if item["path"] == "provider/bootstrap")
    assert page["required_permission"] == route["required_permission"] == "plugin.scm-gitea.admin"


def test_provider_page_does_not_store_or_echo_bootstrap_credentials():
    """校验管理页不存储也不回显 bootstrap 凭据。"""
    source = (plugin_paths_for(__file__).root / "frontend/GiteaProviderAdmin.vue").read_text()
    assert 'type="password"' in source
    assert 'v-model="confirmed"' in source
    assert "password.value = ''" in source
    assert "parseBootstrapStatus" in source
    assert "parseBootstrapOperation" in source
    assert "status.value = null" in source
    assert "request?.abort()" in source
    assert "localStorage" not in source
    assert "sessionStorage" not in source
    assert "setInterval" not in source
    assert "{{ password" not in source
