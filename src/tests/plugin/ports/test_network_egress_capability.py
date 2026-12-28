"""插件网络出口（egress）能力测试：私网访问授权、DNS 重绑定防护与清单校验。"""

import os
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django
import pytest
import yaml

django.setup()

from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.tools.manifest import validate_manifest_file


def _make_gateway(*, allow_private_network: bool, host: str = "10.0.0.20") -> PluginCapabilityGateway:
    """构建携带指定私网出口策略的能力网关测试实例。"""
    manifest = {
        "api_version": 2,
        "sdk_version": "^3.0",
        "network": {
            "egress": [
                {
                    "name": "private_api",
                    "schemes": ["http", "https"],
                    "hosts": [host],
                    "methods": ["GET", "POST"],
                    "allow_private_network": allow_private_network,
                },
            ],
        },
    }
    capability_set = build_runtime_capability_set(
        "sample-private-api",
        manifest,
        ["network.access"],
    )
    context = SimpleNamespace(
        capability_set=capability_set,
        has_permission=lambda permission: permission == "network.access",
    )
    plugin = SimpleNamespace(plugin_id="sample-private-api", context=context)
    return PluginCapabilityGateway(plugin, manifest)


def test_named_egress_keeps_private_network_permission():
    """具名出口规则保留其私网访问授权标记。"""
    capabilities = build_runtime_capability_set(
        "sample-private-api",
        {
            "network": {
                "egress": [
                    {
                        "name": "private_api",
                        "schemes": ["http", "https"],
                        "hosts": ["*"],
                        "methods": ["GET", "POST"],
                        "allow_private_network": True,
                    },
                ],
            },
        },
        ["network.access"],
    )

    grant = capabilities.get_network_egress("private_api")
    assert grant is not None
    assert grant.allow_private_network is True


def test_private_egress_is_not_pre_rejected():
    """声明了私网授权的出口不在前置阶段被拒绝，请求正常放行。"""
    gateway = _make_gateway(allow_private_network=True)

    with patch("src.apps.plugin.core.port_adapters.NetworkPortAdapter") as adapter_class:
        adapter_class.return_value.request.return_value = {"ok": True}

        assert gateway._network_request(
            "GET",
            "private_api",
            url="http://10.0.0.20/health",
        ) == {"ok": True}


def test_public_only_egress_still_rejects_private_address():
    """仅公网出口仍拒绝直连私网地址。"""
    gateway = _make_gateway(allow_private_network=False)

    with patch("src.apps.plugin.core.port_adapters.NetworkPortAdapter", MagicMock()):
        with pytest.raises(PermissionError, match="内网"):
            gateway._network_request(
                "GET",
                "private_api",
                url="http://10.0.0.20/health",
            )


def test_public_only_egress_rejects_private_dns_result():
    """仅公网出口拒绝解析到私网 IP 的域名（DNS 重绑定防护）。"""
    gateway = _make_gateway(allow_private_network=False, host='example.test')
    with patch('src.apps.plugin.core.network_policy.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('10.0.0.20', 80))]), \
            patch('src.apps.plugin.core.port_adapters.NetworkPortAdapter') as adapter:
        with pytest.raises(PermissionError, match='禁用 IP'):
            gateway._network_request('GET', 'private_api', url='http://example.test/health')
        adapter.assert_not_called()


def test_public_only_source_target_checks_resolved_ip_without_changing_private_grant():
    """源目标校验按解析后 IP 判定，且不影响已声明私网授权的策略。"""
    from src.apps.plugin.core.network_policy import NetworkRequestPolicy, resolve_network_target
    with patch('src.apps.plugin.core.network_policy.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('10.0.0.20', 443))]):
        public = NetworkRequestPolicy(hosts=('example.test',), allow_private_network=False)
        with pytest.raises(PermissionError, match='禁用 IP'):
            resolve_network_target('https', 'example.test', 443, public)
        private = NetworkRequestPolicy(hosts=('example.test',), allow_private_network=True)
        assert resolve_network_target('https', 'example.test', 443, private) == ('10.0.0.20',)


def test_loader_rejects_non_boolean_private_network_permission():
    """加载器拒绝非布尔值的 allow_private_network 字段。"""
    manifest = {
        "id": "sample-private-api",
        "name": "Sample Private API Connector",
        "version": "0.1.0",
        "api_version": 2,
        "sdk_version": "^3.0",
        "permissions": [
            {
                "permission": "network.access",
                "purpose": "访问用户配置的数据源",
                "effect": "发起受控 HTTP 请求",
            },
        ],
        "network": {
            "egress": [
                {
                    "name": "private_api",
                    "hosts": ["*"],
                    "allow_private_network": "yes",
                },
            ],
        },
    }

    with pytest.raises(ValueError, match="allow_private_network"):
        PluginLoader()._validate_manifest(manifest)


def test_source_archive_egress_does_not_grant_general_network_access():
    """源码归档出口不附带通用网络访问权限；缺失权限声明时校验失败。"""
    manifest = {
        'id': 'source-example', 'name': 'Source example', 'version': '0.1.0',
        'api_version': 2, 'sdk_version': '^3.0',
        'permissions': [{'permission': 'plugin.source.archive.create', 'purpose': 'Archive sources', 'effect': 'Fetch declared sources'}],
        'network': {'egress': [{'name': 'sources', 'schemes': ['https', 'ssh'], 'hosts': ['git.example.test'], 'methods': ['GET']}]},
    }
    PluginLoader()._validate_manifest(manifest)
    capabilities = build_runtime_capability_set('source-example', manifest, ['plugin.source.archive.create'])
    assert capabilities.get_network_egress('sources') is not None
    assert capabilities.has_permission('network.access') is False
    manifest['permissions'] = []
    with pytest.raises(ValueError, match='网络能力权限'):
        PluginLoader()._validate_manifest(manifest)


def test_sdk_manifest_validator_rejects_non_boolean_private_network_permission(tmp_path):
    """SDK 清单校验器对非布尔 allow_private_network 报出专属错误码。"""
    plugin_dir = tmp_path / "sample-private-api"
    plugin_dir.mkdir()
    manifest_path = plugin_dir / "plugin.yaml"
    manifest_path.write_text(
        yaml.safe_dump(
            {
                "id": "sample-private-api",
                "name": "Sample Private API Connector",
                "version": "0.1.0",
                "permissions": [
                    {
                        "permission": "network.access",
                        "purpose": "访问用户配置的数据源",
                        "effect": "发起受控 HTTP 请求",
                    },
                ],
                "network": {
                    "egress": [
                        {
                            "name": "private_api",
                            "hosts": ["*"],
                            "allow_private_network": "yes",
                        },
                    ],
                },
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )

    report = validate_manifest_file(manifest_path, check_source=False)

    assert any(
        issue.code == "network_allow_private_network_invalid"
        for issue in report.issues
    )
