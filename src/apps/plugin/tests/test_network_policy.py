"""插件网络出口策略（network_policy）单元测试：端口白名单、URL 校验与主机过滤。"""
import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django
import pytest
import yaml

django.setup()

from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.core.network_policy import (
    NetworkPolicyError,
    policy_from_egress,
    url_from_egress,
    validate_url,
)
from src.plugin_sdk.tools.manifest import validate_manifest_file


def test_runtime_capability_set_preserves_declared_network_ports():
    """运行时能力集保留出口声明的端口白名单。"""
    capabilities = build_runtime_capability_set(
        "sample-plugin",
        {
            "network": {
                "egress": [
                    {
                        "name": "minio_inventory",
                        "schemes": ["http"],
                        "hosts": ["minio"],
                        "ports": [9000],
                        "methods": ["GET"],
                        "allow_private_network": True,
                    },
                ],
            },
        },
        ["network.access"],
    )

    grant = capabilities.get_network_egress("minio_inventory")

    assert grant is not None
    assert grant.ports == (9000,)


def test_url_from_egress_uses_declared_port_when_base_url_is_omitted():
    """省略基址时按出口声明端口拼出目标 URL。"""
    definition = {
        "name": "minio_inventory",
        "schemes": ["http"],
        "hosts": ["minio"],
        "ports": [9000],
        "methods": ["GET"],
        "allow_private_network": True,
    }

    assert url_from_egress(definition) == "http://minio:9000"
    assert url_from_egress(definition, path="/bucket") == "http://minio:9000/bucket"


def test_validate_url_rejects_ports_outside_the_declared_egress(monkeypatch):
    """校验 URL 时拒绝出口端口白名单之外的端口。"""
    policy = policy_from_egress({
        "name": "minio_inventory",
        "schemes": ["http"],
        "hosts": ["minio"],
        "ports": [9000],
        "methods": ["GET"],
        "allow_private_network": True,
    })
    # ``minio`` 是容器内服务名，在开发机/CI 主机上不可解析。该用例只验证端口
    # 白名单，把 DNS 固定为私网地址，避免与运行环境的解析结果耦合。
    import socket as _socket

    monkeypatch.setattr(
        _socket, "getaddrinfo",
        lambda *args, **kwargs: [(2, 1, 6, '', ('10.0.0.5', 0))],
    )

    assert (
        validate_url("GET", "http://minio:9000/bucket?versioning=", policy)
        == "http://minio:9000/bucket?versioning="
    )
    with pytest.raises(NetworkPolicyError, match="port: 9001"):
        validate_url("GET", "http://minio:9001/bucket?versioning=", policy)


def test_loader_rejects_invalid_network_port_values():
    """加载器拒绝非法的端口值（字符串端口）。"""
    manifest = {
        "id": "sample-plugin",
        "name": "Sample Plugin",
        "version": "0.1.0",
        "api_version": 2,
        "sdk_version": "^3.0",
        "permissions": [
            {
                "permission": "network.access",
                "purpose": "访问受控服务",
                "effect": "发起受控 HTTP 请求",
            },
        ],
        "network": {
            "egress": [
                {
                    "name": "minio_inventory",
                    "hosts": ["minio"],
                    "ports": ["9000"],
                    "methods": ["GET"],
                },
            ],
        },
    }

    with pytest.raises(ValueError, match="ports"):
        PluginLoader()._validate_manifest(manifest)


def test_manifest_validator_rejects_invalid_network_port_values(tmp_path):
    """清单校验器对非法端口值产出 network_ports_invalid 问题。"""
    plugin_dir = tmp_path / "sample-plugin"
    plugin_dir.mkdir()
    manifest_path = plugin_dir / "plugin.yaml"
    manifest_path.write_text(
        yaml.safe_dump(
            {
                "id": "sample-plugin",
                "name": "Sample Plugin",
                "version": "0.1.0",
                "permissions": [
                    {
                        "permission": "network.access",
                        "purpose": "访问受控服务",
                        "effect": "发起受控 HTTP 请求",
                    },
                ],
                "network": {
                    "egress": [
                        {
                            "name": "minio_inventory",
                            "hosts": ["minio"],
                            "ports": ["9000"],
                            "methods": ["GET"],
                        },
                    ],
                },
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )

    report = validate_manifest_file(manifest_path, check_source=False)

    assert any(issue.code == "network_ports_invalid" for issue in report.issues)


def test_empty_hosts_policy_allows_any_private_target(monkeypatch):
    """未声明 hosts 时不限制主机，可直连内网/容器地址。

    本地与内网部署下服务主机名是容器服务名或私网地址，部署期才知道，
    因此不再要求逐一枚举；scheme 与端口白名单仍然生效。
    """
    from src.apps.plugin.core import network_policy

    monkeypatch.setattr(network_policy.socket, 'getaddrinfo', lambda *_a, **_k: [
        (2, 1, 6, '', ('172.30.0.6', 22)),
    ])
    policy = network_policy.policy_from_egress({
        'hosts': [],
        'schemes': ['ssh'],
        'ports': [22],
        'methods': ['GET'],
    })

    assert network_policy.resolve_network_target('ssh', 'gitea', 22, policy) == ('172.30.0.6',)


def test_declared_hosts_still_filter_targets(monkeypatch):
    """显式声明主机时仍按白名单过滤。"""
    from src.apps.plugin.core import network_policy

    monkeypatch.setattr(network_policy.socket, 'getaddrinfo', lambda *_a, **_k: [
        (2, 1, 6, '', ('172.30.0.6', 22)),
    ])
    policy = network_policy.policy_from_egress({
        'hosts': ['allowed.example'],
        'schemes': ['ssh'],
        'ports': [22],
        'methods': ['GET'],
    })

    with pytest.raises(network_policy.NetworkPolicyError):
        network_policy.resolve_network_target('ssh', 'other.example', 22, policy)


def test_policy_still_enforces_scheme_and_port(monkeypatch):
    """放宽私网不等于放开 scheme 与端口。"""
    from src.apps.plugin.core import network_policy

    monkeypatch.setattr(network_policy.socket, 'getaddrinfo', lambda *_a, **_k: [
        (2, 1, 6, '', ('172.30.0.6', 2222)),
    ])
    policy = network_policy.policy_from_egress({
        'hosts': [],
        'schemes': ['ssh'],
        'ports': [22, 443],
        'methods': ['GET'],
    })

    with pytest.raises(network_policy.NetworkPolicyError):
        network_policy.resolve_network_target('ssh', 'gitea', 2222, policy)
