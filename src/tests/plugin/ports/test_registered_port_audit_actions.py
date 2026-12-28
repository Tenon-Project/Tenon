"""插件宿主 Port 审计动作注册与编码的契约测试。"""

import pytest

from src.apps.core.modules.registry import default_module_registry


def test_plugin_host_port_audit_actions_are_registered():
    """宿主端口自身使用的审计动作必须全部注册。"""
    expected = {
        "plugin.system_service.invoke",
        "plugin.notification.send",
        "plugin.command.execute_node",
        "plugin.artifact.upload_requested",
        "plugin.artifact.upload_completed",
        "plugin.artifact.upload_failed",
        "plugin.per_process_gpu.enable",
        "plugin.per_process_gpu.disable",
        "plugin.per_process_gpu.configure",
        "plugin.file_distribution.create",
    }

    registered = {
        spec.id
        for spec in default_module_registry.audit_actions()
        if spec.id.startswith("plugin.")
    }

    assert expected <= registered


def test_audit_port_encodes_plugin_registered_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """插件审计端口必须使用动态插件 action_id，不能降级成未注册动作。"""
    from src.apps.core.audit.plugin_action_ids import encode_plugin_audit_action_id
    from src.apps.core.audit.publisher import default_audit_publisher
    from src.apps.plugin.core.definitions import normalize_audit_module
    from src.apps.plugin.core.port_adapters import AuditPortAdapter

    captured: dict[str, object] = {}

    def _write(**kwargs: object) -> object:
        """记录传给统一审计发布器的参数。"""
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(default_audit_publisher, 'write', _write)

    AuditPortAdapter('sample-plugin').write(
        7,
        'sample.session.created',
        'SampleSession',
        'session_id=1',
    )

    module = normalize_audit_module('sample-plugin', 'SampleSession')
    assert captured['action_id'] == encode_plugin_audit_action_id(
        'sample-plugin',
        module,
        'sample.session.created',
    )
    assert captured['payload'] == {
        'plugin_id': 'sample-plugin',
        'module': module,
    }
