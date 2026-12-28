"""SMTP 系统服务在插件调用链路上的单元测试。"""

import pytest

from src.apps.core.plugin_services import PluginInvocationIdentity, SystemOperationGrant, SystemServiceDispatcher, SystemServiceRegistry
from src.apps.core.modules.registry import ModuleManifestRegistry
from src.apps.message.manifest import MODULE_MANIFEST
from src.apps.message.plugin_services import MESSAGE_PLUGIN_SERVICE
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.system.smtp import SmtpConfiguration, SmtpMessage, SmtpSendRequest


def _identity(plugin_id="message-smtp"):
    """构造一个插件调用身份，用于模拟指定插件发起系统服务调用。"""
    return PluginInvocationIdentity(
        caller_plugin_id=plugin_id,
        final_user_id=7,
        project_ids=(),
        invocation_id="smtp-test-1",
        source="event",
    )


def _configuration(secret_ref="plugin-secret://message-smtp/settings/password"):
    """构造一份 SMTP 连接配置，密码通过 secret 引用注入。"""
    return SmtpConfiguration(
        host="smtp.example.test",
        port=465,
        username="alerts@example.test",
        password_secret_ref=secret_ref,
        use_ssl=True,
        starttls=False,
    )


def test_smtp_system_service_resolves_only_callers_own_secret_reference(monkeypatch):
    """验证 SMTP 系统服务只解析调用方自己声明的 secret 引用。"""
    from src.apps.message import plugin_services

    calls = []
    monkeypatch.setattr(plugin_services, "_resolve_password", lambda identity, ref: calls.append((identity, ref)) or "secret")
    monkeypatch.setattr(plugin_services, "_send_message", lambda configuration, password, message: calls.append((configuration, password, message)))
    dispatcher = SystemServiceDispatcher(SystemServiceRegistry((MESSAGE_PLUGIN_SERVICE,)))

    result = dispatcher.dispatch(
        _identity(),
        (SystemOperationGrant("smtp", "send", "投递插件邮件"),),
        "smtp",
        "send",
        SmtpSendRequest(_configuration(), SmtpMessage(to="ops@example.test", subject="Alert", html="<p>Body</p>")),
    )

    assert result.ok is True
    assert calls[0][1] == "plugin-secret://message-smtp/settings/password"
    assert calls[1][1] == "secret"


def test_smtp_system_service_rejects_cross_plugin_secret_reference():
    """验证跨插件的 secret 引用会被权限校验拒绝。"""
    dispatcher = SystemServiceDispatcher(SystemServiceRegistry((MESSAGE_PLUGIN_SERVICE,)))

    with pytest.raises(PluginPermissionError, match="系统服务拒绝该操作"):
        dispatcher.dispatch(
            _identity(),
            (SystemOperationGrant("smtp", "send", "投递插件邮件"),),
            "smtp",
            "send",
            SmtpSendRequest(
                _configuration("plugin-secret://other-plugin/settings/password"),
                SmtpMessage(to="ops@example.test", subject="Alert", html="<p>Body</p>"),
            ),
        )


def test_message_manifest_exports_smtp_service_to_the_core_registry():
    """验证 message 模块清单已向核心注册表导出 SMTP 服务操作。"""
    registry = ModuleManifestRegistry((MODULE_MANIFEST,)).plugin_service_registry()

    assert registry.get("smtp", "send") is not None
    assert registry.get("smtp", "connection.test") is not None
