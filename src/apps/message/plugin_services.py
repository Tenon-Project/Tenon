"""消息域对插件开放的、显式声明的 SMTP 系统服务。"""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import urlsplit

from src.apps.core.plugin_services import (
    PluginInvocationIdentity,
    SystemOperationSpec,
    SystemServiceSpec,
)
from src.plugin_sdk.system.smtp import (
    SmtpConfiguration,
    SmtpConnectionTestRequest,
    SmtpMessage,
    SmtpResult,
    SmtpSendRequest,
)


def _secret_location(identity: PluginInvocationIdentity, secret_ref: str) -> tuple[str, str]:
    parsed = urlsplit(secret_ref)
    if parsed.scheme != "plugin-secret" or parsed.netloc != identity.caller_plugin_id:
        raise PermissionError("SMTP Secret 引用不属于调用插件")
    pieces = tuple(piece for piece in parsed.path.split("/") if piece)
    if len(pieces) != 2 or parsed.query or parsed.fragment:
        raise PermissionError("SMTP Secret 引用无效")
    return pieces[0], pieces[1]


def _resolve_password(identity: PluginInvocationIdentity, secret_ref: str) -> str:
    namespace, key = _secret_location(identity, secret_ref)
    from src.apps.plugin.core.port_adapters import SecretPortAdapter
    from src.apps.plugin.ports.secrets import SecretLookupRequest

    resolved = SecretPortAdapter().resolve(
        SecretLookupRequest(plugin_id=identity.caller_plugin_id, namespace=namespace, key=key)
    )
    if resolved.plugin_id != identity.caller_plugin_id or resolved.secret_ref != secret_ref:
        raise PermissionError("SMTP Secret 引用解析结果无效")
    return str(resolved.value)


def _open_client(configuration: SmtpConfiguration, password: str):
    client = (
        smtplib.SMTP_SSL(configuration.host, configuration.port, timeout=configuration.timeout_seconds)
        if configuration.use_ssl
        else smtplib.SMTP(configuration.host, configuration.port, timeout=configuration.timeout_seconds)
    )
    if not configuration.use_ssl and configuration.starttls:
        client.starttls()
    client.login(configuration.username, password)
    return client


def _close_client(client) -> None:
    try:
        client.quit()
    except Exception:
        try:
            client.close()
        except Exception:
            pass


def _email_message(configuration: SmtpConfiguration, message: SmtpMessage) -> EmailMessage:
    email = EmailMessage()
    sender = configuration.from_address or configuration.username
    email["From"] = formataddr((configuration.from_name, sender)) if configuration.from_name else sender
    email["To"] = message.to
    email["Subject"] = message.subject
    email.set_content("此邮件包含 HTML 内容，请使用支持 HTML 的邮件客户端查看。")
    email.add_alternative(message.html, subtype="html")
    return email


def _send_message(configuration: SmtpConfiguration, password: str, message: SmtpMessage) -> None:
    client = _open_client(configuration, password)
    try:
        client.send_message(_email_message(configuration, message))
    finally:
        _close_client(client)


def _send(identity: PluginInvocationIdentity, request: SmtpSendRequest) -> SmtpResult:
    password = _resolve_password(identity, request.configuration.password_secret_ref)
    try:
        _send_message(request.configuration, password, request.message)
    except (OSError, smtplib.SMTPException):
        return SmtpResult(ok=False, message="SMTP 投递失败")
    return SmtpResult(ok=True, message="sent")


def _test_connection(identity: PluginInvocationIdentity, request: SmtpConnectionTestRequest) -> SmtpResult:
    password = _resolve_password(identity, request.configuration.password_secret_ref)
    probe = SmtpMessage(
        to=request.recipient,
        subject="Tenon SMTP connection test",
        html="<p>SMTP connection test</p>",
    )
    try:
        _send_message(request.configuration, password, probe)
    except (OSError, smtplib.SMTPException):
        return SmtpResult(ok=False, message="SMTP 连接测试失败")
    return SmtpResult(ok=True, message="SMTP 连接测试成功")


MESSAGE_PLUGIN_SERVICE = SystemServiceSpec(
    name="smtp",
    operations=(
        SystemOperationSpec(
            name="send",
            request_type=SmtpSendRequest,
            response_type=SmtpResult,
            handler=_send,
            effect="write",
            audit="write",
            max_calls=60,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="connection.test",
            request_type=SmtpConnectionTestRequest,
            response_type=SmtpResult,
            handler=_test_connection,
            effect="write",
            audit="write",
            max_calls=10,
            window_seconds=60,
        ),
    ),
)


__all__ = ["MESSAGE_PLUGIN_SERVICE"]
