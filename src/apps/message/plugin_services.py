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
    """解析并校验属于调用插件的 ``plugin-secret://`` 引用。

    Args:
        identity: 调用插件身份信息。
        secret_ref: 引用 SMTP 密码的 Secret URI。

    Returns:
        ``(namespace, key)`` 二元组。

    Raises:
        PermissionError: Secret 引用不属于调用插件或格式无效时抛出。
    """
    parsed = urlsplit(secret_ref)
    if parsed.scheme != "plugin-secret" or parsed.netloc != identity.caller_plugin_id:
        raise PermissionError("SMTP Secret 引用不属于调用插件")
    pieces = tuple(piece for piece in parsed.path.split("/") if piece)
    if len(pieces) != 2 or parsed.query or parsed.fragment:
        raise PermissionError("SMTP Secret 引用无效")
    return pieces[0], pieces[1]


def _resolve_password(identity: PluginInvocationIdentity, secret_ref: str) -> str:
    """解析调用插件所属的 SMTP 密码凭据。

    Args:
        identity: 调用插件身份信息。
        secret_ref: 引用 SMTP 密码的 Secret URI。

    Returns:
        解析后的明文密码字符串。

    Raises:
        PermissionError: 解析结果与调用插件或请求引用不匹配时抛出。
    """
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
    """建立并登录 SMTP 或 SMTP-SSL 客户端连接。

    Args:
        configuration: SMTP 连接配置。
        password: 解析后的 SMTP 登录密码。

    Returns:
        已登录的 ``smtplib.SMTP`` 或 ``smtplib.SMTP_SSL`` 客户端实例。
    """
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
    """优雅关闭 SMTP 客户端，异常时回退直接关闭连接。

    Args:
        client: 活跃的 SMTP 客户端实例。
    """
    try:
        client.quit()
    except Exception:
        try:
            client.close()
        except Exception:
            pass


def _email_message(configuration: SmtpConfiguration, message: SmtpMessage) -> EmailMessage:
    """构建带纯文本兜底与 HTML 正文的 MIME ``EmailMessage`` 对象。

    Args:
        configuration: SMTP 发件人配置。
        message: 待发送邮件载荷。

    Returns:
        填充完成的 ``EmailMessage`` 实例。
    """
    email = EmailMessage()
    sender = configuration.from_address or configuration.username
    email["From"] = formataddr((configuration.from_name, sender)) if configuration.from_name else sender
    email["To"] = message.to
    email["Subject"] = message.subject
    email.set_content("此邮件包含 HTML 内容，请使用支持 HTML 的邮件客户端查看。")
    email.add_alternative(message.html, subtype="html")
    return email


def _send_message(configuration: SmtpConfiguration, password: str, message: SmtpMessage) -> None:
    """建立 SMTP 会话、发送单封邮件并关闭连接。

    Args:
        configuration: SMTP 连接与发件人配置。
        password: 解析后的 SMTP 密码。
        message: 待发送邮件载荷。
    """
    client = _open_client(configuration, password)
    try:
        client.send_message(_email_message(configuration, message))
    finally:
        _close_client(client)


def _send(identity: PluginInvocationIdentity, request: SmtpSendRequest) -> SmtpResult:
    """处理插件 ``smtp.send`` 系统服务操作。

    Args:
        identity: 调用插件身份信息。
        request: 已校验的 SMTP 发送请求。

    Returns:
        表示成功或投递失败的 ``SmtpResult`` 对象。
    """
    password = _resolve_password(identity, request.configuration.password_secret_ref)
    try:
        _send_message(request.configuration, password, request.message)
    except (OSError, smtplib.SMTPException):
        return SmtpResult(ok=False, message="SMTP 投递失败")
    return SmtpResult(ok=True, message="sent")


def _test_connection(identity: PluginInvocationIdentity, request: SmtpConnectionTestRequest) -> SmtpResult:
    """处理插件 ``smtp.connection.test`` 系统服务操作。

    Args:
        identity: 调用插件身份信息。
        request: 已校验的 SMTP 连接测试请求。

    Returns:
        表示探测邮件发送结果的 ``SmtpResult`` 对象。
    """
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
