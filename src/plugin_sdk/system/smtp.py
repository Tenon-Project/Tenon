"""受限 SMTP 宿主服务客户端，插件只传递 Secret 引用。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _text(value: object, *, field: str, maximum: int, required: bool = True) -> str:
    """校验并归一化文本字段：非空与长度上限。

    Args:
        value: 原始值。
        field: 字段名，用于错误信息。
        maximum: 长度上限。
        required: 是否必填。

    Returns:
        去除首尾空白后的文本。

    Raises:
        ValueError: 必填字段为空或超长时抛出。
    """
    normalized = str(value or "").strip()
    if (required and not normalized) or len(normalized) > maximum:
        raise ValueError(f"{field} 无效")
    return normalized


def _email(value: object, *, field: str) -> str:
    """校验并归一化邮箱地址字段。

    Args:
        value: 原始值。
        field: 字段名，用于错误信息。

    Returns:
        归一化后的邮箱地址。

    Raises:
        ValueError: 不是合法邮箱地址时抛出。
    """
    normalized = _text(value, field=field, maximum=320)
    if not _EMAIL_RE.fullmatch(normalized):
        raise ValueError(f"{field} 必须是邮箱地址")
    return normalized


def _secret_ref(value: object) -> str:
    """校验 Secret 引用格式：``plugin-secret`` 协议且路径为两段。

    Args:
        value: 原始引用字符串。

    Returns:
        合法的 Secret 引用。

    Raises:
        ValueError: 引用协议、路径或附加片段非法时抛出。
    """
    reference = _text(value, field="password_secret_ref", maximum=500)
    parsed = urlsplit(reference)
    if parsed.scheme != "plugin-secret" or not parsed.netloc or not parsed.path.strip("/"):
        raise ValueError("password_secret_ref 无效")
    if parsed.query or parsed.fragment or len(parsed.path.strip("/").split("/")) != 2:
        raise ValueError("password_secret_ref 无效")
    return reference


@dataclass(slots=True)
class SmtpConfiguration:
    """SMTP 服务器配置；密码只以 Secret 引用传递。"""

    host: str
    port: int
    username: str
    password_secret_ref: str
    use_ssl: bool = True
    starttls: bool = True
    from_address: str = ""
    from_name: str = ""
    timeout_seconds: int = 5

    def __post_init__(self):
        """逐项校验主机、端口、用户名、Secret 引用与超时范围。"""
        self.host = _text(self.host, field="host", maximum=253)
        port = int(self.port)
        if not 1 <= port <= 65535:
            raise ValueError("port 无效")
        self.port = port
        self.username = _text(self.username, field="username", maximum=320)
        self.password_secret_ref = _secret_ref(self.password_secret_ref)
        self.use_ssl = bool(self.use_ssl)
        self.starttls = bool(self.starttls)
        from_address = str(self.from_address or "").strip()
        self.from_address = _email(from_address, field="from_address") if from_address else ""
        self.from_name = _text(self.from_name, field="from_name", maximum=160, required=False)
        timeout = int(self.timeout_seconds)
        if not 1 <= timeout <= 30:
            raise ValueError("timeout_seconds 无效")
        self.timeout_seconds = timeout


@dataclass(slots=True)
class SmtpMessage:
    """待发送的邮件：收件人、主题与 HTML 正文。"""

    to: str
    subject: str
    html: str

    def __post_init__(self):
        """校验收件人邮箱、主题与正文长度。"""
        self.to = _email(self.to, field="to")
        self.subject = _text(self.subject, field="subject", maximum=998)
        self.html = _text(self.html, field="html", maximum=200_000)


@dataclass(slots=True)
class SmtpSendRequest:
    """发送邮件的请求：配置与消息组合。"""

    configuration: SmtpConfiguration
    message: SmtpMessage


@dataclass(slots=True)
class SmtpConnectionTestRequest:
    """连接测试请求：配置与探测收件人。"""

    configuration: SmtpConfiguration
    recipient: str

    def __post_init__(self):
        """校验探测收件人为合法邮箱地址。"""
        self.recipient = _email(self.recipient, field="recipient")


@dataclass(slots=True)
class SmtpResult:
    """SMTP 操作结果：成功标记与说明信息。"""

    ok: bool
    message: str = ""


class SmtpClient(FixedSystemClient):
    """固定 SMTP 服务面，不提供任意网络或明文凭据入口。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        """保存宿主注入的系统服务网关。"""
        super().__init__(gateway)

    @staticmethod
    def _result(raw: object) -> SmtpResult:
        """把宿主返回的原始结果归一化为 ``SmtpResult``。

        Args:
            raw: 网关返回的结果对象或映射。

        Returns:
            归一化后的 SMTP 结果。

        Raises:
            TypeError: 返回结果不是结果对象或映射时抛出。
        """
        if isinstance(raw, SmtpResult):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的 SMTP 结果不符合契约")
        return SmtpResult(ok=bool(raw.get("ok")), message=str(raw.get("message") or ""))

    def send(self, *, configuration: SmtpConfiguration, message: SmtpMessage) -> SmtpResult:
        """通过宿主 SMTP 服务发送一封邮件。

        Args:
            configuration: SMTP 服务器配置。
            message: 待发送的邮件。

        Returns:
            发送结果。

        Raises:
            TypeError: 请求对象类型非法时抛出。
        """
        if not isinstance(configuration, SmtpConfiguration) or not isinstance(message, SmtpMessage):
            raise TypeError("SMTP 发送请求无效")
        return self._result(self._dispatch("smtp", "send", SmtpSendRequest(configuration, message)))

    def test_connection(self, *, configuration: SmtpConfiguration, recipient: str) -> SmtpResult:
        """测试 SMTP 服务器连通性。

        Args:
            configuration: SMTP 服务器配置。
            recipient: 探测收件人邮箱。

        Returns:
            连接测试结果。

        Raises:
            TypeError: 配置对象类型非法时抛出。
        """
        if not isinstance(configuration, SmtpConfiguration):
            raise TypeError("SMTP 连接测试请求无效")
        return self._result(
            self._dispatch("smtp", "connection.test", SmtpConnectionTestRequest(configuration, recipient))
        )


__all__ = [
    "SmtpClient",
    "SmtpConfiguration",
    "SmtpConnectionTestRequest",
    "SmtpMessage",
    "SmtpResult",
    "SmtpSendRequest",
]
