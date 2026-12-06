"""受限 SMTP 宿主服务客户端，插件只传递 Secret 引用。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _text(value: object, *, field: str, maximum: int, required: bool = True) -> str:
    normalized = str(value or "").strip()
    if (required and not normalized) or len(normalized) > maximum:
        raise ValueError(f"{field} 无效")
    return normalized


def _email(value: object, *, field: str) -> str:
    normalized = _text(value, field=field, maximum=320)
    if not _EMAIL_RE.fullmatch(normalized):
        raise ValueError(f"{field} 必须是邮箱地址")
    return normalized


def _secret_ref(value: object) -> str:
    reference = _text(value, field="password_secret_ref", maximum=500)
    parsed = urlsplit(reference)
    if parsed.scheme != "plugin-secret" or not parsed.netloc or not parsed.path.strip("/"):
        raise ValueError("password_secret_ref 无效")
    if parsed.query or parsed.fragment or len(parsed.path.strip("/").split("/")) != 2:
        raise ValueError("password_secret_ref 无效")
    return reference


@dataclass(slots=True)
class SmtpConfiguration:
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
    to: str
    subject: str
    html: str

    def __post_init__(self):
        self.to = _email(self.to, field="to")
        self.subject = _text(self.subject, field="subject", maximum=998)
        self.html = _text(self.html, field="html", maximum=200_000)


@dataclass(slots=True)
class SmtpSendRequest:
    configuration: SmtpConfiguration
    message: SmtpMessage


@dataclass(slots=True)
class SmtpConnectionTestRequest:
    configuration: SmtpConfiguration
    recipient: str

    def __post_init__(self):
        self.recipient = _email(self.recipient, field="recipient")


@dataclass(slots=True)
class SmtpResult:
    ok: bool
    message: str = ""


class SmtpClient(FixedSystemClient):
    """固定 SMTP 服务面，不提供任意网络或明文凭据入口。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        super().__init__(gateway)

    @staticmethod
    def _result(raw: object) -> SmtpResult:
        if isinstance(raw, SmtpResult):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的 SMTP 结果不符合契约")
        return SmtpResult(ok=bool(raw.get("ok")), message=str(raw.get("message") or ""))

    def send(self, *, configuration: SmtpConfiguration, message: SmtpMessage) -> SmtpResult:
        if not isinstance(configuration, SmtpConfiguration) or not isinstance(message, SmtpMessage):
            raise TypeError("SMTP 发送请求无效")
        return self._result(self._dispatch("smtp", "send", SmtpSendRequest(configuration, message)))

    def test_connection(self, *, configuration: SmtpConfiguration, recipient: str) -> SmtpResult:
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
