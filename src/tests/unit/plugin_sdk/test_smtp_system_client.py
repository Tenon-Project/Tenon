from src.plugin_sdk.system.smtp import SmtpClient, SmtpConfiguration, SmtpMessage
from src.plugin_sdk import SmtpClient as PublicSmtpClient
from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.testing import FakeHost


class Gateway:
    def __init__(self):
        self.calls = []
        # 与真实网关契约一致：SdkPluginContext 直接读取该属性。
        self.plugin_dir = ""

    def call_system(self, service, operation, request):
        self.calls.append((service, operation, request))
        return {"ok": True, "message": "sent"}


def _configuration():
    return SmtpConfiguration(
        host="smtp.example.test",
        port=465,
        username="alerts@example.test",
        password_secret_ref="plugin-secret://message-smtp/settings/password",
        use_ssl=True,
        starttls=False,
        from_address="alerts@example.test",
        from_name="Tenon",
        timeout_seconds=5,
    )


def test_smtp_client_sends_only_fixed_typed_request():
    gateway = Gateway()
    result = SmtpClient(gateway).send(
        configuration=_configuration(),
        message=SmtpMessage(to="ops@example.test", subject="Alert", html="<p>Body</p>"),
    )

    assert result.ok is True
    assert gateway.calls[0][0:2] == ("smtp", "send")
    assert gateway.calls[0][2].configuration.password_secret_ref.endswith("/password")
    assert PublicSmtpClient is SmtpClient


def test_smtp_client_rejects_plaintext_password_or_invalid_secret_reference():
    try:
        SmtpConfiguration(
            host="smtp.example.test",
            port=465,
            username="alerts@example.test",
            password_secret_ref="plaintext-password",
        )
    except ValueError as exc:
        assert "secret_ref" in str(exc)
    else:
        raise AssertionError("明文密码不能穿过 SDK SMTP 配置")


def test_api_v2_context_binds_fixed_smtp_client():
    class V2Gateway(Gateway):
        is_api_v2 = True

    gateway = V2Gateway()
    context = PluginContext("message-smtp", gateway)
    result = context.smtp.test_connection(configuration=_configuration(), recipient="ops@example.test")

    assert isinstance(context.smtp, SmtpClient)
    assert result.ok is True
    assert gateway.calls[0][0:2] == ("smtp", "connection.test")


def test_fake_host_supports_declared_smtp_system_client():
    host = FakeHost(plugin_id="message-smtp")
    host.gateway.is_api_v2 = True

    result = host.context().smtp.send(
        configuration=_configuration(),
        message=SmtpMessage(to="ops@example.test", subject="Alert", html="<p>Body</p>"),
    )

    assert result.ok is True
    assert host.gateway.calls[-1][0] == "system:smtp:send"
