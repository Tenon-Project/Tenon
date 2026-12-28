"""插件 Webhook 投递端口的 URL 校验、投递行为与权限门测试。"""

from __future__ import annotations

import pytest

from src.apps.plugin.base import BasePlugin, PluginContext as LegacyPluginContext
from src.apps.plugin.core.port_adapters import WebhookPortAdapter
from src.apps.plugin.ports.webhooks import WebhookDeliveryRequest, WebhookDeliveryResult
from src.plugin_sdk.context import PluginContext


class _LegacyWebhookPlugin(BasePlugin):
    """用于验证旧版 BasePlugin Webhook 能力的测试插件。"""

    plugin_id = 'legacy-webhook-plugin'

    def on_load(self):
        """加载时无需执行任何动作。"""
        return None


class _FakeResponse:
    """模拟 HTTP 响应对象，供 Webhook 端口断言状态码与响应体。"""

    def __init__(self, status_code=204, text='ok', content=b'ok'):
        """按给定状态码与响应体初始化假响应。"""
        self.status_code = status_code
        self.text = text
        self.content = content
        self.headers = {'Content-Length': str(len(content))}


class _FakeHttpClient:
    """记录 POST 调用参数的假 HTTP 客户端。"""

    def __init__(self, response):
        """绑定固定响应并初始化调用记录。"""
        self.response = response
        self.calls = []

    def post(self, url, **kwargs):
        """记录一次 POST 请求并返回预置响应。"""
        self.calls.append((url, kwargs))
        return self.response


class _RecordingGateway:
    """记录所有网关调用的假网关，用于校验 SDK 委托行为。"""

    def __init__(self):
        """初始化调用记录与插件目录占位属性。"""
        self.calls = []
        # 与真实网关契约一致：SdkPluginContext 直接读取该属性。
        self.plugin_dir = ""

    def call(self, operation, *args, **kwargs):
        """记录一次网关调用并回显调用详情。"""
        self.calls.append((operation, args, kwargs))
        return {'operation': operation, 'args': args, 'kwargs': kwargs}


class _RecordingWebhookPort:
    """记录校验与投递调用的假 Webhook 端口。"""

    def __init__(self):
        """初始化校验记录与投递记录。"""
        self.validated = []
        self.deliveries = []

    def validate_url(self, url: str) -> str:
        """记录被校验的 URL 并返回去除首尾空白的结果。"""
        self.validated.append(url)
        return str(url).strip()

    def deliver(self, request):
        """记录投递请求并返回固定成功结果。"""
        self.deliveries.append(request)
        return WebhookDeliveryResult(True, 204, "", "")


def test_webhook_port_rejects_private_and_non_https_urls():
    """验证 Webhook URL 校验拒绝非 HTTPS 与私网/回环地址。"""
    adapter = WebhookPortAdapter()

    with pytest.raises(PermissionError):
        adapter.validate_url('http://8.8.8.8/hook')
    with pytest.raises(PermissionError):
        adapter.validate_url('https://127.0.0.1/hook')
    with pytest.raises(PermissionError):
        adapter.validate_url('https://localhost/hook')


def test_webhook_port_delivers_https_json_without_redirects():
    """验证 HTTPS JSON 投递禁用重定向并正确设置内容类型与自定义头。"""
    client = _FakeHttpClient(_FakeResponse(status_code=204, text=''))
    adapter = WebhookPortAdapter(http_client=client)

    result = adapter.deliver(WebhookDeliveryRequest(
        plugin_id='sample-plugin',
        url='https://8.8.8.8/hook',
        payload={'event': 'job.failed'},
        headers={'X-Test': '1'},
    ))

    assert isinstance(result, WebhookDeliveryResult)
    assert result.delivered is True
    assert result.status_code == 204
    assert client.calls[0][0] == 'https://8.8.8.8/hook'
    kwargs = client.calls[0][1]
    assert kwargs['allow_redirects'] is False
    assert kwargs['headers']['Content-Type'] == 'application/json'
    assert kwargs['headers']['X-Test'] == '1'
    assert b'job.failed' in kwargs['data']


def test_webhook_port_reports_non_2xx_as_delivery_failure():
    """验证非 2xx 响应被报告为投递失败并带上错误说明。"""
    adapter = WebhookPortAdapter(http_client=_FakeHttpClient(_FakeResponse(status_code=500, text='err')))

    result = adapter.deliver(WebhookDeliveryRequest(
        plugin_id='sample-plugin',
        url='https://8.8.8.8/hook',
        payload={'event': 'job.failed'},
    ))

    assert result.delivered is False
    assert result.status_code == 500
    assert result.error == 'HTTP 500'


def test_legacy_base_plugin_exposes_system_webhook_capability(monkeypatch):
    """验证旧版 BasePlugin 的 Webhook 能力委托到系统端口并透传全部参数。"""
    recorder = _RecordingWebhookPort()
    monkeypatch.setattr('src.apps.plugin.core.port_adapters.WebhookPortAdapter', lambda: recorder)
    plugin = _LegacyWebhookPlugin()
    plugin.set_context(LegacyPluginContext(
        plugin_id='legacy-webhook-plugin',
        event_bus=None,
        registry=None,
        permissions=['webhook.deliver'],
        plugin_dir='/tmp/legacy-webhook-plugin',
    ))

    validated = plugin.validate_webhook_url('https://8.8.8.8/hook')
    result = plugin.deliver_webhook(
        'https://8.8.8.8/hook',
        {'event': 'job.failed'},
        headers={'X-Test': '1'},
        timeout_seconds=3,
    )

    assert validated == 'https://8.8.8.8/hook'
    assert result.delivered is True
    assert recorder.validated == ['https://8.8.8.8/hook']
    request = recorder.deliveries[0]
    assert isinstance(request, WebhookDeliveryRequest)
    assert request.plugin_id == 'legacy-webhook-plugin'
    assert request.payload == {'event': 'job.failed'}
    assert request.headers == {'X-Test': '1'}
    assert request.timeout_seconds == 3


def test_legacy_base_plugin_webhook_capability_requires_permission():
    """验证未授予 webhook.deliver 权限时旧版 Webhook 能力被拒绝。"""
    plugin = _LegacyWebhookPlugin()
    plugin.set_context(LegacyPluginContext(
        plugin_id='legacy-webhook-plugin',
        event_bus=None,
        registry=None,
        permissions=[],
        plugin_dir='/tmp/legacy-webhook-plugin',
    ))

    with pytest.raises(PermissionError):
        plugin.validate_webhook_url('https://8.8.8.8/hook')
    with pytest.raises(PermissionError):
        plugin.deliver_webhook('https://8.8.8.8/hook', {'event': 'job.failed'})


def test_sdk_context_exposes_webhook_host_capability():
    """验证 SDK 上下文的 webhooks 能力映射到宿主通用网关操作。"""
    gateway = _RecordingGateway()
    ctx = PluginContext('sample-plugin', gateway)

    validate_result = ctx.webhooks.validate_url('https://8.8.8.8/hook')
    deliver_result = ctx.webhooks.deliver(
        'https://8.8.8.8/hook',
        {'event': 'job.failed'},
        headers={'X-Test': '1'},
        timeout_seconds=5,
    )

    assert validate_result['operation'] == 'webhooks.validate_url'
    assert deliver_result['operation'] == 'webhooks.deliver'
    assert gateway.calls == [
        ('webhooks.validate_url', ('https://8.8.8.8/hook',), {}),
        (
            'webhooks.deliver',
            ('https://8.8.8.8/hook', {'event': 'job.failed'}),
            {'headers': {'X-Test': '1'}, 'timeout_seconds': 5},
        ),
    ]
