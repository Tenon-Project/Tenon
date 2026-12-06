from __future__ import annotations

import pytest

from src.apps.plugin.base import BasePlugin, PluginContext as LegacyPluginContext
from src.apps.plugin.core.port_adapters import WebhookPortAdapter
from src.apps.plugin.ports.webhooks import WebhookDeliveryRequest, WebhookDeliveryResult
from src.plugin_sdk.context import PluginContext


class _LegacyWebhookPlugin(BasePlugin):
    plugin_id = 'legacy-webhook-plugin'

    def on_load(self):
        return None


class _FakeResponse:
    def __init__(self, status_code=204, text='ok', content=b'ok'):
        self.status_code = status_code
        self.text = text
        self.content = content
        self.headers = {'Content-Length': str(len(content))}


class _FakeHttpClient:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


class _RecordingGateway:
    def __init__(self):
        self.calls = []
        # 与真实网关契约一致：SdkPluginContext 直接读取该属性。
        self.plugin_dir = ""

    def call(self, operation, *args, **kwargs):
        self.calls.append((operation, args, kwargs))
        return {'operation': operation, 'args': args, 'kwargs': kwargs}


class _RecordingWebhookPort:
    def __init__(self):
        self.validated = []
        self.deliveries = []

    def validate_url(self, url: str) -> str:
        self.validated.append(url)
        return str(url).strip()

    def deliver(self, request):
        self.deliveries.append(request)
        return WebhookDeliveryResult(True, 204, "", "")


def test_webhook_port_rejects_private_and_non_https_urls():
    adapter = WebhookPortAdapter()

    with pytest.raises(PermissionError):
        adapter.validate_url('http://8.8.8.8/hook')
    with pytest.raises(PermissionError):
        adapter.validate_url('https://127.0.0.1/hook')
    with pytest.raises(PermissionError):
        adapter.validate_url('https://localhost/hook')


def test_webhook_port_delivers_https_json_without_redirects():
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
