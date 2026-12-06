import asyncio
from datetime import datetime, timezone as datetime_timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from django.test import SimpleTestCase, override_settings

from src.apps.node_manager.services.telemetry_ingest import TelemetryIngestService


@override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
class NodeRefreshInfoTimeTests(SimpleTestCase):
    def test_tdengine_failure_releases_throttle_key_for_next_upload(self):
        from src.apps.node_manager.node_client.telemetry import _write_usage_if_due

        cache_backend = SimpleNamespace(add=lambda *_args, **_kwargs: True, delete=Mock())
        with patch('src.apps.node_manager.node_client.telemetry.cache', cache_backend), patch(
            'src.apps.node_manager.node_client.telemetry.TDengineQuery.write_node_usage_batch',
            new_callable=AsyncMock,
            side_effect=RuntimeError('tdengine unavailable'),
        ):
            with self.assertRaisesRegex(RuntimeError, 'tdengine unavailable'):
                asyncio.run(_write_usage_if_due(
                    'node-node-1-usage', timeout=60, write_kwargs={'node_uuid': 'node-1'},
                ))

        cache_backend.delete.assert_called_once_with('node-node-1-usage')

    def test_explicit_node_boot_time_keeps_its_original_offset(self):
        base_info = SimpleNamespace(asave=AsyncMock())
        consumer = SimpleNamespace(
            _node_client__node=SimpleNamespace(pk='node-1'),
            _node_client__node_base_info=base_info,
        )

        with patch(
            'src.apps.node_manager.services.telemetry_ingest._persist_refresh_info',
            new_callable=AsyncMock,
        ):
            asyncio.run(TelemetryIngestService(consumer, 'node-1').handle_refresh_info({
                'system': 'Linux',
                'system_release': '6.0',
                'system_build_version': 'build',
                'hostname': 'node-1',
                'boot_time': '2025-01-15T14:30:00+00:00',
                'cpu': {'architecture': 'x86_64', 'processor': 8, 'core': 4},
                'memory_total': 1024,
                'disks': [],
            }))

        self.assertEqual(
            base_info.boot_time,
            datetime(2025, 1, 15, 14, 30, tzinfo=datetime_timezone.utc),
        )

    def test_refresh_info_rejects_unknown_fields_before_writing(self):
        base_info = SimpleNamespace(asave=AsyncMock())
        consumer = SimpleNamespace(
            _node_client__node=object(),
            _node_client__node_base_info=base_info,
        )

        asyncio.run(TelemetryIngestService(consumer, 'node-1').handle_refresh_info({
            'cpu': {},
            'unexpected': True,
        }))

        base_info.asave.assert_not_awaited()

    def test_upload_route_delegates_to_telemetry_service(self):
        from src.apps.node_manager.node_client.telemetry import save_running_data

        telemetry_service = SimpleNamespace(handle_upload_running_data=AsyncMock())
        consumer = SimpleNamespace(
            _node_client__session=SimpleNamespace(telemetry=telemetry_service),
            _node_client__node_uuid='node-1',
        )
        payload = {'cpu': {'usage': 1}}

        asyncio.run(save_running_data(consumer, payload))

        telemetry_service.handle_upload_running_data.assert_awaited_once_with(payload)
