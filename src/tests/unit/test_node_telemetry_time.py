"""节点基础信息时间处理与结构校验单测。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone as datetime_timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from django.test import SimpleTestCase, override_settings

from src.apps.node_manager.services.telemetry_ingest import TelemetryIngestService


@override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
class NodeRefreshInfoTimeTests(SimpleTestCase):
    """节点基础信息刷新时的时间解析与结构校验测试。"""

    def test_explicit_node_boot_time_keeps_its_original_offset(self):
        """显式带偏移的 boot_time 保留原时区偏移。"""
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
        """含未知字段的刷新信息在写库前即被拒绝。"""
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
