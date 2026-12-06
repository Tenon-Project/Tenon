"""验证 Node 实际生成的节点上报可被 Panel 协议解析器接收。"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from src.apps.node_manager.protocol.schemas import (
    parse_node_refresh_info_payload,
    parse_telemetry_payload,
)


NODE_REPOSITORY = Path(__file__).resolve().parents[3] / 'node'
if not (NODE_REPOSITORY / 'utils' / 'node.py').is_file():
    pytest.skip('Tenon-Node node/ submodule not initialised', allow_module_level=True)
if str(NODE_REPOSITORY) not in sys.path:
    sys.path.insert(0, str(NODE_REPOSITORY))

from utils.node import update_node_info, update_node_usage  # noqa: E402


def test_node_refresh_wire_payload_matches_panel_schema() -> None:
    websocket = SimpleNamespace(websocket_send_json=AsyncMock())
    with (
        patch('utils.node.get_disk_list', new_callable=AsyncMock, return_value=[]),
        patch('utils.node.psutil.boot_time', return_value=1736951400),
        patch('utils.node.psutil.cpu_count', side_effect=(8, None)),
        patch('utils.node.psutil.virtual_memory', return_value=SimpleNamespace(total=4096)),
    ):
        asyncio.run(update_node_info(websocket))

    message = json.loads(json.dumps(websocket.websocket_send_json.await_args.args[0]))
    payload, errors = parse_node_refresh_info_payload(message['data'])

    assert message['action'] == 'node:refresh_info'
    assert errors == []
    assert payload is not None
    assert payload.boot_time == '2025-01-15T14:30:00+00:00'
    assert payload.core_count == 0


def test_node_telemetry_wire_payload_matches_panel_schema() -> None:
    websocket = SimpleNamespace(websocket_send_json=AsyncMock())
    with (
        patch('utils.node._upload_mig_inventory_once', new_callable=AsyncMock),
        patch('utils.node.platform.system', return_value='Linux'),
        patch('utils.node.psutil.cpu_percent', side_effect=([10.0, 20.0], 15.0)),
        patch('utils.node.psutil.virtual_memory', return_value=SimpleNamespace(total=4096, used=2048)),
        patch('utils.node.psutil.swap_memory', return_value=SimpleNamespace(total=1024, used=256)),
        patch('utils.node.psutil.getloadavg', return_value=(1.0, 0.8, 0.5)),
        patch('utils.node.get_disk_io_counters', new_callable=AsyncMock, return_value={'read_bytes': 1, 'write_bytes': 2}),
        patch('utils.node.get_network_io_counters', new_callable=AsyncMock, return_value={
            'eth0': {'bytes_sent': 3, 'bytes_recv': 4},
        }),
        patch('utils.node.get_accelerator_usage', new_callable=AsyncMock, return_value=[]),
        patch('utils.node.get_disk_list', new_callable=AsyncMock, return_value=[]),
    ):
        asyncio.run(update_node_usage(websocket))

    message = json.loads(json.dumps(websocket.websocket_send_json.await_args.args[0]))
    payload, errors = parse_telemetry_payload(message['data'])

    assert message['action'] == 'node:upload_running_data'
    assert errors == []
    assert payload is not None
