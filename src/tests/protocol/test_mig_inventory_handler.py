"""节点加速器清单协议测试：只验证宿主通用队列边界。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest


def _payload(node_uuid: str) -> dict[str, object]:
    """构造节点协议允许的 NVIDIA/MIG 清单。"""
    return {
        'node_uuid': node_uuid,
        'gpus': [{
            'gpu_uuid': 'GPU-parent-0',
            'gpu_index': 0,
            'name': 'NVIDIA A100-SXM4-80GB',
            'mig_mode': 'enabled',
            'memory_total_mib': 81920,
            'slices': [{
                'slice_uuid': 'MIG-GPU-parent-0/1/0',
                'parent_gpu_uuid': 'GPU-parent-0',
                'gpu_index': 0,
                'gi_id': 1,
                'ci_id': 0,
                'profile': '1g.10gb',
                'memory_size_mib': 10240,
                'compute_slices': 1,
            }],
        }],
    }


def _consumer(node_uuid: str) -> SimpleNamespace:
    """构造已认证节点连接的最小替身。"""
    return SimpleNamespace(_node_client__node_uuid=node_uuid)


@pytest.mark.asyncio
async def test_upload_inventory_only_enqueues_generic_host_event(monkeypatch: pytest.MonkeyPatch) -> None:
    """节点 WebSocket 路径不导入或调用任何业务插件。"""
    from src.apps.node_manager.node_client import mig_inventory

    captured: dict[str, object] = {}

    def enqueue(**kwargs: object) -> str:
        captured.update(kwargs)
        return 'task-1'

    monkeypatch.setattr(mig_inventory.TaskQueue, 'enqueue', enqueue)
    await mig_inventory.handle_upload_mig_inventory(_consumer('node-1'), _payload('node-1'))

    assert captured['task_type'] == 'node.accelerator_inventory.publish'
    assert captured['payload'] == {
        'node_uuid': 'node-1',
        'accelerators': [{
            'gpu_uuid': 'GPU-parent-0',
            'name': 'NVIDIA A100-SXM4-80GB',
            'memory_total_mib': 81920,
            'mig_mode': 'enabled',
            'slices': [{
                'slice_uuid': 'MIG-GPU-parent-0/1/0',
                'profile': '1g.10gb',
                'memory_size_mib': 10240,
            }],
        }],
    }


@pytest.mark.asyncio
async def test_upload_inventory_rejects_unknown_accelerator_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    """未知节点字段不得穿过宿主协议边界。"""
    from src.apps.node_manager.node_client import mig_inventory

    warnings: list[str] = []
    monkeypatch.setattr(mig_inventory.Log, 'warning', warnings.append)
    payload = _payload('node-2')
    payload['gpus'][0]['unexpected'] = 'forbidden'  # type: ignore[index]

    await mig_inventory.handle_upload_mig_inventory(_consumer('node-2'), payload)

    assert warnings
    assert '未知字段' in warnings[0]


def _hygon_payload(node_uuid: str) -> dict[str, object]:
    """构造海光 DCU 的节点协议清单，携带完整厂商元数据。"""
    return {
        'node_uuid': node_uuid,
        'gpus': [{
            'gpu_uuid': 'TCA24619050501',
            'gpu_index': 0,
            'name': 'Hygon DCU BW',
            'mig_mode': '',
            'memory_total_mib': 65520,
            'slices': [],
            'vendor': 'Hygon',
            'accelerator_backend': 'hip',
            'architecture': 'BW',
            'generation': 'BW',
            'sdk_family': 'dtk',
            'sdk_version': '25.04',
            'compute_capability': '0x6320',
            'driver_version': '6.3.31-V1.5.0a',
        }],
    }


@pytest.mark.asyncio
async def test_upload_inventory_forwards_vendor_metadata_for_non_nvidia_devices(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """海光 DCU 的厂商、后端与架构必须原样穿过宿主边界。"""
    from src.apps.node_manager.node_client import mig_inventory

    captured: dict[str, object] = {}

    def enqueue(**kwargs: object) -> str:
        captured.update(kwargs)
        return 'task-2'

    monkeypatch.setattr(mig_inventory.TaskQueue, 'enqueue', enqueue)
    await mig_inventory.handle_upload_mig_inventory(_consumer('node-dcu'), _hygon_payload('node-dcu'))

    accelerator = captured['payload']['accelerators'][0]  # type: ignore[index]
    assert accelerator['vendor'] == 'Hygon'
    assert accelerator['accelerator_backend'] == 'hip'
    assert accelerator['architecture'] == 'BW'
    assert accelerator['sdk_family'] == 'dtk'
    assert accelerator['compute_capability'] == '0x6320'
    assert accelerator['memory_total_mib'] == 65520
    assert accelerator['mig_mode'] == ''
    assert accelerator['slices'] == []


@pytest.mark.asyncio
async def test_upload_inventory_omits_vendor_fields_when_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """未携带厂商字段的 NVIDIA 清单不应被写入空厂商键。"""
    from src.apps.node_manager.node_client import mig_inventory

    captured: dict[str, object] = {}
    monkeypatch.setattr(mig_inventory.TaskQueue, 'enqueue', lambda **kwargs: captured.update(kwargs) or 'task-3')

    await mig_inventory.handle_upload_mig_inventory(_consumer('node-1'), _payload('node-1'))

    accelerator = captured['payload']['accelerators'][0]  # type: ignore[index]
    assert 'vendor' not in accelerator
    assert 'accelerator_backend' not in accelerator


@pytest.mark.asyncio
async def test_upload_inventory_rejects_non_string_vendor_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """厂商元数据类型错误必须在协议边界拒绝，不得隐式转换。"""
    from src.apps.node_manager.node_client import mig_inventory

    warnings: list[str] = []
    monkeypatch.setattr(mig_inventory.Log, 'warning', warnings.append)
    payload = _hygon_payload('node-dcu')
    payload['gpus'][0]['vendor'] = 42  # type: ignore[index]

    await mig_inventory.handle_upload_mig_inventory(_consumer('node-dcu'), payload)

    assert warnings
    assert 'vendor' in warnings[0]


@pytest.mark.asyncio
async def test_upload_inventory_rejects_overlong_vendor_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """厂商元数据超长必须拒绝，避免下游存储被撑爆。"""
    from src.apps.node_manager.node_client import mig_inventory

    warnings: list[str] = []
    monkeypatch.setattr(mig_inventory.Log, 'warning', warnings.append)
    payload = _hygon_payload('node-dcu')
    payload['gpus'][0]['architecture'] = 'x' * 65  # type: ignore[index]

    await mig_inventory.handle_upload_mig_inventory(_consumer('node-dcu'), payload)

    assert warnings
    assert 'architecture' in warnings[0]
