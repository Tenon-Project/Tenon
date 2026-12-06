"""节点上报加速器清单的宿主协议处理器。"""
from __future__ import annotations

from collections.abc import Mapping

from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log


ACCELERATOR_INVENTORY_TASK_TYPE = 'node.accelerator_inventory.publish'
_MAX_ACCELERATORS = 128
_MAX_SLICES_PER_ACCELERATOR = 128
_GPU_FIELDS = frozenset({
    'gpu_uuid', 'gpu_index', 'name', 'memory_total_mib', 'mig_mode', 'slices',
})
# 非 NVIDIA 厂商的加速器元数据；缺省即视为未声明，供调度器区分厂商语义。
_GPU_OPTIONAL_TEXT_FIELDS = {
    'vendor': 64,
    'accelerator_backend': 64,
    'architecture': 64,
    'generation': 64,
    'sdk_family': 64,
    'sdk_version': 64,
    'compute_capability': 64,
    'driver_version': 64,
}
_GPU_ALLOWED_FIELDS = _GPU_FIELDS | frozenset(_GPU_OPTIONAL_TEXT_FIELDS)
_SLICE_FIELDS = frozenset({
    'slice_uuid', 'parent_gpu_uuid', 'gpu_index', 'gi_id', 'ci_id', 'profile',
    'memory_size_mib', 'compute_slices',
})


def _node_uuid_from(consumer: object, data: Mapping[str, object]) -> str:
    """从认证会话优先解析节点 UUID，拒绝仅信任调用方字段。"""
    value = consumer._node_client__node_uuid
    if not value:
        scope = consumer.scope or {}
        if isinstance(scope, Mapping):
            value = scope.get('node_uuid')
    if not value:
        value = data.get('node_uuid')
    return str(value or '').strip()


def _normalize_integer(value: object, field_name: str) -> int:
    """将节点上报数值收敛为非负整数。"""
    if isinstance(value, bool):
        raise ValueError(f'{field_name} 必须是非负整数')
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f'{field_name} 必须是非负整数') from exc
    if result < 0:
        raise ValueError(f'{field_name} 必须是非负整数')
    return result


def _normalize_inventory(raw_gpus: object) -> list[dict[str, object]]:
    """验证并标准化节点 GPU/MIG 清单，拒绝未知字段。"""
    if not isinstance(raw_gpus, list):
        raise ValueError('gpus 必须是数组')
    if len(raw_gpus) > _MAX_ACCELERATORS:
        raise ValueError(f'gpus 数量超过上限 {_MAX_ACCELERATORS}')
    normalized: list[dict[str, object]] = []
    for index, raw_gpu in enumerate(raw_gpus):
        if not isinstance(raw_gpu, Mapping):
            raise ValueError(f'gpus[{index}] 必须是对象')
        unknown_gpu_fields = set(raw_gpu) - _GPU_ALLOWED_FIELDS
        if unknown_gpu_fields:
            raise ValueError(f'gpus[{index}] 包含未知字段: {sorted(unknown_gpu_fields)}')
        accelerator_id = str(raw_gpu.get('gpu_uuid') or '').strip()
        if not accelerator_id or len(accelerator_id) > 128:
            raise ValueError(f'gpus[{index}].gpu_uuid 格式非法')
        name = str(raw_gpu.get('name') or 'unknown').strip() or 'unknown'
        if len(name) > 120:
            raise ValueError(f'gpus[{index}].name 过长')
        slices = raw_gpu.get('slices') or []
        if not isinstance(slices, list) or len(slices) > _MAX_SLICES_PER_ACCELERATOR:
            raise ValueError(f'gpus[{index}].slices 格式非法')
        normalized_slices: list[dict[str, object]] = []
        for slice_index, raw_slice in enumerate(slices):
            if not isinstance(raw_slice, Mapping):
                raise ValueError(f'gpus[{index}].slices[{slice_index}] 必须是对象')
            unknown_slice_fields = set(raw_slice) - _SLICE_FIELDS
            if unknown_slice_fields:
                raise ValueError(
                    f'gpus[{index}].slices[{slice_index}] 包含未知字段: {sorted(unknown_slice_fields)}'
                )
            slice_uuid = str(raw_slice.get('slice_uuid') or '').strip()
            profile = str(raw_slice.get('profile') or '').strip()
            if not slice_uuid or not profile or len(slice_uuid) > 128 or len(profile) > 64:
                raise ValueError(f'gpus[{index}].slices[{slice_index}] 标识非法')
            normalized_slices.append({
                'slice_uuid': slice_uuid,
                'profile': profile,
                'memory_size_mib': _normalize_integer(
                    raw_slice.get('memory_size_mib'),
                    f'gpus[{index}].slices[{slice_index}].memory_size_mib',
                ),
            })
        mig_mode = str(raw_gpu.get('mig_mode') or '').strip().lower()
        if mig_mode not in {'', 'enabled', 'disabled'}:
            raise ValueError(f'gpus[{index}].mig_mode 非法')
        normalized_gpu = {
            'gpu_uuid': accelerator_id,
            'name': name,
            'memory_total_mib': _normalize_integer(raw_gpu.get('memory_total_mib'), f'gpus[{index}].memory_total_mib'),
            'mig_mode': mig_mode,
            'slices': normalized_slices,
        }
        # 厂商元数据全部可选：缺省不写入，避免给下游制造空值噪音。
        for field, maximum in _GPU_OPTIONAL_TEXT_FIELDS.items():
            if field not in raw_gpu:
                continue
            value = raw_gpu[field]
            if not isinstance(value, str) or len(value) > maximum:
                raise ValueError(f'gpus[{index}].{field} 格式非法')
            normalized_gpu[field] = value.strip()
        normalized.append(normalized_gpu)
    return normalized


async def handle_upload_mig_inventory(consumer: object, data: Mapping[str, object]) -> None:
    """校验节点硬件清单后入队通用事件；不直接调用任何业务插件。"""
    if not isinstance(data, Mapping):
        Log.warning('node:upload_mig_inventory: payload 必须是对象')
        return
    node_uuid = _node_uuid_from(consumer, data)
    if not node_uuid:
        Log.warning('node:upload_mig_inventory: node_uuid 缺失')
        return
    try:
        accelerators = _normalize_inventory(data.get('gpus'))
        TaskQueue.enqueue(
            queue='default',
            task_type=ACCELERATOR_INVENTORY_TASK_TYPE,
            payload={
                'node_uuid': node_uuid,
                'accelerators': accelerators,
            },
            idempotency_key=f'node-accelerator-inventory:{node_uuid}',
        )
    except (TypeError, ValueError) as exc:
        Log.warning(f'node:upload_mig_inventory from {node_uuid}: {exc}')
