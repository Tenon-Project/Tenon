"""节点遥测上行载荷的结构、未知字段、上限与数值范围校验测试。"""

from src.apps.node_manager.services.telemetry_schemas import parse_telemetry_payload


def _valid_payload() -> dict:
    """构造一份六族遥测齐全且类型合法的载荷。"""
    return {
        'cpu': {'usage': 50, 'core_usage': [40]},
        'memory': {'total': 1024, 'used': 512},
        'swap': {'total': 512, 'used': 128},
        'disk': {'partition_list': [], 'io': {'read_bytes': 1, 'write_bytes': 2}},
        'network': {'io': {'eth0': {'bytes_sent': 3, 'bytes_recv': 4}}},
        'loadavg': [1.0, 0.8, 0.5],
    }


def test_node_telemetry_rejects_malformed_network_and_loadavg_values():
    """网卡对象与负载平均值类型错误时逐字段报错。"""
    payload = _valid_payload()
    payload['network']['io']['eth0'] = 'not-an-interface-object'
    payload['loadavg'] = [1.0, 'not-a-number', 0.5]

    _, errors = parse_telemetry_payload(payload)

    assert 'network.io.eth0 必须是对象' in errors
    assert 'loadavg.load5 必须是数字' in errors


def test_node_telemetry_rejects_unknown_fields_at_every_level():
    """每一层嵌套出现未知字段都会被拒绝。"""
    payload = _valid_payload()
    payload['unexpected'] = True
    payload['cpu']['unexpected'] = True
    payload['network']['io']['eth0']['unexpected'] = True

    _, errors = parse_telemetry_payload(payload)

    assert 'payload 包含未知字段: unexpected' in errors
    assert 'cpu 包含未知字段: unexpected' in errors
    assert 'network.io.eth0 包含未知字段: unexpected' in errors


def test_node_telemetry_rejects_collection_larger_than_hard_limit():
    """每核使用率数组超过硬上限时被拒绝。"""
    payload = _valid_payload()
    payload['cpu']['core_usage'] = [10] * 4097

    _, errors = parse_telemetry_payload(payload)

    assert 'cpu.core_usage 数量超过上限 4096' in errors


def test_node_telemetry_rejects_values_outside_tdengine_bigint_range():
    """超出 TDengine BIGINT 范围的数值被逐字段拒绝。"""
    payload = _valid_payload()
    oversized = 1 << 63
    payload['memory']['total'] = oversized
    payload['memory']['used'] = oversized
    payload['disk']['io']['read_bytes'] = oversized
    payload['network']['io']['eth0']['bytes_sent'] = oversized

    _, errors = parse_telemetry_payload(payload)

    assert 'memory.total 超出 BIGINT 范围' in errors
    assert 'memory.used 超出 BIGINT 范围' in errors
    assert 'disk.io.read_bytes 超出 BIGINT 范围' in errors
    assert 'eth0.bytes_sent 超出 BIGINT 范围' in errors


def test_node_telemetry_rejects_missing_required_measurements():
    """缺失必需的度量字段时报出逐字段缺失错误。"""
    payload = _valid_payload()
    del payload['cpu']['usage']
    del payload['memory']['total']
    del payload['disk']['io']['write_bytes']

    _, errors = parse_telemetry_payload(payload)

    assert 'cpu.usage 缺失' in errors
    assert 'memory.total 缺失' in errors
    assert 'disk.io.write_bytes 缺失' in errors


def test_node_telemetry_accepts_repeated_device_with_distinct_mount_points():
    """同一块设备可以多次出现（bind mount / 同一文件系统多挂载点）。

    真机（容器内 bind 挂载 NVIDIA 驱动文件）会为多个挂载点重复上报同一
    /dev/md0p2；旧规则按 device 判重会整包丢弃遥测，导致该节点没有任何运行数据。
    """
    payload = _valid_payload()
    payload['disk']['partition_list'] = [
        {'device': '/dev/md0p2', 'mount_point': '/usr/bin/nvidia-smi', 'fs_type': 'xfs', 'total': 100, 'used': 10},
        {'device': '/dev/md0p2', 'mount_point': '/usr/bin/nvidia-debugdump', 'fs_type': 'xfs', 'total': 100, 'used': 10},
        {'device': '/dev/md0p2', 'mount_point': '/usr/bin/nvidia-persistenced', 'fs_type': 'xfs', 'total': 100, 'used': 10},
    ]

    _, errors = parse_telemetry_payload(payload)

    assert errors == []


def test_node_telemetry_rejects_duplicate_mount_point():
    """同一挂载点重复上报才是真正的重复条目。"""
    payload = _valid_payload()
    payload['disk']['partition_list'] = [
        {'device': '/dev/sda1', 'mount_point': '/data', 'fs_type': 'xfs', 'total': 100, 'used': 10},
        {'device': '/dev/sdb1', 'mount_point': '/data', 'fs_type': 'xfs', 'total': 100, 'used': 10},
    ]

    _, errors = parse_telemetry_payload(payload)

    assert 'disk.partition_list[1].mount_point 重复: /data' in errors
