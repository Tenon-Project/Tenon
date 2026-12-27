"""节点告警设置实体：CPU、内存、网络、磁盘等告警域的开关与阈值。"""
from __future__ import annotations

NETWORK_RATE_UNIT_CHOICES = (
    ("B/s", "B/s"),
    ("KiB/s", "KiB/s"),
    ("MiB/s", "MiB/s"),
    ("GiB/s", "GiB/s"),
    ("TiB/s", "TiB/s"),
)

NETWORK_RATE_UNIT_FACTORS = {
    "B/s": 1,
    "KiB/s": 1024,
    "MiB/s": 1024 ** 2,
    "GiB/s": 1024 ** 3,
    "TiB/s": 1024 ** 4,
}

NETWORK_RATE_UNIT_DEFAULT = "B/s"


def normalize_network_rate_unit(unit: str | None) -> str:
    """把速率单位归一化为受支持的值，非法或缺省时返回默认单位。

    Args:
        unit: 待归一化的速率单位字符串。

    Returns:
        受支持的单位；无法识别时返回 ``NETWORK_RATE_UNIT_DEFAULT``。
    """
    if unit in NETWORK_RATE_UNIT_FACTORS:
        return unit
    return NETWORK_RATE_UNIT_DEFAULT


def network_rate_to_bytes(value, unit: str | None) -> int | None:
    """把带单位的速率值换算为字节每秒的整数。

    Args:
        value: 速率数值，None 原样返回。
        unit: 速率单位，非法值按默认单位处理。

    Returns:
        四舍五入后的字节每秒整数；``value`` 为 None 时返回 None。
    """
    if value is None:
        return None
    factor = NETWORK_RATE_UNIT_FACTORS[normalize_network_rate_unit(unit)]
    return int(round(float(value) * factor))


class AlarmSetting:
    """节点告警设置聚合：CPU、内存、网络、磁盘各告警域的配置。"""

    enable: bool = None
    delay_seconds: int = None
    interval: int = None
    cpu = None
    memory = None
    network = None
    disk: list[disk] = []

    def __init__(self, enable, delay_seconds, interval, cpu, memory, network, disk):
        """保存告警总开关、延迟、检查间隔与各告警域配置。"""
        self.enable = enable
        self.delay_seconds = delay_seconds
        self.interval = interval
        self.cpu = cpu
        self.memory = memory
        self.network = network
        self.disk = disk


class cpu:
    """CPU 告警配置：启用开关与使用率阈值。"""

    enable: bool = None
    threshold: int = None

    def __init__(self, enable, threshold):
        """保存 CPU 告警开关与使用率阈值。"""
        self.enable = enable
        self.threshold = threshold

    def is_enable(self):
        """判断 CPU 告警是否生效（开关与阈值均已设置）。"""
        return bool(self.enable and self.threshold)


class memory:
    """内存告警配置：启用开关与使用率阈值。"""

    enable: bool = None
    threshold: int = None

    def __init__(self, enable, threshold):
        """保存内存告警开关与使用率阈值。"""
        self.enable = enable
        self.threshold = threshold

    def is_enable(self):
        """判断内存告警是否生效（开关与阈值均已设置）。"""
        return bool(self.enable and self.threshold)


class network:
    """网络告警配置：启用开关与发送/接收速率阈值（含单位）。"""

    enable: bool = None
    send_threshold: int = None
    send_threshold_unit: str = None
    receive_threshold: int = None
    receive_threshold_unit: str = None

    def __init__(
        self,
        enable,
        send_threshold,
        receive_threshold,
        send_threshold_unit=NETWORK_RATE_UNIT_DEFAULT,
        receive_threshold_unit=NETWORK_RATE_UNIT_DEFAULT,
    ):
        """保存网络告警配置，并把发送/接收速率单位归一化为受支持值。"""
        self.enable = enable
        self.send_threshold = send_threshold
        self.send_threshold_unit = normalize_network_rate_unit(send_threshold_unit)
        self.receive_threshold = receive_threshold
        self.receive_threshold_unit = normalize_network_rate_unit(receive_threshold_unit)

    def is_enable(self):
        """判断网络告警是否生效（开关与收发两个阈值均已设置）。"""
        return bool(self.enable and self.send_threshold and self.receive_threshold)


class disk:
    """磁盘告警配置：设备名与使用率阈值。"""

    device: str = None
    threshold: int = None

    def __init__(self, device, threshold):
        """保存磁盘告警的设备名与使用率阈值。"""
        self.device = device
        self.threshold = threshold

    def is_enable(self):
        """判断磁盘告警是否生效（设备名与阈值均已设置）。"""
        return bool(self.device and self.threshold)
