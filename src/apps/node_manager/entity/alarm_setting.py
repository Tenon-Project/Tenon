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
    if unit in NETWORK_RATE_UNIT_FACTORS:
        return unit
    return NETWORK_RATE_UNIT_DEFAULT


def network_rate_to_bytes(value, unit: str | None) -> int | None:
    if value is None:
        return None
    factor = NETWORK_RATE_UNIT_FACTORS[normalize_network_rate_unit(unit)]
    return int(round(float(value) * factor))


class AlarmSetting:
    enable: bool = None
    delay_seconds: int = None
    interval: int = None
    cpu = None
    memory = None
    network = None
    disk: list[disk] = []

    def __init__(self, enable, delay_seconds, interval, cpu, memory, network, disk):
        self.enable = enable
        self.delay_seconds = delay_seconds
        self.interval = interval
        self.cpu = cpu
        self.memory = memory
        self.network = network
        self.disk = disk


class cpu:
    enable: bool = None
    threshold: int = None

    def __init__(self, enable, threshold):
        self.enable = enable
        self.threshold = threshold

    def is_enable(self):
        return bool(self.enable and self.threshold)


class memory:
    enable: bool = None
    threshold: int = None

    def __init__(self, enable, threshold):
        self.enable = enable
        self.threshold = threshold

    def is_enable(self):
        return bool(self.enable and self.threshold)


class network:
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
        self.enable = enable
        self.send_threshold = send_threshold
        self.send_threshold_unit = normalize_network_rate_unit(send_threshold_unit)
        self.receive_threshold = receive_threshold
        self.receive_threshold_unit = normalize_network_rate_unit(receive_threshold_unit)

    def is_enable(self):
        return bool(self.enable and self.send_threshold and self.receive_threshold)


class disk:
    device: str = None
    threshold: int = None

    def __init__(self, device, threshold):
        self.device = device
        self.threshold = threshold

    def is_enable(self):
        return bool(self.device and self.threshold)
