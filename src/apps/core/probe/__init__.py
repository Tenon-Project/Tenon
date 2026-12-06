"""中立外部探测能力。

宿主内需要发起 HTTP / TCP / ICMP / DNS / TLS 连通性探测的调用方统一使用本包，
不要各自实现 SSRF 校验与套接字管理。
"""

from src.apps.core.probe.executor import (
    DEFAULT_PROBE_USER_AGENT,
    MAX_PROBE_RESPONSE_BYTES,
    execute_probe,
    validate_target_for_egress,
)

__all__ = [
    "DEFAULT_PROBE_USER_AGENT",
    "MAX_PROBE_RESPONSE_BYTES",
    "execute_probe",
    "validate_target_for_egress",
]
