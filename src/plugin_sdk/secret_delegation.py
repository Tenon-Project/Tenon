"""通用 Secret 委托返回 DTO。

该类型位于 SDK 边界，使插件可以安全消费宿主签发的一次性委托，
而无需导入宿主的 Django/插件端口实现。
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class SecretDelegationLease:
    """宿主签发的一次性 Secret 委托租约。"""

    token: str
    issuer_plugin_id: str
    target_plugin_id: str
    target_namespace: str
    target_key: str
    purpose: str
    expires_at: int


__all__ = ["SecretDelegationLease"]
