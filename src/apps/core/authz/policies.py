"""访问策略契约：资源类型、操作与权限码的映射声明。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AccessPolicy:
    """单条访问策略：某资源类型的某操作对应哪个权限码。"""

    resource_type: str
    action: str
    permission_code: str
    hide_on_denied: bool = False

