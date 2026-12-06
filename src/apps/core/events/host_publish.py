"""宿主向插件 EventBus 发布内置事件的统一入口。

宿主各生命周期点（节点/终端/用户/任务/Playbook/漂移/联邦/文件分发）的
插件总线事件一律经 :func:`host_publish_plugin_event` 发布：

- 事件名必须属于 ``apps.plugin.core.event_bus.BUILTIN_PLUGIN_EVENTS``
  冻结契约（模块级 frozenset，不受 ``register_custom_event`` 运行时
  追加影响）；
- 载荷经 ``util.secret_masking.mask_sensitive_fields`` 脱敏，
  敏感字段名（token/password/secret 等）不随广播外泄；
- 发布失败只记告警日志，绝不阻断宿主主流程（登录、遥测、任务执行等）。

事件名 → 文档叙述载荷 → 发布点 的完整枚举见
``docs/PLUGIN_DEVELOPMENT_GUIDE.md`` 6.1 节，``tests/domain/``
下的契约测试会逐条校验「文档描述过的宿主事件必须有真实发布点」。
"""
from __future__ import annotations

from typing import Any, Mapping

from src.util.logger import Log
from src.util.secret_masking import mask_sensitive_fields

__all__ = ["host_publish_plugin_event"]


def host_publish_plugin_event(name: str, payload: Mapping[str, Any]) -> None:
    """向插件 EventBus 发布一个宿主内置事件（非阻断、脱敏、契约校验）。

    Args:
        name: 内置事件名（须属于 ``BUILTIN_PLUGIN_EVENTS`` 冻结契约）。
        payload: 事件载荷；敏感字段（token/password/secret 等）自动脱敏。

    Raises:
        ValueError: 事件名不在内置契约内（编程错误，调用方必须修正）。

    其他异常（总线丢弃、运行时状态异常等）只记告警日志后返回，
    防止事件机制反过来拖垮宿主主流程。
    """
    from src.apps.plugin.core.event_bus import BUILTIN_PLUGIN_EVENTS, EventBus

    if name not in BUILTIN_PLUGIN_EVENTS:
        raise ValueError(f"事件名不在宿主内置事件契约内: {name!r}")
    try:
        EventBus().publish_sync(name, mask_sensitive_fields(dict(payload)))
    except Exception as exc:  # 发布失败不得阻断宿主主流程
        Log.warning(f"宿主插件事件发布失败 {name}: {exc}")
