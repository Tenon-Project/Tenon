"""受管插件启动与流使用的仅宿主侧持久化保护栅栏。"""
from __future__ import annotations

import re

from src.apps.plugin.core.realtime_stream_policy import StreamPolicyError, StreamPolicySet


def _stored_fingerprints(value: object) -> frozenset[str]:
    """校验已存储的契约指纹列表格式合法并转为冻结集合。"""
    if (type(value) is not list or len(value) > 64 or
        any(type(item) is not str or not re.fullmatch(r"[0-9a-f]{64}", item) for item in value) or
        len(set(value)) != len(value)):
        raise StreamPolicyError("stored stream authorization contract is invalid")
    return frozenset(value)


def persist_stream_contract(policy: StreamPolicySet) -> None:
    """原子化接纳首个编译声明与单调递增的新增声明。

    拒绝移除或替换，即使经历进程重启或热重载也是如此。
    刻意的策略迁移需要显式的宿主侧生命周期处理，
    而不允许源码发现静默覆盖保护契约。

    Args:
        policy: 已编译的流策略集合。

    Raises:
        StreamPolicyError: 受管插件记录缺失，或声明被移除/变更。
    """
    from django.db import transaction
    from src.apps.plugin.models import Plugin, PluginStreamAuthorizationContract

    candidate = policy.contract_fingerprints()
    with transaction.atomic():
        plugin = Plugin.objects.select_for_update().filter(name=policy.plugin_id).first()
        if plugin is None:
            raise StreamPolicyError("managed plugin record unavailable")
        contract = PluginStreamAuthorizationContract.objects.filter(plugin=plugin).first()
        if contract is None:
            if candidate:
                PluginStreamAuthorizationContract.objects.create(plugin=plugin, fingerprints=list(candidate))
            return
        previous = _stored_fingerprints(contract.fingerprints)
        if not previous.issubset(candidate):
            raise StreamPolicyError("protected stream declaration removed or changed; explicit migration required")
        if previous != frozenset(candidate):
            contract.fingerprints = list(candidate)
            contract.save(update_fields=["fingerprints"])


def assert_stream_contract_current(policy: StreamPolicySet) -> None:
    """当受管插件或策略被替换时，跨进程一致地拒绝放行（fail closed）。

    Args:
        policy: 待核对的已编译流策略集合。

    Raises:
        StreamPolicyError: 插件未启用、持久化契约变更或不可用。
    """
    from src.apps.plugin.models import Plugin

    try:
        row = Plugin.objects.filter(name=policy.plugin_id).values_list(
            "status", "stream_authorization_contract__fingerprints").first()
        if row is None or row[0] != "enabled":
            raise StreamPolicyError("plugin stream owner is not enabled")
        stored = frozenset() if row[1] is None else _stored_fingerprints(row[1])
        if stored != frozenset(policy.contract_fingerprints()):
            raise StreamPolicyError("persisted stream authorization contract changed")
    except StreamPolicyError:
        raise
    except Exception as exc:
        raise StreamPolicyError("persisted stream authorization contract unavailable") from exc
