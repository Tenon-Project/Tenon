"""插件 manifest 默认角色授权：校验、规范化与落库。

插件只能把**自己命名空间**（``plugin.<plugin_id>.*``）下的权限节点声明为
内置权限组的默认授权，避免借默认授权越权拿到宿主或其他插件的能力。
落库只作用于内置组，且只增补不删除管理员手工配置。
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from django.db import transaction
from django.db.models import F

from src.plugin_sdk import Log

__all__ = [
    'apply_default_role_grants',
    'normalize_default_role_grants',
]

_MAX_ROLES = 8
_MAX_NODES_PER_ROLE = 200
_ROLE_KEY_PATTERN = re.compile(r'^[a-z][a-z0-9_-]{0,63}$')


def normalize_default_role_grants(
    plugin_id: str,
    raw: object,
) -> dict[str, tuple[str, ...]]:
    """校验并规范化 manifest 的 ``default_role_grants``。

    Args:
        plugin_id: 插件 ID，用于限制授权节点必须属于本插件命名空间。
        raw: manifest 原始值，形如 ``{"user": ["plugin.x.a.read"]}``。

    Returns:
        角色 key 到去重节点表达式的映射；未声明时返回空字典。

    Raises:
        ValueError: 结构、角色 key 或节点命名空间不合法时抛出。
    """
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError('default_role_grants 必须是角色到节点列表的映射')
    if len(raw) > _MAX_ROLES:
        raise ValueError(f'default_role_grants 最多声明 {_MAX_ROLES} 个角色')
    prefix = f'plugin.{plugin_id}.'
    result: dict[str, tuple[str, ...]] = {}
    for role, nodes in raw.items():
        role_key = str(role or '').strip()
        if not _ROLE_KEY_PATTERN.match(role_key):
            raise ValueError(f'无效的默认授权角色 key: {role_key!r}')
        if not isinstance(nodes, (list, tuple)):
            raise ValueError(f'default_role_grants.{role_key} 必须是节点列表')
        if len(nodes) > _MAX_NODES_PER_ROLE:
            raise ValueError(
                f'default_role_grants.{role_key} 最多声明 {_MAX_NODES_PER_ROLE} 个节点'
            )
        normalized: list[str] = []
        for node in nodes:
            expression = str(node or '').strip()
            if not expression:
                continue
            if not expression.startswith(prefix):
                raise ValueError(
                    f'默认授权节点必须属于插件自身命名空间 {prefix}: {expression}'
                )
            if expression not in normalized:
                normalized.append(expression)
        if normalized:
            result[role_key] = tuple(normalized)
    return result


def apply_default_role_grants(plugin_id: str, raw: object) -> int:
    """把插件声明的默认授权写入内置权限组。

    仅增补缺失节点；未知或非内置角色只告警跳过。写入后推进权限组 revision
    并在事务提交后清理权限缓存。

    Args:
        plugin_id: 插件 ID。
        raw: manifest 的 ``default_role_grants`` 原始值。

    Returns:
        新增的权限节点数量。
    """
    grants = normalize_default_role_grants(plugin_id, raw)
    if not grants:
        return 0

    from src.apps.permission_manager.models import GroupPermissionNode, PermissionGroup

    created_count = 0
    with transaction.atomic():
        for role_key, nodes in grants.items():
            group = PermissionGroup.objects.filter(key=role_key, builtin=True).first()
            if group is None:
                Log.debug(
                    f'[PluginDefaultGrants] 插件 {plugin_id} 的默认授权角色不存在或非内置组: {role_key}'
                )
                continue
            group_created = False
            existing = set(GroupPermissionNode.objects.filter(
                group=group, node__in=nodes, context_hash='global',
            ).values_list('node', flat=True))
            for node in nodes:
                if node in existing:
                    continue
                _, created = GroupPermissionNode.objects.get_or_create(
                    group=group,
                    node=node,
                    context_hash='global',
                    defaults={'value': True, 'contexts': {}},
                )
                if created:
                    created_count += 1
                    group_created = True
            if group_created:
                PermissionGroup.objects.filter(id=group.id).update(revision=F('revision') + 1)
        if created_count:
            from src.apps.auth.service import invalidate_all

            transaction.on_commit(invalidate_all)
    return created_count
