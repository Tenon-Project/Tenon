"""集群「使用规则」与资源授权事实的统一同步服务。

历史 ``Group_User_Permission`` 规则同时表达两件事：集群访问排班，以及集群通知的值班接收人。
一次性迁移把这些规则投影成 ``ResourceGrant``，因此规则编辑必须继续维护同一份授权事实，
否则页面删掉规则后迁出的授权仍会生效（权限事实分裂）。

本模块提供两个入口：

- :func:`sync_group_schedule_grants`：把接口提交的规则同步为排班授权（新增、删除、时间窗变更）；
- :func:`revoke_orphaned_schedule_grants`：清理已失去历史规则来源的排班授权，供启动期核对使用。
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import time
from typing import Any

from django.db import transaction

from src.apps.core.authz.resource.cache import invalidate_resource_authz_cache
from src.util.logger import Log

#: 由接口写入的排班授权备注
SCHEDULE_GRANT_NOTE = "group_schedule_rule"
#: 一次性迁移写入的排班授权备注（历史规则、历史访问策略）
LEGACY_SCHEDULE_GRANT_NOTES: tuple[str, ...] = (
    "migrated_from_legacy_group_user_permission",
    "migrated_from_group_access_policy",
)
#: 受本模块管理的授权备注集合
MANAGED_SCHEDULE_GRANT_NOTES: tuple[str, ...] = (SCHEDULE_GRANT_NOTE, *LEGACY_SCHEDULE_GRANT_NOTES)
#: 历史规则到资源角色模板的映射，与一次性迁移保持一致
LEGACY_SCHEDULE_ROLE_TEMPLATE = "cluster_operator"

WEEKDAY_VALUES: tuple[str, ...] = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
)
ALL_WEEK_BITMASK = 127

GrantKey = tuple[int, int, time | None, time | None]


def weekday_bitmask_from_week(week: Sequence[Any] | None) -> int:
    """把星期列表转换为 7 位 bitmask。

    Args:
        week: 星期值列表，元素可为 ``"monday"`` 字符串或 ``{"value": "monday"}`` 字典。
    Returns:
        周一为 ``1 << 0``、周日为 ``1 << 6`` 的位掩码。
    """
    bitmask = 0
    for item in week or ():
        value = item.get("value") if isinstance(item, Mapping) else item
        normalized = str(value or "").strip().lower()
        if normalized in WEEKDAY_VALUES:
            bitmask |= 1 << WEEKDAY_VALUES.index(normalized)
    return bitmask


def weekday_bitmask_from_model(rule: Any) -> int:
    """把历史规则模型的星期布尔字段转换为 bitmask。

    Args:
        rule: 含 ``monday``..``sunday`` 布尔字段的历史规则对象。
    Returns:
        星期位掩码。
    """
    bitmask = 0
    for index, field in enumerate(WEEKDAY_VALUES):
        if bool(getattr(rule, field, False)):
            bitmask |= 1 << index
    return bitmask


def normalize_schedule_time(value: Any) -> time | None:
    """把接口或模型给出的时间值归一为 ``datetime.time``。

    Args:
        value: ``datetime.time``、``"HH:MM"``、``"HH:MM:SS"`` 或 ``None``。
    Returns:
        归一后的时间，无法解析时返回 ``None``。
    """
    if value is None or value == "":
        return None
    if isinstance(value, time):
        return value.replace(microsecond=0)
    parts = str(value).strip().split(":")
    if len(parts) < 2:
        return None
    try:
        return time(int(parts[0]), int(parts[1]), int(parts[2]) if len(parts) > 2 else 0)
    except (TypeError, ValueError):
        return None


def _coerce_user_id(raw: Any) -> int | None:
    """从用户 ID 或用户字典中提取用户主键。

    Args:
        raw: 整数/字符串用户 ID，或包含 ``id`` 键的映射。

    Returns:
        正整数用户 ID；无法解析或非正数时返回 ``None``。
    """
    value = raw.get("id") if isinstance(raw, Mapping) else raw
    try:
        user_id = int(value)
    except (TypeError, ValueError):
        return None
    return user_id if user_id > 0 else None


def _desired_grants(rules: Sequence[Mapping[str, Any]]) -> dict[GrantKey, tuple[int, bool]]:
    """把规则列表展开为期望授权映射。

    Args:
        rules: 规则映射序列。

    Returns:
        键为 ``(用户, 星期, 开始, 结束)``、值为 ``(用户ID, 是否启用时间窗)`` 的字典。
    """
    desired: dict[GrantKey, tuple[int, bool]] = {}
    for rule in rules or ():
        weekdays = weekday_bitmask_from_week(rule.get("week"))
        start_time = normalize_schedule_time(rule.get("start_time"))
        end_time = normalize_schedule_time(rule.get("end_time"))
        schedule_enabled = not (
            weekdays == ALL_WEEK_BITMASK and start_time is None and end_time is None
        )
        for raw_user in rule.get("users") or ():
            user_id = _coerce_user_id(raw_user)
            if user_id is None:
                continue
            key: GrantKey = (
                user_id,
                weekdays,
                start_time if schedule_enabled else None,
                end_time if schedule_enabled else None,
            )
            desired[key] = (user_id, schedule_enabled)
    return desired


def _grant_key(grant: Any) -> GrantKey:
    """计算已有授权对应的规则键。

    Args:
        grant: ``ResourceGrant`` 实例。

    Returns:
        用于比对的规则键四元组。
    """
    return (int(grant.principal_id), int(grant.weekdays), grant.start_time, grant.end_time)


def sync_group_schedule_grants(
    group_id: int,
    rules: Sequence[Mapping[str, Any]],
    *,
    actor_id: int | None = None,
) -> dict[str, int]:
    """把集群规则同步为 ``node_group`` 作用域的排班授权。

    提交的规则是集群排班授权的完整期望集合：缺失的规则对应授权被撤销，
    新增或时间窗变更的规则对应授权被创建，未变更的授权保持不变。

    Args:
        group_id: 集群主键。
        rules: 接口提交的规则列表，元素包含 ``week``、``start_time``、``end_time``、``users``。
        actor_id: 执行同步的用户主键，用于记录授权来源；系统同步时为 ``None``。
    Returns:
        含 ``created`` 与 ``revoked`` 计数的字典。
    """
    from src.apps.permission_manager.models import ResourceGrant, ResourceRoleTemplate

    stats = {"created": 0, "revoked": 0}
    role_template = ResourceRoleTemplate.objects.filter(key=LEGACY_SCHEDULE_ROLE_TEMPLATE).first()
    if role_template is None:
        Log.warning(
            f"集群 {group_id} 规则未同步为授权：角色模板 {LEGACY_SCHEDULE_ROLE_TEMPLATE} 不存在"
        )
        return stats

    desired = _desired_grants(rules)
    with transaction.atomic():
        existing = list(
            ResourceGrant.objects.filter(
                scope_type="node_group",
                scope_id=str(group_id),
                principal_type="user",
                effect="allow",
                role_template=role_template,
                note__in=MANAGED_SCHEDULE_GRANT_NOTES,
            )
        )
        stale_ids = [grant.id for grant in existing if _grant_key(grant) not in desired]
        if stale_ids:
            ResourceGrant.objects.filter(id__in=stale_ids).delete()
            stats["revoked"] = len(stale_ids)
        kept = {_grant_key(grant) for grant in existing if grant.id not in set(stale_ids)}
        for key, (user_id, schedule_enabled) in desired.items():
            if key in kept:
                continue
            _, created = ResourceGrant.objects.get_or_create(
                principal_type="user",
                principal_id=user_id,
                scope_type="node_group",
                scope_id=str(group_id),
                effect="allow",
                role_template=role_template,
                schedule_enabled=schedule_enabled,
                weekdays=key[1],
                start_time=key[2] if schedule_enabled else None,
                end_time=key[3] if schedule_enabled else None,
                defaults={
                    "permission_codes": [],
                    "note": SCHEDULE_GRANT_NOTE,
                    "created_by_id": actor_id,
                },
            )
            if created:
                stats["created"] += 1
        if stats["created"] or stats["revoked"]:
            transaction.on_commit(invalidate_resource_authz_cache)
    if stats["created"] or stats["revoked"]:
        Log.info(
            f"集群 {group_id} 规则授权同步完成: 新增 {stats['created']} 条，撤销 {stats['revoked']} 条"
        )
    return stats


def _desired_legacy_keys(group_ids: Sequence[int] | None) -> tuple[set[tuple], set[tuple]]:
    """收集历史规则与历史访问策略当前仍存在的授权键。

    Args:
        group_ids: 限定收集范围的集群 ID 序列；为 ``None`` 时扫描全部集群。

    Returns:
        由历史规则键集合与历史访问策略键集合组成的二元组。
    """
    from src.apps.group.manager.models import GroupAccessPolicy, Node_Group

    legacy_rule_keys: set[tuple] = set()
    legacy_policy_keys: set[tuple] = set()

    groups = Node_Group.objects.all()
    if group_ids is not None:
        groups = groups.filter(id__in=list(group_ids))
    for group in groups.prefetch_related("user_permission__user_list"):
        for rule in group.user_permission.all():
            weekdays = weekday_bitmask_from_model(rule)
            schedule_enabled = not (
                weekdays == ALL_WEEK_BITMASK and rule.start_time is None and rule.end_time is None
            )
            for user in rule.user_list.all():
                legacy_rule_keys.add((
                    int(user.id),
                    str(group.id),
                    weekdays,
                    rule.start_time if schedule_enabled else None,
                    rule.end_time if schedule_enabled else None,
                ))

    policies = GroupAccessPolicy.objects.all()
    if group_ids is not None:
        policies = policies.filter(group_id__in=list(group_ids))
    for policy in policies:
        weekdays = weekday_bitmask_from_model(policy)
        schedule_enabled = not (
            weekdays == ALL_WEEK_BITMASK and policy.start_time is None and policy.end_time is None
        )
        legacy_policy_keys.add((
            int(policy.user_id),
            str(policy.group_id),
            weekdays,
            policy.start_time if schedule_enabled else None,
            policy.end_time if schedule_enabled else None,
        ))

    return legacy_rule_keys, legacy_policy_keys


def revoke_orphaned_schedule_grants(group_ids: Sequence[int] | None = None) -> int:
    """撤销已失去历史规则来源的排班授权。

    仅删除由历史规则或历史访问策略迁移出来、但对应历史行已不存在的授权；
    不会重建管理员在新授权页面主动撤销的授权。

    Args:
        group_ids: 限定核对的集群主键；为 ``None`` 时核对全部集群。
    Returns:
        被撤销的授权数量。
    """
    from src.apps.permission_manager.models import ResourceGrant

    legacy_rule_keys, legacy_policy_keys = _desired_legacy_keys(group_ids)
    desired_by_note = {
        "migrated_from_legacy_group_user_permission": legacy_rule_keys,
        "migrated_from_group_access_policy": legacy_policy_keys,
    }
    grants = ResourceGrant.objects.filter(
        scope_type="node_group",
        principal_type="user",
        effect="allow",
        note__in=LEGACY_SCHEDULE_GRANT_NOTES,
    )
    stale_ids = []
    for grant in grants:
        desired = desired_by_note.get(grant.note, set())
        key = (
            int(grant.principal_id),
            str(grant.scope_id),
            int(grant.weekdays),
            grant.start_time,
            grant.end_time,
        )
        if key not in desired:
            stale_ids.append(grant.id)
    if not stale_ids:
        return 0
    with transaction.atomic():
        ResourceGrant.objects.filter(id__in=stale_ids).delete()
        transaction.on_commit(invalidate_resource_authz_cache)
    Log.info(f"已撤销 {len(stale_ids)} 条失去历史规则来源的集群排班授权")
    return len(stale_ids)
