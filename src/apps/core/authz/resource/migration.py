"""从历史 Group_User_Permission 与 GroupAccessPolicy 幂等迁移至 ResourceGrant。"""
from __future__ import annotations

from django.db import IntegrityError, transaction

from src.apps.core.authz.resource.cache import invalidate_resource_authz_cache

MIGRATION_FLAG_KEY = "authz.legacy_group_policies_migrated_v1"


def _weekday_bitmask(obj) -> int:
    """把对象上的 monday..sunday 布尔字段编码为星期位掩码（bit0=周一）。"""
    bits = 0
    for idx, attr in enumerate(("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")):
        if bool(getattr(obj, attr, False)):
            bits |= 1 << idx
    return bits


def _lock_migration_flag(settings_model):
    """建立并锁定一次性迁移标记行，使并发的首次迁移串行化。

    标记行不存在时 ``select_for_update`` 无法锁定任何行，因此必须先补建标记行再取行锁，
    否则两个同时启动的进程会各自执行迁移。

    Args:
        settings_model: 系统设置模型类。
    Returns:
        已加行锁的标记行。
    """
    settings_model.objects.get_or_create(key=MIGRATION_FLAG_KEY, defaults={"value": "0"})
    try:
        return settings_model.objects.select_for_update().get(key=MIGRATION_FLAG_KEY)
    except settings_model.DoesNotExist:
        try:
            settings_model.objects.get_or_create(key=MIGRATION_FLAG_KEY, defaults={"value": "0"})
        except IntegrityError:
            pass
        return settings_model.objects.select_for_update().get(key=MIGRATION_FLAG_KEY)


def migrate_legacy_group_policies_to_resource_grants() -> dict[str, int]:
    """将历史 GroupAccessPolicy 与 Group_User_Permission 幂等迁移为 ResourceGrant。

    - 映射为 ``cluster_operator`` 角色模板（兼容原有集群访问+节点运维能力）；
    - 保留原星期 bitmask 与起止时间；若全周无时间限制则 ``schedule_enabled=False``；
    - 幂等去重：相同 ``(user, node_group, role_template, weekdays, start_time, end_time)`` 不重复创建；
    - 每轮都会撤销失去历史规则来源的排班授权，保证历史规则删除后授权同步失效。

    Returns:
        含 ``migrated_v1``、``migrated_legacy`` 与 ``revoked_orphaned`` 计数的字典。
    """
    from src.apps.group.manager.models import GroupAccessPolicy, Node_Group
    from src.apps.group.manager.services.group_schedule_grants import revoke_orphaned_schedule_grants
    from src.apps.permission_manager.models import ResourceGrant, ResourceRoleTemplate
    from src.apps.setting.models import Settings

    cluster_op_tpl = ResourceRoleTemplate.objects.filter(key="cluster_operator").first()
    if cluster_op_tpl is None:
        return {"migrated_v1": 0, "migrated_legacy": 0, "revoked_orphaned": 0}

    migrated_v1 = 0
    migrated_legacy = 0

    with transaction.atomic():
        # 一次性迁移标记（先补建再锁定，防并发重复迁移；撤销后重启不会被重新恢复）
        flag_row = _lock_migration_flag(Settings)
        already_migrated = str(flag_row.value or "").strip() == "1"
        if not already_migrated:
            # 1. 迁移 v1 GroupAccessPolicy
            for policy in GroupAccessPolicy.objects.select_related("group", "user").all():
                mask = _weekday_bitmask(policy)
                schedule_enabled = not (mask == 127 and policy.start_time is None and policy.end_time is None)
                _, created = ResourceGrant.objects.get_or_create(
                    principal_type="user",
                    principal_id=policy.user_id,
                    scope_type="node_group",
                    scope_id=str(policy.group_id),
                    effect="allow",
                    role_template=cluster_op_tpl,
                    schedule_enabled=schedule_enabled,
                    weekdays=mask if schedule_enabled else 127,
                    start_time=policy.start_time if schedule_enabled else None,
                    end_time=policy.end_time if schedule_enabled else None,
                    defaults={
                        "permission_codes": [],
                        "note": "migrated_from_group_access_policy",
                    },
                )
                if created:
                    migrated_v1 += 1

            # 2. 迁移历史 Group_User_Permission (Node_Group.user_permission M2M)
            for group in Node_Group.objects.prefetch_related("user_permission__user_list").all():
                for perm in group.user_permission.all():
                    mask = _weekday_bitmask(perm)
                    schedule_enabled = not (mask == 127 and perm.start_time is None and perm.end_time is None)
                    for user in perm.user_list.all():
                        _, created = ResourceGrant.objects.get_or_create(
                            principal_type="user",
                            principal_id=user.id,
                            scope_type="node_group",
                            scope_id=str(group.id),
                            effect="allow",
                            role_template=cluster_op_tpl,
                            schedule_enabled=schedule_enabled,
                            weekdays=mask if schedule_enabled else 127,
                            start_time=perm.start_time if schedule_enabled else None,
                            end_time=perm.end_time if schedule_enabled else None,
                            defaults={
                                "permission_codes": [],
                                "note": "migrated_from_legacy_group_user_permission",
                            },
                        )
                        if created:
                            migrated_legacy += 1

            Settings.objects.filter(key=MIGRATION_FLAG_KEY).update(value="1")
            if migrated_v1 or migrated_legacy:
                transaction.on_commit(invalidate_resource_authz_cache)

        # 历史规则删除后，迁出的排班授权必须同步失效（页面上删除规则即为真实撤销）
        revoked = revoke_orphaned_schedule_grants()

    return {
        "migrated_v1": migrated_v1,
        "migrated_legacy": migrated_legacy,
        "revoked_orphaned": revoked,
    }
