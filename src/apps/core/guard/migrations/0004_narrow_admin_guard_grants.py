"""收窄内置 admin 组的 Guard 权限。

方案要求 ``guard.policy.manage`` / ``guard.review_degraded`` /
``guard.break_glass`` 仅限超级管理员。此前升级迁移给 admin 组补种了
``guard.*`` 通配节点，会让管理员实际获得这些能力；本迁移把 admin 组替换为
显式的最小集，已有管理员对显式节点的调整保持不变。
"""
from __future__ import annotations

from django.db import migrations
from django.db.models import F


ADMIN_GUARD_NODES = (
    "guard.center.access",
    "guard.review",
    "guard.history.read_all",
    "guard.grant.manage",
)


def narrow_admin_guard_nodes(apps, schema_editor) -> None:
    """删除 admin 组的 guard 通配节点并补上显式最小集。"""
    PermissionGroup = apps.get_model("permission_manager", "PermissionGroup")
    GroupPermissionNode = apps.get_model("permission_manager", "GroupPermissionNode")
    group = PermissionGroup.objects.filter(key="admin").first()
    if group is None:
        return
    removed, _ = GroupPermissionNode.objects.filter(
        group=group,
        node="guard.*",
        context_hash="global",
    ).delete()
    created_any = False
    for node in ADMIN_GUARD_NODES:
        _, created = GroupPermissionNode.objects.get_or_create(
            group=group,
            node=node,
            context_hash="global",
            defaults={"value": True, "contexts": {}},
        )
        created_any = created_any or created
    if removed or created_any:
        PermissionGroup.objects.filter(id=group.id).update(revision=F("revision") + 1)


def keep_narrowed_grants(apps, schema_editor) -> None:
    """回滚不恢复 guard 通配授权。"""
    return None


class Migration(migrations.Migration):
    """收窄管理员 guard 通配授权为精确权限节点。"""

    dependencies = [
        ("core_guard", "0003_seed_guard_permission_nodes"),
        ("permission_manager", "0020_userpermissionrevision_permissioncachestate_version_and_more"),
    ]

    operations = [
        migrations.RunPython(narrow_admin_guard_nodes, keep_narrowed_grants),
    ]
