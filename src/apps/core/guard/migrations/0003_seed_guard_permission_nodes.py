"""为既有部署补种 Guard 权限节点。

首装与 ``admin permissions sync`` 会按 DEFAULT_GROUPS 重建默认节点；本迁移
只处理升级场景：给已存在的 user/admin 组补上 Guard 节点，不覆盖管理员对其
他节点的调整。新鲜数据库没有这些组时什么也不做，由安装管线负责。
"""
from __future__ import annotations

from django.db import migrations
from django.db.models import F


def seed_guard_nodes(apps, schema_editor) -> None:
    """补种 user 与 admin 组的 Guard 默认节点。"""
    PermissionGroup = apps.get_model("permission_manager", "PermissionGroup")
    GroupPermissionNode = apps.get_model("permission_manager", "GroupPermissionNode")
    targets = (
        ("user", "guard.center.access"),
        ("admin", "guard.center.access"),
        ("admin", "guard.review"),
        ("admin", "guard.history.read_all"),
        ("admin", "guard.grant.manage"),
    )
    for group_key, node in targets:
        group = PermissionGroup.objects.filter(key=group_key).first()
        if group is None:
            continue
        _, created = GroupPermissionNode.objects.get_or_create(
            group=group,
            node=node,
            context_hash="global",
            defaults={"value": True, "contexts": {}},
        )
        if created:
            PermissionGroup.objects.filter(id=group.id).update(revision=F("revision") + 1)


def unseed_guard_nodes(apps, schema_editor) -> None:
    """回滚时保留节点，避免删除管理员可能随后调整过的授权。"""
    return None


class Migration(migrations.Migration):
    """为既有部署补种 Guard 默认权限节点。"""

    dependencies = [
        ("core_guard", "0002_guardconfirmation_uniq_guard_confirmation_automation_idempotency_and_more"),
        ("permission_manager", "0020_userpermissionrevision_permissioncachestate_version_and_more"),
    ]

    operations = [
        migrations.RunPython(seed_guard_nodes, unseed_guard_nodes),
    ]
