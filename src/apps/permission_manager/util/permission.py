"""权限目录只读辅助函数（已移除旧版 groupPermission 兼容适配器）。"""
from __future__ import annotations

from src.apps.permission_manager.models import PermissionCode, PermissionGroup


def get_all_permission_items() -> list[str]:
    return list(PermissionCode.objects.filter(active=True).values_list("code", flat=True).order_by("code"))


def get_all_permission_item_info() -> list[dict]:
    return list(PermissionCode.objects.filter(active=True).values().order_by("code"))


def get_all_permission_group_name() -> list[str]:
    return list(PermissionGroup.objects.filter(disable=False).values_list("name", flat=True).order_by("-weight", "id"))
