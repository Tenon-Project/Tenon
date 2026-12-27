"""权限目录只读辅助函数（已移除旧版 groupPermission 兼容适配器）。"""
from __future__ import annotations

from src.apps.permission_manager.models import PermissionCode, PermissionGroup


def get_all_permission_items() -> list[str]:
    """返回全部启用中的权限编码（按编码升序排列）。

    Returns:
        启用中的权限编码字符串列表。
    """
    return list(PermissionCode.objects.filter(active=True).values_list("code", flat=True).order_by("code"))


def get_all_permission_item_info() -> list[dict]:
    """返回全部启用中权限编码的完整字段字典列表。

    Returns:
        按编码排序的 PermissionCode 字典列表。
    """
    return list(PermissionCode.objects.filter(active=True).values().order_by("code"))


def get_all_permission_group_name() -> list[str]:
    """返回全部启用中权限组的名称（按权重降序排列）。

    Returns:
        启用中的权限组名称列表。
    """
    return list(PermissionGroup.objects.filter(disable=False).values_list("name", flat=True).order_by("-weight", "id"))
