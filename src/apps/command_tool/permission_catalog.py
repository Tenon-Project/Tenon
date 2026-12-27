from __future__ import annotations

from functools import lru_cache
from typing import TYPE_CHECKING, Any

from django.apps import apps

from src.apps.core.modules.registry import ModuleManifestRegistry

if TYPE_CHECKING:
    from src.apps.permission_manager.models import PermissionCode


@lru_cache(maxsize=1)
def _registry() -> ModuleManifestRegistry:
    """返回缓存的 ModuleManifestRegistry 实例。

    Returns:
        用于读取 manifest 权限声明的单例注册表。
    """
    return ModuleManifestRegistry()


def _permission_model():
    """返回 PermissionCode Django 模型类。

    Returns:
        ``permission_manager.PermissionCode`` 模型类。
    """
    return apps.get_model("permission_manager", "PermissionCode")


def _collect_manifest_permissions() -> tuple[list[dict[str, Any]], set[str]]:
    """收集模块 manifest 中声明的去重权限条目。

    Returns:
        ``(manifest_rows, seen_codes)`` 二元组。
    """
    rows: list[dict[str, Any]] = []
    seen_codes: set[str] = set()
    for manifest in _registry().manifests:
        for spec in manifest.permissions:
            if spec.code in seen_codes:
                continue
            seen_codes.add(spec.code)
            rows.append(
                {
                    "code": spec.code,
                    "moduleId": manifest.module_id,
                    "categoryId": spec.category_id,
                    "labelKey": spec.label_key,
                    "descriptionKey": spec.description_key,
                    "riskLevel": spec.risk_level,
                    "active": None,
                    "synced": False,
                    "source": "manifest",
                    "createdAt": None,
                    "updatedAt": None,
                }
            )
    return rows, seen_codes


def _merge_db_permission(row: dict[str, Any], permission: PermissionCode) -> dict[str, Any]:
    """将数据库持久化元数据合并到 manifest 权限行中。

    Args:
        row: 来自 manifest 或先前查找的基础权限字典。
        permission: 数据库中的 PermissionCode 实例。

    Returns:
        包含合并后权限属性的新字典。
    """
    merged = dict(row)
    merged.update(
        {
            "moduleId": permission.module_id,
            "categoryId": permission.category_id,
            "labelKey": permission.label_key,
            "descriptionKey": permission.description_key,
            "riskLevel": permission.risk_level,
            "active": permission.active,
            "synced": True,
            "source": "both" if row.get("source") == "manifest" else "database",
            "createdAt": permission.created_at,
            "updatedAt": permission.updated_at,
        }
    )
    return merged


def _permission_searchable_text(row: dict[str, Any]) -> str:
    """将可搜索的权限字段拼接并转为小写折叠文本。

    Args:
        row: 权限目录条目字典。

    Returns:
        以空格分隔的 casefold 搜索文本。
    """
    parts = [
        row.get("code"),
        row.get("moduleId"),
        row.get("categoryId"),
        row.get("labelKey"),
        row.get("descriptionKey"),
        row.get("riskLevel"),
        row.get("source"),
    ]
    return " ".join(str(part or "") for part in parts).casefold()


def list_permission_catalog(search: str = "") -> list[dict[str, Any]]:
    """列出合并了模块 manifest 与数据库记录的权限目录。

    Args:
        search: 可选的忽略大小写过滤关键字，匹配全部权限元数据。

    Returns:
        有序的权限目录字典列表。
    """
    manifest_rows, seen_codes = _collect_manifest_permissions()
    PermissionCode = _permission_model()
    db_permissions = PermissionCode.objects.in_bulk(field_name="code")

    rows_by_code: dict[str, dict[str, Any]] = {row["code"]: row for row in manifest_rows}
    for code, permission in db_permissions.items():
        base_row = rows_by_code.get(code)
        if base_row is None:
            rows_by_code[code] = {
                "code": permission.code,
                "moduleId": permission.module_id,
                "categoryId": permission.category_id,
                "labelKey": permission.label_key,
                "descriptionKey": permission.description_key,
                "riskLevel": permission.risk_level,
                "active": permission.active,
                "synced": True,
                "source": "database",
                "createdAt": permission.created_at,
                "updatedAt": permission.updated_at,
            }
            continue
        rows_by_code[code] = _merge_db_permission(base_row, permission)

    ordered_rows = [rows_by_code[row["code"]] for row in manifest_rows if row["code"] in rows_by_code]
    extra_rows = [rows_by_code[code] for code in sorted(rows_by_code.keys() - seen_codes)]
    items = ordered_rows + extra_rows

    if search:
        needle = search.casefold().strip()
        if needle:
            items = [row for row in items if needle in _permission_searchable_text(row)]

    return items
