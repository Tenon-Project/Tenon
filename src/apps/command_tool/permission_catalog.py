from __future__ import annotations

from functools import lru_cache
from typing import TYPE_CHECKING, Any

from django.apps import apps

from src.apps.core.modules.registry import ModuleManifestRegistry

if TYPE_CHECKING:
    from src.apps.permission_manager.models import PermissionCode


@lru_cache(maxsize=1)
def _registry() -> ModuleManifestRegistry:
    return ModuleManifestRegistry()


def _permission_model():
    return apps.get_model("permission_manager", "PermissionCode")


def _collect_manifest_permissions() -> tuple[list[dict[str, Any]], set[str]]:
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
