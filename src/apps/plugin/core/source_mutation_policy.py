"""敏感 Git 变更端口的额外宿主授权。

清单审批仍是强制项。第二份独立存储的宿主授权
保留原有的精确所有者限制并支持撤销；
任何清单、SDK 参数或插件数据操作都不能签发宿主授权。
"""
from __future__ import annotations


def require_source_mutation_owner(owner_plugin_id: str, operation: str) -> None:
    """校验指定插件对指定 Git 变更操作持有宿主所有者授权。

    Args:
        owner_plugin_id: 授权所有者的插件标识。
        operation: 变更操作类型，仅允许 edit_text 或 add_files。

    Raises:
        PermissionError: 参数非法、授权表不可用或未命中宿主授权。
    """
    if (type(owner_plugin_id) is not str or not owner_plugin_id
            or type(operation) is not str or operation not in {"edit_text", "add_files"}):
        raise PermissionError("Invalid source mutation grant")
    from src.apps.plugin.core.sandbox import host_runtime_context, trusted_internal_imports

    try:
        with trusted_internal_imports(), host_runtime_context():
            from src.apps.plugin.models import PluginSourceMutationGrant
            allowed = PluginSourceMutationGrant.objects.filter(
                owner_plugin_id=owner_plugin_id, operation=operation).exists()
    except Exception as exc:
        raise PermissionError("Source mutation host grant unavailable") from exc
    if not allowed:
        raise PermissionError("Source mutation requires a host owner grant")
