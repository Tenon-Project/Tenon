"""插件启用前的审批状态准备（测试共用）。

``enable_plugin`` 会校验数据库里记录的 ``approved_permissions``，而
``register``（``_sync_manifest_to_db``）会把该字段**收缩到
``get_manifest_approval_ids`` 的交集**。于是「先写全量审批 → 再 register」的
顺序会丢掉权限，后续 enable 就失败；参数化用例复用同一插件行时尤其容易踩到。

正确做法是每次都完整重写审批/协议/沙箱确认状态，本模块把这一动作集中一处，
避免各测试文件各写一份顺序不同的实现。
"""
from __future__ import annotations

from pathlib import Path

__all__ = ['prepare_plugin_row', 'resolve_plugin_dir']


def resolve_plugin_dir(plugin_id: str) -> Path:
    """在全部插件根（含分组嵌套）中定位插件目录。

    Args:
        plugin_id: 插件目录名。

    Returns:
        插件目录绝对路径。

    Raises:
        LookupError: 全部插件根中都没有该插件。
    """
    from src.tests.plugin_modules import resolve_plugin_dir as _resolve

    return _resolve(plugin_id)


def prepare_plugin_row(
    manager: object, manifest: dict[str, object], dir_name: str,
) -> object:
    """幂等写入插件行的审批、协议与沙箱确认状态，并把状态置为 disabled。

    先同步 manifest（拿到稳定的插件行），再覆盖审批与协议字段，避免
    ``_sync_manifest_to_db`` 的收缩逻辑把本次审批裁掉。

    Args:
        manager: 宿主 ``plugin_manager``。
        manifest: 该插件的 effective manifest。
        dir_name: 插件目录名。

    Returns:
        更新后的插件行对象。
    """
    from src.apps.plugin.core.loader import normalize_plugin_agreements
    from src.apps.plugin.permissions import get_manifest_approval_ids

    approval_ids = get_manifest_approval_ids(manifest)
    plugin = manager._sync_manifest_to_db(
        manifest,
        dir_name,
        sandbox_disabled=manifest.get('disable_sandbox', False),
        approved_permissions_override=approval_ids,
    )
    plugin.approved_permissions = approval_ids
    plugin.accepted_agreements = {
        agreement['id']: agreement.get('version', '1')
        for agreement in normalize_plugin_agreements(manifest.get('agreements', []))
        if agreement.get('required') is not False
    }
    plugin.sandbox_confirmed = True
    plugin.status = 'disabled'
    plugin.error_message = ''
    plugin.save(update_fields=[
        'approved_permissions', 'accepted_agreements', 'sandbox_confirmed',
        'status', 'error_message',
    ])
    return plugin
