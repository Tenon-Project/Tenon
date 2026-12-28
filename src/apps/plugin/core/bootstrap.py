"""内置认证适配器自举。

供系统启动同步（``apps.install.services.system_sync``）与首装安装管线
（``apps.install.api.initializer``）共用：把发行包信任清单内的内置认证
适配器插件（如 ``2fa-totp``、``captcha-traditional``）自动置为启用状态，
使全新部署在首次登录前即具备验证码 / 2FA 能力。
"""

from __future__ import annotations

from src.util.logger import Log


def enable_builtin_auth_adapters() -> int:
    """启用宿主信任清单内的内置认证适配器插件，返回本次新启用的数量。

    仅当插件同时满足以下条件时才会被自动启用：

    - 名称位于随发行包交付的受控策略注册表（``trusted_builtin_plugin_ids``）；
    - manifest 声明 ``bootstrap_auth_adapter=True``；
    - 清单校验状态为 ``valid``；
    - 当前尚未启用。

    授权集为「YAML 声明权限 ∪ manifest 声明的审批项（含 API v2 结构化
    能力）∪ 既有授权」的并集：与手动启用路径的批准口径一致，保证适配器
    在随后的插件加载阶段不会因必要权限未审批而被自动禁用（fresh 部署
    首登前的 2FA / 验证码能力依赖这一点）。

    伪造 ``bootstrap_auth_adapter`` 标志的第三方插件不会被自动启用或授权
    （见 ``tests/security/test_builtin_auth_adapter_bootstrap.py``）。

    Returns:
        本次新启用的插件数量；幂等调用重复执行时为 0。
    """
    from src.apps.plugin.core.runtime_profiles import trusted_builtin_plugin_ids
    from src.apps.plugin.models import Plugin as PluginModel
    from src.apps.plugin.permissions import get_manifest_approval_ids

    enabled_count = 0
    for plugin in PluginModel.objects.filter(
        name__in=trusted_builtin_plugin_ids(),
        manifest__bootstrap_auth_adapter=True,
        validation_status='valid',
    ):
        if plugin.status == 'enabled':
            continue
        manifest = plugin.manifest if isinstance(plugin.manifest, dict) else {}
        all_perms = list(dict.fromkeys(
            (plugin.permissions or [])
            + [identifier for identifier in get_manifest_approval_ids(manifest)
               if ":restricted_count:" not in identifier]
            + (plugin.approved_permissions or [])
        ))
        plugin.status = 'enabled'
        plugin.approved_permissions = all_perms
        plugin.sandbox_confirmed = True
        plugin.save(update_fields=['status', 'approved_permissions', 'sandbox_confirmed'])
        enabled_count += 1
    if enabled_count:
        Log.success(f"内置认证适配器已启用: {enabled_count} 个")
    return enabled_count
