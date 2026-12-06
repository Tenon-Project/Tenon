"""插件模块角色权限预设声明。"""

from src.apps.core.contracts.modules import PermissionPresetSpec

from src.apps.plugin.permissions import MODULE_ID


PERMISSION_PRESETS = (
    PermissionPresetSpec(
        key="plugin.developer",
        module_id=MODULE_ID,
        label_key="permissionManagement.presets.pluginDeveloper",
        description_key="permissionManagement.presets.pluginDeveloperDesc",
        permission_codes=("plugin.develop",),
        icon="mdi-puzzle-edit-outline",
        order=20,
    ),
)
