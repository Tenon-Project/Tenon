"""插件管理命令的声明校验与受控执行。"""

from __future__ import annotations

import importlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError


_COMMAND_NAME_RE = re.compile(r'^[a-z][a-z0-9_]{0,79}$')
_COMMAND_MODULE_PREFIX = 'backend.management.commands.'


def _management_command_plugin(plugin: object) -> object:
    """Expose an SDK service to plugin code while preserving legacy plugin objects."""
    try:
        return plugin.sdk_service
    except AttributeError:
        return plugin


@dataclass(frozen=True)
class PluginManagementCommandDefinition:
    """插件清单中声明的单个管理命令。"""

    name: str
    module: str
    description_zh_cn: str
    description_en_us: str


def normalize_management_command_definitions(
    value: object,
) -> tuple[PluginManagementCommandDefinition, ...]:
    """严格校验插件管理命令清单并返回冻结定义。"""
    if value in (None, ''):
        return ()
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise ValueError('插件 management_commands 必须是列表')
    normalized: list[PluginManagementCommandDefinition] = []
    seen_names: set[str] = set()
    for item in value:
        if not isinstance(item, Mapping):
            raise ValueError('management_commands 项必须是对象')
        unknown_fields = set(item.keys()) - {'name', 'module', 'description'}
        if unknown_fields:
            raise ValueError(f'management_commands 包含未知字段: {sorted(unknown_fields)}')
        name = str(item.get('name') or '').strip()
        if not _COMMAND_NAME_RE.fullmatch(name):
            raise ValueError(f'无效的插件管理命令名称: {name}')
        if name in seen_names:
            raise ValueError(f'重复的插件管理命令名称: {name}')
        seen_names.add(name)
        module = str(item.get('module') or '').strip()
        expected_module = f'{_COMMAND_MODULE_PREFIX}{name}'
        if module != expected_module:
            raise ValueError(
                f'插件管理命令 {name} module 必须为 {expected_module}'
            )
        description = item.get('description')
        if not isinstance(description, Mapping):
            raise ValueError(f'插件管理命令 {name} 必须声明双语 description')
        description_zh_cn = str(description.get('zh-CN') or '').strip()
        description_en_us = str(
            description.get('en-US') or description.get('en') or ''
        ).strip()
        if not description_zh_cn or not description_en_us:
            raise ValueError(f'插件管理命令 {name} description 必须包含 zh-CN 和 en-US')
        normalized.append(PluginManagementCommandDefinition(
            name=name,
            module=module,
            description_zh_cn=description_zh_cn,
            description_en_us=description_en_us,
        ))
    return tuple(normalized)


def get_management_command_definition(
    manifest: Mapping[str, object],
    command_name: str,
) -> PluginManagementCommandDefinition:
    """从插件清单解析指定管理命令，不允许约定外模块。"""
    normalized_name = str(command_name or '').strip()
    for definition in normalize_management_command_definitions(
        manifest.get('management_commands')
    ):
        if definition.name == normalized_name:
            return definition
    raise CommandError(f'插件未声明管理命令: {normalized_name}')


def execute_plugin_management_command(
    *,
    manager: object,
    plugin_id: str,
    command_name: str,
    command_args: tuple[str, ...],
    stdout: object,
    stderr: object,
) -> object:
    """仅执行已启用插件清单中显式声明的管理命令。"""
    from src.apps.plugin.models import Plugin

    normalized_plugin_id = str(plugin_id or '').strip()
    plugin_row = Plugin.objects.filter(name=normalized_plugin_id).first()
    if plugin_row is None or plugin_row.status != 'enabled':
        raise CommandError(f'插件未启用: {normalized_plugin_id}')

    registry = manager.registry
    plugin = registry.get_plugin(normalized_plugin_id)
    loader = manager._loader
    loaded_info = loader.get_loaded_plugin(normalized_plugin_id)
    if plugin is None or not isinstance(loaded_info, Mapping):
        plugin = manager.load_plugin(normalized_plugin_id)
        loaded_info = loader.get_loaded_plugin(normalized_plugin_id)
    if not isinstance(loaded_info, Mapping):
        raise CommandError(f'插件未加载: {normalized_plugin_id}')
    manifest = loaded_info.get('manifest')
    if not isinstance(manifest, Mapping):
        raise CommandError(f'插件清单不可用: {normalized_plugin_id}')
    definition = get_management_command_definition(manifest, command_name)
    module_path = f'plugins.{normalized_plugin_id}.{definition.module}'
    module = importlib.import_module(module_path)
    command_class = module.Command
    if not isinstance(command_class, type) or not issubclass(command_class, BaseCommand):
        raise CommandError(f'插件管理命令类型无效: {definition.name}')
    command = command_class()
    command.plugin = _management_command_plugin(plugin)
    command.plugin_id = normalized_plugin_id
    return call_command(
        command,
        *command_args,
        stdout=stdout,
        stderr=stderr,
    )


__all__ = (
    'PluginManagementCommandDefinition',
    'execute_plugin_management_command',
    'get_management_command_definition',
    'normalize_management_command_definitions',
)
