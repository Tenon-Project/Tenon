"""插件加载期静态扫描与清单定义同步的测试。

覆盖扫描缓存的复用与容量上限、YAML 标签拒绝、发现即禁用、
权限目录同步的写放大控制、通配权限修复，
以及清单定义批量同步的查询上限、冲突拒绝与回滚重试。
"""
import ast
import os
from collections import OrderedDict
from unittest.mock import patch

import pytest
import yaml

from src.apps.plugin.core.manager import plugin_manager
from src.apps.plugin.core.sandbox import PluginSandbox


def test_scan_reuses_only_unchanged_source_and_policy(tmp_path):
    """源码与策略都没变时复用扫描结果，改动或语法错误立即重扫。"""
    backend = tmp_path / 'backend'
    backend.mkdir()
    path = backend / 'main.py'
    path.write_text('import asyncio\n')
    scan = PluginSandbox().validate_plugin_code
    with patch.object(ast, 'parse', wraps=ast.parse) as parse:
        assert not scan(tmp_path, ['runtime.async'])
        assert parse.call_count == 1
        assert not scan(tmp_path, ['runtime.async'])
        assert parse.call_count == 1
        assert scan(tmp_path, [])
        original = path.stat()
        path.write_text('import socket \n')
        os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
        assert scan(tmp_path, ['runtime.async'])
        path.write_text('code = "import socket"\nexec(code)')
        assert any('socket' in warning for warning in scan(tmp_path, []))
        path.write_text('def broken(')
        assert any('语法错误' in warning for warning in scan(tmp_path, []))


def test_manifest_rejects_python_tags(tmp_path):
    """清单中的 Python 对象标签被 YAML 解析器拒绝。"""
    (tmp_path / 'plugin.yaml').write_text('id: !!python/object:builtins.dict {}')
    with pytest.raises(yaml.constructor.ConstructorError):
        plugin_manager._loader.load_manifest(str(tmp_path))


def test_scan_cache_is_bounded_and_never_masks_read_errors(tmp_path, monkeypatch):
    """扫描缓存有容量上限，且不会掩盖读取失败。"""
    backend = tmp_path / 'backend'
    backend.mkdir()
    path = backend / 'main.py'
    sandbox = PluginSandbox()
    monkeypatch.setattr(sandbox, '_clean_scans', OrderedDict())
    monkeypatch.setattr(sandbox, '_scan_capacity', 2)
    for version in range(4):
        path.write_text(f'x = {version}')
        assert not sandbox.validate_plugin_code(tmp_path)
    assert len(sandbox._clean_scans) == 2
    # 读取失败必须报为不通过，不能沿用旧的成功缓存。
    with patch('builtins.open', side_effect=PermissionError):
        assert sandbox.validate_plugin_code(tmp_path)


@pytest.mark.django_db
def test_discovered_plugin_remains_disabled(tmp_path, settings, monkeypatch):
    """扫描发现的插件保持禁用状态，且不会被重复加载。"""
    from src.apps.plugin.models import Plugin

    settings.PLUGINS_DIR = str(tmp_path)
    settings.BUILTIN_PLUGINS_DIR = str(tmp_path / 'empty')
    directory = tmp_path / 'scan-disabled'
    directory.mkdir()
    (directory / 'plugin.yaml').write_text(
        'id: scan-disabled\nname: Sample\nversion: 1.0.0\napi_version: 2\nsdk_version: ^4.0\n'
    )
    monkeypatch.setattr(plugin_manager, '_register_dynamic_urls', lambda: None)
    monkeypatch.setattr(plugin_manager, '_sync_agent_tools', lambda: None)
    with patch.object(plugin_manager._loader, 'load_plugin') as load:
        for _ in range(2):
            plugin_manager.load_all_plugins()
            assert Plugin.objects.get(name='scan-disabled').status == 'disabled'
        load.assert_not_called()


@pytest.mark.django_db
def test_unchanged_permission_catalog_skips_writes(django_assert_max_num_queries):
    """权限目录未变化时不产生写操作；显式改动后被修复。"""
    from src.apps.permission_manager.models import PermissionCode
    from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService

    seed = PermissionSeedService()
    seed.sync_tables(apply_default_groups=False)
    code = next(iter(seed._registry.permission_codes() - {'*'}))
    stamps = dict(PermissionCode.objects.values_list('code', 'updated_at'))
    assert '*' in stamps
    before = PermissionCode.objects.get(code=code)
    stamp = before.updated_at
    with django_assert_max_num_queries(50):
        seed.sync_tables(apply_default_groups=False)
    before.refresh_from_db()
    assert before.updated_at == stamp
    assert dict(PermissionCode.objects.values_list('code', 'updated_at')) == stamps
    PermissionCode.objects.filter(code=code).update(active=False)
    seed.sync_tables(apply_default_groups=False)
    before.refresh_from_db()
    assert before.active and before.updated_at > stamp


@pytest.mark.django_db
def test_custom_catalog_repairs_wildcard_once():
    """自定义目录下一次修复被改动的通配权限，之后不再重复写。"""
    from src.apps.core.modules.registry import ModuleManifestRegistry
    from src.apps.permission_manager.models import PermissionCode
    from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService

    seed = PermissionSeedService(ModuleManifestRegistry(manifests=()))
    seed.sync_tables(apply_default_groups=False)
    wildcard = PermissionCode.objects.get(code='*')
    PermissionCode.objects.filter(pk=wildcard.pk).update(active=False, risk_level='read')
    seed.sync_tables(apply_default_groups=False)
    wildcard.refresh_from_db()
    assert wildcard.active and wildcard.risk_level == 'danger'
    stamp = wildcard.updated_at
    seed.sync_tables(apply_default_groups=False)
    wildcard.refresh_from_db()
    assert wildcard.updated_at == stamp


@pytest.mark.django_db
def test_audit_case_change_keeps_only_the_current_action_active():
    """审计动作大小写变更时只保留当前一项为激活。"""
    from src.apps.plugin.core import definitions
    from src.apps.plugin.models import Plugin

    owner = Plugin.objects.create(name='audit-owner')
    for action in ('Read', 'read', 'Read'):
        definitions.sync_manifest_definitions(owner.name, {
            'permissions': ['audit.define'],
            'audit_actions': [{'action': action, 'description': action}],
        })
        current = owner.audit_action_definitions.get(active=True)
        assert (current.action, current.description) == (action, action)


@pytest.mark.django_db
def test_definition_sync_queries_are_bounded(django_assert_max_num_queries):
    """清单定义同步的查询次数受上限约束。"""
    from src.apps.plugin.core import definitions
    from src.apps.plugin.models import Plugin

    owner = Plugin.objects.create(name='scan-owner')
    manifest = {
        'permissions': ['audit.define', 'permission.define', 'setting.define'],
        'settings': [{'key': f'key{i}', 'default': 'value'} for i in range(30)],
        'permission_nodes': [{'permission': f'read{i}'} for i in range(30)],
        'audit_actions': [{'action': f'read{i}'} for i in range(30)],
    }
    definitions.sync_manifest_definitions(owner.name, manifest)
    definitions.invalidate_manifest_sync_cache(owner.name)
    with django_assert_max_num_queries(20):
        definitions.sync_manifest_definitions(owner.name, manifest)
    assert owner.audit_action_definitions.filter(active=True).count() == 30
    assert owner.permission_definitions.filter(active=True).count() == 30
    assert owner.setting_definitions.filter(active=True).count() == 30


@pytest.mark.django_db
def test_batch_sync_rejects_foreign_setting():
    """设置键被其他插件占用时整批拒绝，不影响既有定义。"""
    from src.apps.plugin.core import definitions
    from src.apps.plugin.models import Plugin, PluginSettingDefinition

    owner = Plugin.objects.create(name='sync-owner')
    other = Plugin.objects.create(name='sync-other')
    PluginSettingDefinition.objects.create(plugin=other, key='plugin.sync-owner.taken', label='Other')
    manifest = {'permissions': ['setting.define'], 'settings': [{'key': 'ok'}, {'key': 'taken'}]}
    with pytest.raises(definitions.PluginDefinitionError):
        definitions.sync_manifest_definitions(owner.name, manifest)
    assert not owner.setting_definitions.exists()
    assert other.setting_definitions.get().label == 'Other'


@pytest.mark.django_db
def test_batch_sync_rolls_back_settings_on_invalid_permission_and_allows_retry():
    """权限非法时设置写入整体回滚，修正后可重试成功。"""
    from src.apps.plugin.core import definitions
    from src.apps.plugin.models import Plugin
    from src.apps.setting.models import Settings

    owner = Plugin.objects.create(name='retry-owner')
    manifest = {
        'permissions': ['setting.define', 'permission.define'],
        'settings': [{'key': 'flag', 'default': 'ok'}],
        'permission_nodes': [{'permission': 'plugin.other.read'}],
    }
    with pytest.raises(definitions.PluginDefinitionError, match='命名空间'):
        definitions.sync_manifest_definitions(owner.name, manifest)
    assert not owner.setting_definitions.exists()
    assert not Settings.objects.filter(key='plugin.retry-owner.flag').exists()
    manifest['permission_nodes'] = [{'permission': 'read'}]
    definitions.sync_manifest_definitions(owner.name, manifest)
    assert Settings.objects.get(key='plugin.retry-owner.flag').value == 'ok'
    assert owner.permission_definitions.get().permission == 'plugin.retry-owner.read'


@pytest.mark.django_db
def test_default_grants_preserve_explicit_denial():
    """默认授权不覆盖已有的显式拒绝。"""
    from src.apps.permission_manager.models import GroupPermissionNode, PermissionGroup
    from src.apps.plugin.core.default_role_grants import apply_default_role_grants

    group = PermissionGroup.objects.create(key='reviewer', name='Reviewer', builtin=True)
    node = GroupPermissionNode.objects.create(
        group=group, node='plugin.grant-owner.read', value=False, context_hash='global', contexts={},
    )
    assert apply_default_role_grants('grant-owner', {'reviewer': [node.node]}) == 0
    node.refresh_from_db()
    assert node.value is False
