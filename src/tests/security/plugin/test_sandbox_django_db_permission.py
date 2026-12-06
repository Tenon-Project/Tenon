"""Sandbox import policy tests — database.* does not unlock raw Django ORM.

Plugins must use the SDK database helpers or host port adapters for database
work. ``database.read`` / ``database.write`` authorizes those controlled
capabilities; it must not permit direct imports of ``django.db``.
"""
from __future__ import annotations

from src.apps.plugin.core.sandbox import _plugin_import_guard


def test_django_db_blocked_with_database_write():
    assert _plugin_import_guard._is_public_internal_import('django.db', ['database.write']) is False


def test_django_db_blocked_with_database_read():
    assert _plugin_import_guard._is_public_internal_import('django.db', ['database.read']) is False


def test_django_db_transaction_blocked_with_database_write():
    assert _plugin_import_guard._is_public_internal_import('django.db.transaction', ['database.write']) is False


def test_django_db_models_blocked_with_database_write():
    assert _plugin_import_guard._is_public_internal_import('django.db.models', ['database.write']) is False


def test_django_db_blocked_without_any_database_permission():
    assert _plugin_import_guard._is_public_internal_import('django.db', []) is False
    assert _plugin_import_guard._is_public_internal_import('django.db.transaction', ['cache.read']) is False


def test_django_cache_blocked_even_with_cache_permissions():
    assert _plugin_import_guard._is_public_internal_import('django.core.cache', ['cache.read']) is False
    assert _plugin_import_guard._is_public_internal_import('django.core.cache', ['cache.read', 'cache.write']) is False


def test_other_sensitive_paths_still_blocked_even_with_database_write():
    # apps.plugin.models / apps.setting / apps.permission_manager / apps.audit
    # 仍受 sensitive 黑名单保护，database.* 权限不应解锁它们。
    assert _plugin_import_guard._is_public_internal_import('src.apps.plugin.models', ['database.write']) is False
    assert _plugin_import_guard._is_public_internal_import('src.apps.setting', ['database.write']) is False
    assert _plugin_import_guard._is_public_internal_import('src.apps.permission_manager', ['database.write']) is False
    assert _plugin_import_guard._is_public_internal_import('src.apps.audit', ['database.write']) is False


def test_django_utils_still_freely_allowed():
    # django.utils 在 SAFE_DJANGO_PATHS 白名单，无须任何权限
    assert _plugin_import_guard._is_public_internal_import('django.utils.timezone', []) is True


# RestrictedPython 属性 guard 只允许显式映射载荷，插件不能借此进行对象反射。


def test_restricted_attribute_guard_allows_declared_mapping_values_only():
    from src.apps.plugin.core.sandbox import plugin_guarded_attribute

    assert plugin_guarded_attribute({'state': 'ready'}, 'state') == 'ready'


def test_nested_runtime_guards_do_not_stack_attribute_wrappers():
    """多个插件调用重叠时，stdlib dataclass 反射不能被旧守卫误拦截。"""
    from dataclasses import dataclass

    from src.apps.plugin.core.sandbox import (
        enter_plugin_context,
        exit_plugin_context,
        runtime_guard,
    )

    token = enter_plugin_context('test-plugin', ['database.read'], '/tmp/test', False)
    try:
        with runtime_guard():
            with runtime_guard():
                @dataclass(frozen=True)
                class Payload:
                    value: int

                assert Payload(3).value == 3
    finally:
        exit_plugin_context(token)


def test_runtime_guard_wrappers_preserve_inactive_host_frame_semantics():
    """守卫退出后，宿主 globals/eval 必须继续读取真实调用帧。"""
    from src.apps.plugin.core.sandbox import runtime_guard

    with runtime_guard():
        pass

    local_marker = 17
    assert globals()['__name__'] == __name__
    assert eval('local_marker') == 17


def test_plugin_code_dict_access_still_blocked():
    """Security: plugin's own code must NOT be able to use __dict__ for reflection."""
    import pytest

    from src.apps.plugin.core.sandbox import plugin_guarded_attribute

    for attribute_name in ('__dict__', '__class__', '__globals__'):
        with pytest.raises(AttributeError):
            plugin_guarded_attribute({}, attribute_name)


def test_unknown_caller_globals_conservative_block():
    """未知对象不得作为 RestrictedPython 属性代理的输入。"""
    import pytest

    from src.apps.plugin.core.sandbox import plugin_guarded_attribute

    with pytest.raises(AttributeError):
        plugin_guarded_attribute(object(), 'public')
