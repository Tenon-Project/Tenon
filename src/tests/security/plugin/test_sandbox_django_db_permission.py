"""沙箱导入策略测试 — database.* 权限不解锁原始 Django ORM。

插件做数据库工作必须走 SDK 数据库助手或宿主端口适配器。
``database.read`` / ``database.write`` 只授权这些受控能力，
不得据此直接导入 ``django.db``。
"""
from __future__ import annotations

from src.apps.plugin.core.sandbox import _plugin_import_guard


def test_django_db_blocked_with_database_write():
    """持有 database.write 权限也不能导入 django.db。"""
    assert _plugin_import_guard._is_public_internal_import('django.db', ['database.write']) is False


def test_django_db_blocked_with_database_read():
    """持有 database.read 权限也不能导入 django.db。"""
    assert _plugin_import_guard._is_public_internal_import('django.db', ['database.read']) is False


def test_django_db_transaction_blocked_with_database_write():
    """持有 database.write 权限也不能导入 django.db.transaction。"""
    assert _plugin_import_guard._is_public_internal_import('django.db.transaction', ['database.write']) is False


def test_django_db_models_blocked_with_database_write():
    """持有 database.write 权限也不能导入 django.db.models。"""
    assert _plugin_import_guard._is_public_internal_import('django.db.models', ['database.write']) is False


def test_django_db_blocked_without_any_database_permission():
    """无数据库权限或仅有缓存权限时同样拒绝 django.db 导入。"""
    assert _plugin_import_guard._is_public_internal_import('django.db', []) is False
    assert _plugin_import_guard._is_public_internal_import('django.db.transaction', ['cache.read']) is False


def test_django_cache_blocked_even_with_cache_permissions():
    """即便持有缓存权限也不得直接导入 django.core.cache。"""
    assert _plugin_import_guard._is_public_internal_import('django.core.cache', ['cache.read']) is False
    assert _plugin_import_guard._is_public_internal_import('django.core.cache', ['cache.read', 'cache.write']) is False


def test_other_sensitive_paths_still_blocked_even_with_database_write():
    """数据库类权限不解锁其他敏感模块黑名单。"""
    # 以下模块仍受 sensitive 黑名单保护，数据库类权限不应解锁它们：
    # 依次为 apps.plugin.models、apps.setting、apps.permission_manager、apps.audit
    assert _plugin_import_guard._is_public_internal_import('src.apps.plugin.models', ['database.write']) is False
    assert _plugin_import_guard._is_public_internal_import('src.apps.setting', ['database.write']) is False
    assert _plugin_import_guard._is_public_internal_import('src.apps.permission_manager', ['database.write']) is False
    assert _plugin_import_guard._is_public_internal_import('src.apps.audit', ['database.write']) is False


def test_django_utils_still_freely_allowed():
    """Django 工具模块属于白名单，无须任何权限即可导入。"""
    # 该包在 SAFE_DJANGO_PATHS 白名单内，无须任何权限
    assert _plugin_import_guard._is_public_internal_import('django.utils.timezone', []) is True


# RestrictedPython 属性 guard 只允许显式映射载荷，插件不能借此进行对象反射。


def test_restricted_attribute_guard_allows_declared_mapping_values_only():
    """属性代理放行已声明映射中的普通键。"""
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
                    """冻结数据载体，用于验证守卫下反射可用。"""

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
    """插件自身代码不得用 __dict__ 等属性做反射。"""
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
