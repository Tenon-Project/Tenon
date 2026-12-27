from unittest import TestCase

from src.apps.screen.hooks.registry import ScreenHookRegistry


class TestScreenHookRegistry(TestCase):
    """测试 ``ScreenHookRegistry`` 的注册、排序与注销功能。"""

    def setUp(self):
        """每个用例前清空单例注册中心中的 Hook。"""
        ScreenHookRegistry().clear()

    def test_register_hook(self):
        """验证注册单个 Hook 后可按类型查询到记录。"""
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-a', 'transform_data', lambda x: x)
        hooks = registry.get_hooks_by_type('transform_data')
        assert len(hooks) == 1
        assert hooks[0]['plugin_id'] == 'plugin-a'

    def test_get_hooks_by_type_sorted(self):
        """验证按类型查询返回结果依启用时间排序。"""
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-b', 'inject_panel', {'action': 'add'})
        registry.register_hook('plugin-a', 'inject_panel', {'action': 'hide'})
        hooks = registry.get_hooks_by_type('inject_panel')
        assert hooks[0]['plugin_id'] == 'plugin-b'
        assert hooks[1]['plugin_id'] == 'plugin-a'

    def test_unregister_plugin(self):
        """验证注销插件会移除该插件注册的全部 Hook。"""
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-a', 'transform_data', lambda x: x)
        registry.unregister_plugin('plugin-a')
        hooks = registry.get_hooks_by_type('transform_data')
        assert len(hooks) == 0

    def test_multiple_plugins_same_type(self):
        """验证多个插件可同时注册同类型 Hook。"""
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-a', 'inject_panel', {'action': 'add', 'id': 'a'})
        registry.register_hook('plugin-b', 'inject_panel', {'action': 'add', 'id': 'b'})
        registry.register_hook('plugin-c', 'inject_panel', {'action': 'hide', 'target': 'cpu'})
        hooks = registry.get_hooks_by_type('inject_panel')
        assert len(hooks) == 3
