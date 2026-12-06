from unittest import TestCase

from src.apps.screen.hooks.registry import ScreenHookRegistry


class TestScreenHookRegistry(TestCase):
    def setUp(self):
        ScreenHookRegistry().clear()

    def test_register_hook(self):
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-a', 'transform_data', lambda x: x)
        hooks = registry.get_hooks_by_type('transform_data')
        assert len(hooks) == 1
        assert hooks[0]['plugin_id'] == 'plugin-a'

    def test_get_hooks_by_type_sorted(self):
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-b', 'inject_panel', {'action': 'add'})
        registry.register_hook('plugin-a', 'inject_panel', {'action': 'hide'})
        hooks = registry.get_hooks_by_type('inject_panel')
        assert hooks[0]['plugin_id'] == 'plugin-b'
        assert hooks[1]['plugin_id'] == 'plugin-a'

    def test_unregister_plugin(self):
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-a', 'transform_data', lambda x: x)
        registry.unregister_plugin('plugin-a')
        hooks = registry.get_hooks_by_type('transform_data')
        assert len(hooks) == 0

    def test_multiple_plugins_same_type(self):
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-a', 'inject_panel', {'action': 'add', 'id': 'a'})
        registry.register_hook('plugin-b', 'inject_panel', {'action': 'add', 'id': 'b'})
        registry.register_hook('plugin-c', 'inject_panel', {'action': 'hide', 'target': 'cpu'})
        hooks = registry.get_hooks_by_type('inject_panel')
        assert len(hooks) == 3
