from src.apps.screen.hooks.processor import process_screen_data, resolve_panel_layout, resolve_stat_layout
from src.apps.screen.hooks.types import PanelAction, StatAction, PanelHookConfig, StatHookConfig


class TestProcessScreenData:
    """测试 ``process_screen_data`` 的数据转换链与字段保留行为。"""

    def test_transform_data_chain(self):
        """验证多个 ``transform_data`` Hook 按顺序链式生效。"""
        from src.apps.screen.hooks.registry import ScreenHookRegistry
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-a', 'transform_data', lambda d: {**d, 'top': {**d.get('top', {}), 'extra': 1}})
        registry.register_hook('plugin-b', 'transform_data', lambda d: {**d, 'body': {**d.get('body', {}), 'extra': 2}})

        raw = {'top': {'node_count': 1}, 'body': {'cpu': []}, 'time': '12:00:00'}
        result = process_screen_data(raw)
        assert result['top']['extra'] == 1
        assert result['body']['extra'] == 2

    def test_transform_data_preserves_structure(self):
        """验证数据转换后保留基础结构与插件布局键。"""
        from src.apps.screen.hooks.registry import ScreenHookRegistry
        registry = ScreenHookRegistry()
        registry.register_hook('plugin-a', 'transform_data', lambda d: d)

        raw = {'top': {'node_count': 1}, 'body': {'cpu': []}, 'time': '12:00:00'}
        result = process_screen_data(raw)
        assert 'top' in result
        assert 'body' in result
        assert 'time' in result
        assert 'plugin_panels' in result
        assert 'plugin_stats' in result

    def test_process_screen_data_preserves_extra_data_sections(self):
        """验证处理过程不会丢弃趋势、站点状态和事件等扩展数据段。"""
        raw = {
            'top': {'node_count': 1},
            'body': {'cpu': []},
            'time': '12:00:00',
            'trends': {'cpu_trend': {'labels': ['12:00']}},
            'web_status': {'sites': 2},
            'recent_events': [{'id': 1}],
        }

        result = process_screen_data(raw)

        assert result['trends'] == raw['trends']
        assert result['web_status'] == raw['web_status']
        assert result['recent_events'] == raw['recent_events']


class TestResolvePanelLayout:
    """测试 ``resolve_panel_layout`` 的动作解析与冲突解决规则。"""

    def test_hide_panel(self):
        """验证隐藏面板操作将目标加入 ``hidden`` 列表。"""
        hooks = [{
            'plugin_id': 'plugin-a',
            'config': PanelHookConfig(action=PanelAction.HIDE, target='network'),
            'enabled_at': 1.0,
        }]
        result = resolve_panel_layout(hooks)
        assert 'network' in result.hidden

    def test_replace_panel(self):
        """验证替换面板操作记录目标面板的替换配置。"""
        hooks = [{
            'plugin_id': 'plugin-a',
            'config': PanelHookConfig(action=PanelAction.REPLACE, target='cpu', id='gpu-panel', title='GPU'),
            'enabled_at': 1.0,
        }]
        result = resolve_panel_layout(hooks)
        assert 'cpu' in result.replaced
        assert result.replaced['cpu']['id'] == 'gpu-panel'

    def test_add_panel(self):
        """验证新增面板操作将配置加入 ``added`` 列表。"""
        hooks = [{
            'plugin_id': 'plugin-a',
            'config': PanelHookConfig(action=PanelAction.ADD, id='gpu-panel', title='GPU', entry_file='Gpu.vue'),
            'enabled_at': 1.0,
        }]
        result = resolve_panel_layout(hooks)
        assert len(result.added) == 1
        assert result.added[0]['id'] == 'gpu-panel'

    def test_priority_conflict(self):
        """验证同一面板冲突时高优先级 Hook 获胜。"""
        hooks = [
            {
                'plugin_id': 'plugin-a',
                'config': PanelHookConfig(action=PanelAction.REPLACE, target='cpu', id='gpu-a', priority=1),
                'enabled_at': 1.0,
            },
            {
                'plugin_id': 'plugin-b',
                'config': PanelHookConfig(action=PanelAction.REPLACE, target='cpu', id='gpu-b', priority=2),
                'enabled_at': 2.0,
            },
        ]
        result = resolve_panel_layout(hooks)
        # 高优先级获胜
        assert result.replaced['cpu']['id'] == 'gpu-b'

    def test_same_priority_first_wins(self):
        """验证优先级相同时先启用的 Hook 获胜。"""
        hooks = [
            {
                'plugin_id': 'plugin-a',
                'config': PanelHookConfig(action=PanelAction.REPLACE, target='cpu', id='gpu-a', priority=0),
                'enabled_at': 1.0,
            },
            {
                'plugin_id': 'plugin-b',
                'config': PanelHookConfig(action=PanelAction.REPLACE, target='cpu', id='gpu-b', priority=0),
                'enabled_at': 2.0,
            },
        ]
        result = resolve_panel_layout(hooks)
        # 先启用的优先
        assert result.replaced['cpu']['id'] == 'gpu-a'

    def test_hidden_panel_not_replaceable(self):
        """验证已被隐藏的面板不会被更低优先级的替换操作覆盖。"""
        hooks = [
            {
                'plugin_id': 'plugin-a',
                'config': PanelHookConfig(action=PanelAction.HIDE, target='cpu', priority=1),
                'enabled_at': 1.0,
            },
            {
                'plugin_id': 'plugin-b',
                'config': PanelHookConfig(action=PanelAction.REPLACE, target='cpu', id='gpu', priority=0),
                'enabled_at': 2.0,
            },
        ]
        result = resolve_panel_layout(hooks)
        assert 'cpu' in result.hidden
        assert 'cpu' not in result.replaced


class TestResolveStatLayout:
    """测试 ``resolve_stat_layout`` 的隐藏与排序行为。"""

    def test_hide_stat(self):
        """验证隐藏统计卡片操作将目标加入 ``hidden`` 列表。"""
        hooks = [{
            'plugin_id': 'plugin-a',
            'config': StatHookConfig(action=StatAction.HIDE, target='account_count'),
            'enabled_at': 1.0,
        }]
        result = resolve_stat_layout(hooks)
        assert 'account_count' in result.hidden

    def test_add_stat_sorted_by_order(self):
        """验证新增统计卡片按 ``order`` 字段升序排列。"""
        hooks = [
            {
                'plugin_id': 'plugin-a',
                'config': StatHookConfig(action=StatAction.ADD, id='stat-b', order=2),
                'enabled_at': 1.0,
            },
            {
                'plugin_id': 'plugin-b',
                'config': StatHookConfig(action=StatAction.ADD, id='stat-a', order=1),
                'enabled_at': 2.0,
            },
        ]
        result = resolve_stat_layout(hooks)
        assert result.added[0]['id'] == 'stat-a'
        assert result.added[1]['id'] == 'stat-b'
