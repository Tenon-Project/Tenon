from concurrent.futures import ThreadPoolExecutor

from django.db import connection
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from src.tests.base import BaseTestCase
from src.apps.dashboard.models import DashboardConfig, default_dashboard_layout
from src.apps.dashboard.modules.registry import (
    get_dashboard_registry,
    initialize_dashboard_registry,
    reset_dashboard_registry_for_tests,
)
from src.apps.dashboard.modules.validation import DashboardValidationError, sanitize_layout
from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.group_task.models import GroupTask, GroupTaskRunBatch
from src.apps.dashboard.api.dashboard import _task_limit, _task_source_filter


class DashboardTests(BaseTestCase):
    """仪表盘接口、注册表与布局校验的集成测试。"""

    def test_recent_task_query_options_accept_plain_django_request(self):
        """确保任务查询辅助函数兼容普通 Django HttpRequest。"""
        request = RequestFactory().get('/api/dashboard/data', {'limit': '7', 'source': 'cluster_command'})

        self.assertEqual(_task_limit(request), 7)
        self.assertEqual(_task_source_filter(request), 'cluster_command')

    def _restore_dashboard_registry(self):
        """重置并重新注册内置及其他应用提供的仪表盘定义。"""
        reset_dashboard_registry_for_tests()
        initialize_dashboard_registry()
        from src.apps.audit.dashboard import register_dashboard as register_audit_dashboard
        from src.apps.message.dashboard import register_dashboard as register_message_dashboard
        from src.apps.node_manager.dashboard import register_dashboard as register_node_dashboard

        for register in (
            register_node_dashboard,
            register_message_dashboard,
            register_audit_dashboard,
        ):
            try:
                register()
            except Exception:
                continue

    def test_dashboard_registry_initialize_is_thread_safe(self):
        """确保并发初始化时内置模块仅注册一次。"""
        reset_dashboard_registry_for_tests()
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                counts = list(pool.map(lambda _: len(get_dashboard_registry().list_modules()), range(16)))
            self.assertTrue(all(count == counts[0] for count in counts))
            self.assertEqual({item['moduleType'] for item in get_dashboard_registry().list_modules()}, {
                'builtin.statistics', 'builtin.recent_tasks', 'builtin.audit_heatmap', 'builtin.cluster_distribution', 'builtin.quick_shortcuts',
            })
        finally:
            self._restore_dashboard_registry()

    def test_read_missing_dashboard_source_returns_empty_fallback(self):
        """确保读取未注册数据源时返回不可用兜底结构。"""
        data = get_dashboard_registry().read_source("dashboard.missing_source", None)

        self.assertEqual(data["items"], [])
        self.assertEqual(data["summary"], {})
        self.assertTrue(data["unavailable"])

    def test_dashboard_layout_default_uses_named_callable(self):
        """确保 DashboardConfig.layout 默认值使用具名可调用对象。"""
        field = DashboardConfig._meta.get_field("layout")

        self.assertIs(field.default, default_dashboard_layout)
        self.assertEqual(field.default(), {})

    def test_get_overview(self):
        """确保总览接口返回预期的节点计数字段。"""
        self.auth_client()
        resp = self.client.get('/api/dashboard/overview')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('node_count', data['data'])
        self.assertIn('node_online_count', data['data'])
        self.assertIn('node_offline_count', data['data'])
        self.assertIn('node_warning_count', data['data'])

    def test_get_overview_counts(self):
        """确保总览接口返回的各项节点计数均为整数。"""
        self.auth_client()
        resp = self.client.get('/api/dashboard/overview')
        data = resp.json()
        self.assertIsInstance(data['data']['node_count'], int)
        self.assertIsInstance(data['data']['node_online_count'], int)
        self.assertIsInstance(data['data']['node_offline_count'], int)
        self.assertIsInstance(data['data']['node_warning_count'], int)

    def test_get_node_list(self):
        """确保节点列表接口返回列表类型数据。"""
        self.auth_client()
        resp = self.client.get('/api/dashboard/nodes')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIsInstance(data['data'], list)

    def test_get_node_list_limit_5(self):
        """确保仪表盘节点列表最多返回 5 条且包含预期字段。"""
        self.auth_client()
        resp = self.client.get('/api/dashboard/nodes')
        data = resp.json()
        self.assertLessEqual(len(data['data']), 5)
        for node in data['data']:
            self.assertIn('uuid', node)
            self.assertIn('name', node)
            self.assertIn('online', node)

    def test_get_node_list_does_not_use_database_random_order(self):
        """确保仪表盘节点列表查询不使用数据库随机排序。"""
        for index in range(6):
            self.create_node(f"dashboard-randomless-{index}")
        self.auth_client()

        with CaptureQueriesContext(connection) as ctx:
            resp = self.client.get('/api/dashboard/nodes')

        self.assertEqual(resp.status_code, 200)
        sql = " ".join(query["sql"].upper() for query in ctx.captured_queries)
        self.assertNotIn("RANDOM", sql)
        self.assertNotIn("RAND()", sql)

    def test_get_statistics(self):
        """确保统计接口返回 API 速率与告警趋势数据。"""
        self.auth_client()
        resp = self.client.get('/api/dashboard/statistics')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('API_Speed', data['data'])
        self.assertIn('alarm_trend', data['data'])
        self.assertIn('latest_bucket_start_ms', data['data'])

    def test_get_quick_stats_exposes_alarm_time_as_an_explicit_instant(self):
        """确保扩展态势告警时间序列化为显式带时区的 ISO-8601 时间戳。"""
        from datetime import datetime, timezone as datetime_timezone

        node = self.create_node('quick-stat-node')
        event = self.create_node_event(
            node=node,
            event_type='CPU',
            description='CPU 使用率偏高',
            level='Warning',
        )
        type(event).objects.filter(id=event.id).update(
            update_time=datetime(2026, 5, 22, 10, 0, 0, tzinfo=datetime_timezone.utc),
        )

        self.auth_client()
        resp = self.client.get('/api/dashboard/quick-stats')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('recent_alarms', data['data'])
        self.assertRegex(
            data['data']['recent_alarms'][0]['update_time'],
            r'^\d{4}-\d{2}-\d{2}T.+(?:Z|[+-]\d{2}:\d{2})$',
        )

    def test_get_tasks(self):
        """确保无任务时任务接口返回空列表。"""
        self.auth_client()
        resp = self.client.get('/api/dashboard/tasks')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data'], [])

    def test_get_tasks_returns_recent_real_tasks_for_admin(self):
        """确保管理员可获取聚合后的集群任务与集群命令。"""
        group = self.create_group('dashboard-task-group')
        group_task = GroupTask.objects.create(
            name='巡检任务',
            node_group=group,
            exec_type='interval',
            interval=60,
            that_time=None,
            exec_count=None,
            command='uptime',
            exec_path='/',
        )
        batch = GroupTaskRunBatch.objects.create(
            group_task=group_task,
            trigger_source='manual',
            completed_at=timezone.now(),
            total_nodes=2,
            ok_count=1,
            fail_count=1,
        )
        command = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            base_path='/',
            shell='echo ok',
            phase='running',
            total_nodes=2,
            succeeded=1,
        )

        self.auth_client()
        resp = self.client.get('/api/dashboard/tasks')

        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertEqual(payload['status'], 1)
        sources = {item['source'] for item in payload['data']}
        self.assertIn('group_task', sources)
        self.assertIn('cluster_command', sources)
        group_item = next(item for item in payload['data'] if item['id'] == str(batch.uuid))
        self.assertEqual(group_item['name'], '巡检任务')
        self.assertEqual(group_item['status'], 'partial')
        self.assertEqual(group_item['progress']['total'], 2)
        command_item = next(item for item in payload['data'] if item['id'] == str(command.uuid))
        self.assertEqual(command_item['status'], 'running')
        self.assertEqual(command_item['actor'], 'admin')

    def test_get_tasks_supports_source_filter_and_limit(self):
        """确保任务接口支持 ``source`` 来源过滤与 ``limit`` 数量限制。"""
        group = self.create_group('dashboard-task-filter-group')
        GroupTask.objects.create(
            name='不应出现',
            node_group=group,
            exec_type='interval',
            interval=60,
            command='uptime',
            exec_path='/',
        )
        for index in range(2):
            ClusterExecute.objects.create(
                group=group,
                user=self.admin_user,
                base_path='/',
                shell=f'echo {index}',
                phase='completed',
                total_nodes=1,
                succeeded=1,
            )

        self.auth_client()
        resp = self.client.get('/api/dashboard/tasks', {'source': 'cluster_command', 'limit': 1})

        self.assertEqual(resp.status_code, 200)
        data = resp.json()['data']
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]['source'], 'cluster_command')

    def test_get_tasks_hides_permission_scoped_sources_from_regular_user(self):
        """确保普通用户无法看到超出自身权限范围的任务来源。"""
        group = self.create_group('dashboard-task-hidden-group')
        group_task = GroupTask.objects.create(
            name='普通用户不可见',
            node_group=group,
            exec_type='interval',
            interval=60,
            command='uptime',
            exec_path='/',
        )
        GroupTaskRunBatch.objects.create(group_task=group_task, total_nodes=1, ok_count=1)
        ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            base_path='/',
            shell='echo hidden',
            phase='completed',
            total_nodes=1,
            succeeded=1,
        )

        self.auth_client(self.regular_token)
        resp = self.client.get('/api/dashboard/tasks')

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['data'], [])

    def test_dashboard_configs_expose_recent_tasks_module(self):
        """确保仪表盘配置响应暴露最近任务模块及数据源。"""
        self.auth_client()

        resp = self.client.get('/api/dashboard/configs')

        self.assertEqual(resp.status_code, 200)
        payload = resp.json()['data']
        module_types = {item['moduleType'] for item in payload['modules']}
        source_keys = {item['sourceKey'] for item in payload['dataSources']}
        default_types = {item['moduleType'] for item in payload['defaultLayout']['modules']}
        self.assertIn('builtin.recent_tasks', module_types)
        self.assertIn('dashboard.tasks', source_keys)
        self.assertIn('builtin.recent_tasks', default_types)

    def test_dashboard_recent_tasks_module_reads_real_task_data(self):
        """确保最近任务模块读取并返回真实的持久化任务记录。"""
        group = self.create_group('dashboard-task-module-group')
        command = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            base_path='/',
            shell='echo module',
            phase='running',
            total_nodes=1,
        )

        self.auth_client()
        config_payload = self.client.get('/api/dashboard/configs').json()['data']
        config_id = config_payload['activeConfig']['id']
        task_module = next(
            item
            for item in config_payload['activeConfig']['layout']['modules']
            if item['moduleType'] == 'builtin.recent_tasks'
        )

        resp = self.client.get(f'/api/dashboard/configs/{config_id}/data')

        self.assertEqual(resp.status_code, 200)
        module_data = resp.json()['data']['modules'][task_module['id']]
        self.assertEqual(module_data['summary']['total'], 1)
        self.assertEqual(module_data['items'][0]['id'], str(command.uuid))
        self.assertEqual(module_data['items'][0]['source'], 'cluster_command')
        self.assertEqual(module_data['items'][0]['name'], 'echo module')
        self.assertRegex(
            module_data['items'][0]['created_at'],
            r'^\d{4}-\d{2}-\d{2}T.+(?:Z|[+-]\d{2}:\d{2})$',
        )

    def test_create_dashboard_config_cannot_exceed_three(self):
        """确保单用户创建超过 3 套仪表盘配置时被拒绝。"""
        self.auth_client()
        self.client.get('/api/dashboard/configs')
        for name in ['运维总览', '节点监控']:
            resp = self.client.post('/api/dashboard/configs', {'name': name}, format='json')
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()['status'], 1)

        resp = self.client.post('/api/dashboard/configs', {'name': '第四套'}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()['status'], 0)
        self.assertEqual(DashboardConfig.objects.filter(user=self.admin_user).count(), 3)

    def test_dashboard_configs_include_reusable_default_layout(self):
        """确保配置接口响应包含符合预期的可复用默认布局。"""
        self.auth_client()

        resp = self.client.get('/api/dashboard/configs')

        self.assertEqual(resp.status_code, 200)
        payload = resp.json()['data']
        default_layout = payload['defaultLayout']
        modules = default_layout['modules']
        self.assertGreaterEqual(len(modules), 8)
        self.assertEqual(modules[0]['moduleType'], 'builtin.node_overview')
        self.assertEqual(modules[0]['w'], 6)
        self.assertEqual(modules[0]['h'], 4)
        self.assertEqual(modules[1]['moduleType'], 'builtin.quick_stats')
        self.assertEqual(modules[1]['x'], 6)
        self.assertEqual(modules[1]['y'], 0)
        self.assertEqual(modules[1]['w'], 6)
        self.assertEqual(modules[1]['h'], 4)
        statistics = next(item for item in modules if item['moduleType'] == 'builtin.statistics')
        self.assertEqual(statistics['displayMode'], 'chart')
        self.assertEqual(statistics['w'], 8)
        self.assertEqual(statistics['h'], 5)
        arch = next(item for item in modules if item['moduleType'] == 'builtin.arch_distribution')
        self.assertEqual(arch['x'], 8)
        self.assertEqual(arch['w'], 4)
        self.assertEqual(arch['h'], 5)

    def test_dashboard_layout_rejects_overlap_on_save(self):
        """确保保存包含重叠模块的布局时被拒绝。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {
            'modules': [
                self._layout_item('a', 'builtin.node_overview', 0, 0, 6, 3),
                self._layout_item('b', 'builtin.node_overview', 3, 1, 6, 3),
            ],
        }

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('重叠', self._get_message_text(resp.json()))

    def test_dashboard_layout_rejects_out_of_bounds_on_save(self):
        """确保保存超出栅格边界的模块时被拒绝。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'builtin.node_overview', 7, 0, 6, 3)]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('边界', self._get_message_text(resp.json()))

    def test_dashboard_layout_rejects_duplicate_module_id_on_save(self):
        """确保保存包含重复模块标识的布局时被拒绝。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {
            'modules': [
                self._layout_item('same', 'builtin.node_overview', 0, 0, 6, 3),
                self._layout_item('same', 'builtin.node_overview', 6, 0, 6, 3),
            ],
        }

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('标识重复', self._get_message_text(resp.json()))

    def test_dashboard_layout_rejects_fractional_position_on_save(self):
        """确保保存带小数的栅格坐标时被拒绝。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        item = self._layout_item('a', 'builtin.node_overview', 0, 0, 6, 3)
        item['x'] = 0.5
        layout = {'modules': [item]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('边界', self._get_message_text(resp.json()))

    def test_dashboard_layout_rejects_size_outside_module_limits(self):
        """确保保存超出模块尺寸约束的宽高时被拒绝。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'builtin.recent_events', 0, 0, 2, 1)]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('不在允许范围', self._get_message_text(resp.json()))

    def test_dashboard_display_mode_switch_success(self):
        """确保切换模块至受支持的显示模式可以成功保存。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'builtin.node_list', 0, 0, 6, 5, display_mode='table')]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 200)
        saved = resp.json()['data']['layout']['modules'][0]
        self.assertEqual(saved['displayMode'], 'table')

    def test_dashboard_rejects_invalid_display_mode_on_save(self):
        """确保保存不支持的显示模式时被拒绝。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'builtin.node_list', 0, 0, 6, 5, display_mode='kanban')]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('显示方式', self._get_message_text(resp.json()))

    def test_dashboard_rejects_non_whitelisted_display_config_values(self):
        """确保严格布局净化拒绝白名单之外的显示配置值。"""
        registry = get_dashboard_registry()
        modules = registry.list_modules()
        data_sources = registry.list_data_sources()
        layout = {
            'modules': [{
                **self._layout_item('a', 'builtin.node_list', 0, 0, 6, 5, display_mode='list'),
                'displayConfig': {
                    'color': 'hotpink',
                    'fields': {'name': {'align': 'start'}},
                },
            }],
        }

        with self.assertRaises(DashboardValidationError):
            sanitize_layout(layout, modules, data_sources, strict=True)

    def test_dashboard_rejects_non_whitelisted_fields_filter_and_sort(self):
        """确保严格布局净化拒绝未知字段、过滤条件和排序键。"""
        registry = get_dashboard_registry()
        modules = registry.list_modules()
        data_sources = registry.list_data_sources()
        layout = {
            'modules': [{
                **self._layout_item('a', 'builtin.node_list', 0, 0, 6, 5, display_mode='list'),
                'dataConfig': {'fields': ['name', 'unknown'], 'filters': {'unknown': 'x'}, 'sortBy': 'unknown'},
            }],
        }

        with self.assertRaises(DashboardValidationError):
            sanitize_layout(layout, modules, data_sources, strict=True)

    def test_dashboard_rejects_unknown_field_on_save(self):
        """确保保存包含未知展示字段的布局时被拒绝。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [{
            **self._layout_item('a', 'builtin.node_list', 0, 0, 6, 5, display_mode='list'),
            'dataConfig': {'fields': ['name', 'unknown']},
        }]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('展示字段', self._get_message_text(resp.json()))

    def test_missing_dashboard_module_returns_fallback_data(self):
        """确保读取未注册模块数据时返回不可用兜底结构。"""
        self.auth_client()
        config = DashboardConfig.objects.create(
            user=self.admin_user,
            name='缺失插件',
            is_active=True,
            layout={
                'version': 1,
                'grid': {'columns': 12, 'rowHeight': 72, 'gap': 10},
                'modules': [{
                    'id': 'missing-1',
                    'moduleType': 'plugin.missing.widget',
                    'x': 0,
                    'y': 0,
                    'w': 4,
                    'h': 3,
                    'displayMode': 'card',
                    'displayConfig': {},
                    'dataConfig': {},
                    'hidden': False,
                }],
            },
        )

        resp = self.client.get(f'/api/dashboard/configs/{config.id}/data')

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()['data']['modules']['missing-1']['unavailable'])

    def test_save_missing_dashboard_module_is_rejected(self):
        """确保保存引用未注册模块的布局时被拒绝。"""
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'plugin.missing.widget', 0, 0, 4, 3)]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('模块不存在', self._get_message_text(resp.json()))

    def _layout_item(self, item_id, module_type, x, y, w, h, display_mode='custom'):
        """构造测试用的最小仪表盘布局项字典。

        Args:
            item_id: 唯一的模块条目 ID。
            module_type: 已注册的模块类型标识。
            x: 栅格列偏移。
            y: 栅格行偏移。
            w: 栅格宽度（列数）。
            h: 栅格高度（行数）。
            display_mode: 选中的显示模式标识。

        Returns:
            仪表盘布局项字典。
        """
        return {
            'id': item_id,
            'moduleType': module_type,
            'x': x,
            'y': y,
            'w': w,
            'h': h,
            'displayMode': display_mode,
            'displayConfig': {'color': 'primary', 'icon': 'mdi-view-dashboard-outline'},
            'dataConfig': {},
            'hidden': False,
        }
