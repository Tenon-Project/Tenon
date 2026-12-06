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
    def test_recent_task_query_options_accept_plain_django_request(self):
        request = RequestFactory().get('/api/dashboard/data', {'limit': '7', 'source': 'cluster_command'})

        self.assertEqual(_task_limit(request), 7)
        self.assertEqual(_task_source_filter(request), 'cluster_command')

    def _restore_dashboard_registry(self):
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
        data = get_dashboard_registry().read_source("dashboard.missing_source", None)

        self.assertEqual(data["items"], [])
        self.assertEqual(data["summary"], {})
        self.assertTrue(data["unavailable"])

    def test_dashboard_layout_default_uses_named_callable(self):
        field = DashboardConfig._meta.get_field("layout")

        self.assertIs(field.default, default_dashboard_layout)
        self.assertEqual(field.default(), {})

    def test_get_overview(self):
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
        self.auth_client()
        resp = self.client.get('/api/dashboard/overview')
        data = resp.json()
        self.assertIsInstance(data['data']['node_count'], int)
        self.assertIsInstance(data['data']['node_online_count'], int)
        self.assertIsInstance(data['data']['node_offline_count'], int)
        self.assertIsInstance(data['data']['node_warning_count'], int)

    def test_get_node_list(self):
        self.auth_client()
        resp = self.client.get('/api/dashboard/nodes')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIsInstance(data['data'], list)

    def test_get_node_list_limit_5(self):
        self.auth_client()
        resp = self.client.get('/api/dashboard/nodes')
        data = resp.json()
        self.assertLessEqual(len(data['data']), 5)
        for node in data['data']:
            self.assertIn('uuid', node)
            self.assertIn('name', node)
            self.assertIn('online', node)

    def test_get_node_list_does_not_use_database_random_order(self):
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
        self.auth_client()
        resp = self.client.get('/api/dashboard/statistics')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('API_Speed', data['data'])
        self.assertIn('alarm_trend', data['data'])

    def test_get_quick_stats_exposes_alarm_time_as_an_explicit_instant(self):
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
        self.auth_client()
        resp = self.client.get('/api/dashboard/tasks')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data'], [])

    def test_get_tasks_returns_recent_real_tasks_for_admin(self):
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
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'builtin.node_overview', 7, 0, 6, 3)]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('边界', self._get_message_text(resp.json()))

    def test_dashboard_layout_rejects_duplicate_module_id_on_save(self):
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
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        item = self._layout_item('a', 'builtin.node_overview', 0, 0, 6, 3)
        item['x'] = 0.5
        layout = {'modules': [item]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('边界', self._get_message_text(resp.json()))

    def test_dashboard_layout_rejects_size_outside_module_limits(self):
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'builtin.recent_events', 0, 0, 2, 1)]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('不在允许范围', self._get_message_text(resp.json()))

    def test_dashboard_display_mode_switch_success(self):
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'builtin.node_list', 0, 0, 6, 5, display_mode='table')]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 200)
        saved = resp.json()['data']['layout']['modules'][0]
        self.assertEqual(saved['displayMode'], 'table')

    def test_dashboard_rejects_invalid_display_mode_on_save(self):
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'builtin.node_list', 0, 0, 6, 5, display_mode='kanban')]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('显示方式', self._get_message_text(resp.json()))

    def test_dashboard_rejects_non_whitelisted_display_config_values(self):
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
        self.auth_client()
        config = self.client.get('/api/dashboard/configs').json()['data']['activeConfig']
        layout = {'modules': [self._layout_item('a', 'plugin.missing.widget', 0, 0, 4, 3)]}

        resp = self.client.put(f"/api/dashboard/configs/{config['id']}", {'layout': layout}, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertIn('模块不存在', self._get_message_text(resp.json()))

    def _layout_item(self, item_id, module_type, x, y, w, h, display_mode='custom'):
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
