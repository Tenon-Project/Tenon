from unittest.mock import patch, MagicMock

from django.urls import resolve

from src.tests.base import BaseTestCase
from src.apps.audit.models import Audit, Access_Log, AuditExtension, FileChange_Log, System_Log, User_Session_Log, Node_Session_Log
from src.apps.audit.util.auditTools import (
    write_audit, write_access_log, write_system_log,
    write_file_change_log, write_user_session_log, write_node_session_log,
)
from src.util.log_context import reset_request_context, set_request_context


class AuditTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        for i in range(25):
            self.create_audit(
                action=f'操作{i}',
                module='测试模块',
                content=f'测试内容{i}',
            )

    def test_audit_urls_are_mounted_by_manifest_registry(self):
        self.assertEqual(resolve('/api/audit/registry').url_name, 'audit-registry')
        self.assertEqual(resolve('/api/audit/operations').url_name, 'audit-operations')
        self.assertEqual(resolve('/api/audit/access').url_name, 'audit-access')

    def test_get_audit_logs(self):
        self.auth_client()
        resp = self.client.get('/api/audit/operations')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])
        self.assertIn('maxPage', data['data'])
        self.assertIn('currentPage', data['data'])

    def test_dashboard_provider_uses_userName_field(self):
        from src.apps.audit.dashboard import audit_log_stream_provider

        Audit.objects.create(
            user=self.admin_user,
            action='仪表盘动作',
            module='审计',
            content='dashboard',
        )

        data = audit_log_stream_provider(None, None, None)

        self.assertEqual(data['items'][0]['user'], self.admin_user.userName)

    def test_audit_serializer_prefetches_extension_without_n_plus_one(self):
        from src.apps.audit.api.auditAndLogger import _serialize_audit

        audit = Audit.objects.create(
            user=self.admin_user,
            action='扩展动作',
            module='审计',
            content='with extension',
        )
        AuditExtension.objects.create(
            audit=audit,
            schema_id='unit.schema',
            payload={'target': 'node-a'},
            target_id='node-a',
        )

        queryset = Audit.objects.select_related("user").select_related("extension").filter(pk=audit.pk)
        with self.assertNumQueries(1):
            item = queryset.get()
            data = _serialize_audit(item, 'zh-CN')

        self.assertEqual(data['payload'], {'target': 'node-a'})
        self.assertEqual(data['targetId'], 'node-a')

    def test_unredacted_csv_export_records_security_audit(self):
        from src.apps.audit.api import auditAndLogger as module

        req = MagicMock()
        req.user_id = self.admin_user.id
        req.META = {}

        with patch.object(module.AuditPublisher, 'write') as write:
            module._write_unredacted_export_audit(req, row_count=7)

        write.assert_called_once()
        kwargs = write.call_args.kwargs
        self.assertEqual(kwargs['action_id'], 'audit.export.unredacted')
        self.assertEqual(kwargs['actor'], self.admin_user.id)
        self.assertEqual(kwargs['payload']['row_count'], 7)
        self.assertFalse(kwargs['payload']['redact'])

    def test_csv_export_is_rate_limited(self):
        from django.core.cache import cache
        from src.apps.audit.api import auditAndLogger as module

        cache.clear()
        self.auth_client()
        with patch.object(module, 'AUDIT_EXPORT_RATE_LIMIT', 1):
            first = self.client.get('/api/audit/export')
            second = self.client.get('/api/audit/export')

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)
        self.assertEqual(second.json()['code'], 'AUDIT_EXPORT_RATE_LIMITED')

    def test_event_feed_cursor_and_detail(self):
        self.auth_client()
        for i in range(3):
            Audit.objects.create(action="event-test", module="test", content=str(i))
        url = "/api/audit/events"
        query = {"pageSize": 2, "search": "event-test"}
        first = self.client.get(url, query).json()["data"]
        self.assertTrue(first["hasMore"])
        second = self.client.get(url, {**query, "cursor": first["nextCursor"]}).json()["data"]
        rows = first["list"] + second["list"]
        self.assertEqual([row["message"] for row in rows], ["2", "1", "0"])
        detail = self.client.get(url + "/" + rows[0]["eventId"]).json()["data"]
        self.assertEqual(detail["actor"]["kind"], "system")
        self.assertEqual(self.client.get(url, {"cursor": "invalid"}).status_code, 400)

    def test_audit_pagination(self):
        self.auth_client()
        resp = self.client.get('/api/audit/operations', {'page': 1, 'pageSize': 10})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['currentPage'], 1)
        self.assertLessEqual(len(data['data']['list']), 10)

    def test_audit_filter_by_user(self):
        self.auth_client()
        resp = self.client.get('/api/audit/operations', {
            'search': self.admin_user.userName,
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_audit_filter_by_module(self):
        self.auth_client()
        resp = self.client.get('/api/audit/operations', {
            'search': '测试模块',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_audit_filter_by_text_action(self):
        self.auth_client()
        resp = self.client.get('/api/audit/operations', {
            'action': '操作1',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertGreaterEqual(len(data['data']['list']), 1)
        self.assertTrue(all('操作1' in item['action'] for item in data['data']['list']))

    def test_audit_filter_uses_filtered_max_page(self):
        self.auth_client()
        resp = self.client.get('/api/audit/operations', {
            'search': '测试内容1',
            'pageSize': 20,
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['maxPage'], 1)

    def test_audit_empty_search_does_not_crash(self):
        self.auth_client()
        resp = self.client.get('/api/audit/operations', {'search': 'no-such-audit-entry'})
        data = resp.json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['list'], [])
        self.assertEqual(data['data']['maxPage'], 0)

    def test_audit_accept_language_localizes_known_fields(self):
        Audit.objects.create(
            user=self.admin_user,
            action='创建用户',
            module='用户管理',
            content='detail',
        )
        self.auth_client()
        resp = self.client.get('/api/audit/operations', HTTP_ACCEPT_LANGUAGE='en')
        data = resp.json()
        item = data['data']['list'][0]
        self.assertEqual(item['action'], 'Create User')
        self.assertEqual(item['module'], 'User Management')
        self.assertEqual(item['actionI18n']['key'], 'audit.action.createUser')
        self.assertEqual(item['moduleI18n']['key'], 'audit.module.userManagement')

    def test_audit_date_alias_is_supported(self):
        self.auth_client()
        resp = self.client.get('/api/audit/operations', {
            'date[start]': '2099-01-01T00:00:00',
            'date[end]': '2099-01-02T00:00:00',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['list'], [])

    def test_get_access_logs(self):
        Access_Log.objects.create(
            user=self.admin_user,
            ip='127.0.0.1',
            module='测试访问',
            content='访问测试内容',
        )
        self.auth_client()
        resp = self.client.get('/api/audit/access')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])

    def test_get_file_change_logs(self):
        FileChange_Log.objects.create(
            user=self.admin_user,
            action='修改',
            filepath='/etc/test.conf',
        )
        self.auth_client()
        resp = self.client.get('/api/audit/file-changes')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])

    def test_get_system_logs(self):
        System_Log.objects.create(
            level=1,
            module='系统模块',
            content='系统日志内容',
        )
        self.auth_client()
        resp = self.client.get('/api/audit/system')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])

    def test_system_filter_by_level(self):
        System_Log.objects.create(
            level=2,
            module='警告模块',
            content='警告日志内容',
        )
        self.auth_client()
        resp = self.client.get('/api/audit/system', {'level': '2'})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertTrue(all(item['level'] == 2 for item in data['data']['list']))

    def test_get_user_sessions(self):
        User_Session_Log.objects.create(
            user=self.admin_user,
            ip='127.0.0.1',
            action=1,
        )
        self.auth_client()
        resp = self.client.get('/api/audit/user-sessions')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])

    def test_get_node_sessions(self):
        node = self.create_node('session-node')
        Node_Session_Log.objects.create(
            node=node,
            ip='127.0.0.1',
            action=1,
        )
        self.auth_client()
        resp = self.client.get('/api/audit/node-sessions')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])


class WriteAuditTests(BaseTestCase):
    def test_write_audit_with_user_object(self):
        write_audit(self.admin_user, '测试操作', '测试模块', '测试内容')
        log = Audit.objects.latest('id')
        self.assertEqual(log.user, self.admin_user)
        self.assertEqual(log.action, '测试操作')
        self.assertEqual(log.module, '测试模块')
        self.assertEqual(log.content, '测试内容')
        self.assertEqual(log.actor_snapshot['username'], self.admin_user.userName)

    def test_write_audit_with_user_id(self):
        write_audit(self.admin_user.id, '操作2', '模块2', '内容2')
        log = Audit.objects.latest('id')
        self.assertEqual(log.user, self.admin_user)

    def test_write_audit_infers_known_i18n_keys(self):
        write_audit(self.admin_user, '创建用户', '用户管理', '测试内容')
        log = Audit.objects.latest('id')
        self.assertEqual(log.action_key, 'audit.action.createUser')
        self.assertEqual(log.module_key, 'audit.module.userManagement')

    def test_write_audit_stores_request_context(self):
        from django.http import HttpRequest
        request = HttpRequest()
        request.META = {
            'REMOTE_ADDR': '10.1.2.3',
            'HTTP_USER_AGENT': 'AuditTest/1.0',
            'HTTP_X_REQUEST_ID': 'req-123',
        }
        write_audit(self.admin_user, '创建用户', '用户管理', '测试内容', request=request)
        log = Audit.objects.latest('id')
        self.assertEqual(log.ip, '10.1.2.3')
        self.assertEqual(log.user_agent, 'AuditTest/1.0')
        self.assertEqual(log.request_id, 'req-123')

    def test_publisher_write_audit_accepts_bare_http_request(self):
        """推荐入口也必须容忍没有 request_id 属性的纯 HttpRequest。

        ``request_id`` 由 RequestContextMiddleware 注入；管理命令、worker 与
        内部任务传给审计的是裸 Django HttpRequest，缺该属性时不得抛
        AttributeError（否则审计会把业务主流程带崩）。
        """
        from django.http import HttpRequest

        from src.apps.core.audit.publisher import default_audit_publisher

        request = HttpRequest()
        request.META = {
            'REMOTE_ADDR': '10.9.9.9',
            'HTTP_USER_AGENT': 'PublisherTest/1.0',
            'HTTP_X_REQUEST_ID': 'req-from-header',
        }
        default_audit_publisher.write_audit(
            self.admin_user, '创建用户', '用户管理', '发布入口测试', request=request,
        )
        log = Audit.objects.latest('id')
        self.assertEqual(log.request_id, 'req-from-header')
        self.assertEqual(log.user_agent, 'PublisherTest/1.0')

    def test_write_audit_uses_log_context_request_id_without_request(self):
        token = set_request_context('ctx-123', '/api/audit/operations', 'admin')
        try:
            write_audit(self.admin_user, '创建用户', '用户管理', '测试内容')
        finally:
            reset_request_context(token)
        log = Audit.objects.latest('id')
        self.assertEqual(log.request_id, 'ctx-123')

    def test_write_audit_builds_target_snapshots(self):
        group = self.create_group('snapshot-target-group')
        node = self.create_node('snapshot-target-node')
        node.group = group
        node.save()
        from src.apps.plugin.models import Plugin
        plugin = Plugin.objects.create(
            name='snapshot-plugin',
            version='1.0.0',
            directory_name='snapshot-plugin',
            status='enabled',
        )

        write_audit(
            self.admin_user,
            '目标审计',
            '审计模块',
            '审计内容',
            node=node,
            group=group,
            plugin=plugin,
        )

        log = Audit.objects.latest('id')
        self.assertEqual(log.actor_snapshot['username'], self.admin_user.userName)
        self.assertEqual(log.node_snapshot['uuid'], str(node.uuid))
        self.assertEqual(log.group_snapshot['name'], group.name)
        self.assertEqual(log.plugin_snapshot['name'], plugin.name)

    def test_write_audit_invalid_user_type_raises(self):
        write_audit("not_a_user", 'action', 'module', 'content')
        self.assertEqual(Audit.objects.count(), 0)

    def test_write_audit_invalid_user_id_returns_none(self):
        result = write_audit(999999, 'action', 'module', 'content')
        self.assertIsNone(result)


class WriteAccessLogTests(BaseTestCase):
    def test_write_access_log_with_string_ip(self):
        write_access_log(self.admin_user, '10.0.0.1', '用户管理', '查看用户列表')
        log = Access_Log.objects.latest('id')
        self.assertEqual(log.user, self.admin_user)
        self.assertEqual(log.ip, '10.0.0.1')
        self.assertEqual(log.module, '用户管理')
        self.assertEqual(log.actor_snapshot['username'], self.admin_user.userName)

    def test_write_access_log_with_user_id(self):
        write_access_log(self.admin_user.id, '192.168.1.1', '登录')
        log = Access_Log.objects.latest('id')
        self.assertEqual(log.user, self.admin_user)

    def test_write_access_log_ignores_spoofable_forwarded_header(self):
        """X-Forwarded-For 可被客户端伪造，审计 IP 只取直连对端。

        部署入口 Nginx 会覆盖该头，应用层不信任它（见 ``getClientIp``）。
        仅凭 XFF 的请求没有可信对端地址，记录为空而不是采信伪造值。
        """
        from django.http import HttpRequest
        request = HttpRequest()
        request.META = {'HTTP_X_FORWARDED_FOR': '1.2.3.4, 5.6.7.8'}
        write_access_log(self.admin_user, request, 'API')
        log = Access_Log.objects.latest('id')
        self.assertNotEqual(log.ip, '1.2.3.4')

    def test_write_access_log_with_remote_addr(self):
        from django.http import HttpRequest
        request = HttpRequest()
        request.META = {'REMOTE_ADDR': '10.0.0.5'}
        write_access_log(self.admin_user, request, '模块')
        log = Access_Log.objects.latest('id')
        self.assertEqual(log.ip, '10.0.0.5')

    def test_write_access_log_invalid_user_type_raises(self):
        write_access_log("not_a_user", '1.1.1.1', 'mod')
        self.assertEqual(Access_Log.objects.count(), 0)

    def test_write_access_log_invalid_ip_type_raises(self):
        write_access_log(self.admin_user, 12345, 'mod')
        self.assertEqual(Access_Log.objects.count(), 0)

    def test_write_access_log_empty_content(self):
        write_access_log(self.admin_user, '127.0.0.1', '模块')
        log = Access_Log.objects.latest('id')
        self.assertEqual(log.content, '')

    def test_write_access_log_stores_i18n_key(self):
        write_access_log(self.admin_user, '127.0.0.1', '用户管理', '获取用户列表')
        log = Access_Log.objects.latest('id')
        self.assertEqual(log.module_key, 'audit.module.userManagement')


class WriteSystemLogTests(BaseTestCase):
    def test_write_system_log(self):
        write_system_log(1, '系统模块', '系统启动')
        log = System_Log.objects.latest('id')
        self.assertEqual(log.level, 1)
        self.assertEqual(log.module, '系统模块')
        self.assertEqual(log.content, '系统启动')

    def test_write_system_log_warning_level(self):
        write_system_log(2, '警告模块', '磁盘空间不足')
        log = System_Log.objects.latest('id')
        self.assertEqual(log.level, 2)

    def test_write_system_log_error_level(self):
        write_system_log(3, '错误模块', '连接失败')
        log = System_Log.objects.latest('id')
        self.assertEqual(log.level, 3)


class WriteFileChangeLogTests(BaseTestCase):
    def test_write_file_change_log_with_user_object(self):
        write_file_change_log(self.admin_user, '上传文件', '/tmp/test.txt')
        log = FileChange_Log.objects.latest('id')
        self.assertEqual(log.user, self.admin_user)
        self.assertEqual(log.action, '上传文件')
        self.assertEqual(log.filepath, '/tmp/test.txt')
        self.assertEqual(log.actor_snapshot['username'], self.admin_user.userName)

    def test_write_file_change_log_with_user_id(self):
        write_file_change_log(self.admin_user.id, '删除文件', '/tmp/old.txt')
        log = FileChange_Log.objects.latest('id')
        self.assertEqual(log.user, self.admin_user)

    def test_write_file_change_log_invalid_user_type_raises(self):
        write_file_change_log("bad", 'action', '/path')
        self.assertEqual(FileChange_Log.objects.count(), 0)


class WriteUserSessionLogTests(BaseTestCase):
    def test_write_user_session_log(self):
        write_user_session_log(self.admin_user.id, 1, '10.0.0.1')
        log = User_Session_Log.objects.latest('id')
        self.assertEqual(log.user, self.admin_user)
        self.assertEqual(log.action, 1)
        self.assertEqual(log.ip, '10.0.0.1')
        self.assertEqual(log.actor_snapshot['username'], self.admin_user.userName)

    def test_write_user_session_log_logout_action(self):
        write_user_session_log(self.admin_user.id, 2, '10.0.0.1')
        log = User_Session_Log.objects.latest('id')
        self.assertEqual(log.action, 2)


class WriteNodeSessionLogTests(BaseTestCase):
    def test_write_node_session_log(self):
        node = self.create_node('session-test-node')
        write_node_session_log(node.uuid, 1, '192.168.1.100')
        log = Node_Session_Log.objects.latest('id')
        self.assertEqual(str(log.node.uuid), str(node.uuid))
        self.assertEqual(log.action, 1)
        self.assertEqual(log.ip, '192.168.1.100')
        self.assertEqual(log.node_snapshot['uuid'], str(node.uuid))

    def test_write_node_session_log_disconnect(self):
        node = self.create_node('disconnect-node')
        write_node_session_log(node.uuid, 2, '192.168.1.200')
        log = Node_Session_Log.objects.latest('id')
        self.assertEqual(log.action, 2)

    def test_write_node_session_log_missing_node_is_ignored(self):
        result = write_node_session_log('00000000-0000-0000-0000-000000000000', 1, '192.168.1.200')

        self.assertIsNone(result)
        self.assertEqual(Node_Session_Log.objects.count(), 0)


class AuditSnapshotModelTests(BaseTestCase):
    def test_audit_snapshot_fields_are_persisted(self):
        audit = Audit.objects.create(
            user=self.admin_user,
            action='测试动作',
            module='测试模块',
            content='测试内容',
            actor_snapshot={'id': self.admin_user.id, 'username': self.admin_user.userName},
            node_snapshot={'uuid': 'node-a', 'name': '节点A'},
            group_snapshot={'id': 1, 'name': '组A'},
            plugin_snapshot={'id': 'plugin-a', 'name': '插件A'},
        )

        audit.refresh_from_db()
        self.assertEqual(audit.actor_snapshot['username'], self.admin_user.userName)
        self.assertEqual(audit.node_snapshot['name'], '节点A')

    def test_node_session_snapshot_fields_are_persisted(self):
        node = self.create_node('snapshot-node')
        log = Node_Session_Log.objects.create(
            node=node,
            action=1,
            actor_snapshot={'principal_type': 'node'},
            node_snapshot={'uuid': str(node.uuid), 'name': node.name},
        )

        log.refresh_from_db()
        self.assertEqual(log.node_snapshot['uuid'], str(node.uuid))
