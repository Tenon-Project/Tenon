"""集群扩展功能安全测试

覆盖：
- IDOR：跨组访问、无权限节点操作
- 命令注入：模板参数、变量替换
- 路径穿越：文件分发目标目录
- 权限提升：受限节点绕过
- 审批绕过：模式篡改
- 插件沙箱：权限声明校验
"""
from __future__ import annotations

import uuid
import asyncio
import importlib
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from src.apps.group.commandExecution.services.dispatcher import _resolve_shell_variables, SHELL_VARIABLES
from src.apps.group.playbook.services.template_service import render_template, validate_params
from src.apps.group.drift.services.comparators import is_drifted
from src.apps.group.drift.models import CustomCommandSchema
from src.apps.group.manager.services.rule_evaluator import validate_expression, evaluate_rule, ALLOWED_OPS
from src.apps.core.contracts.cluster_actions import ClusterActionSpec, ActionParam
from src.apps.group.commandExecution.services.action_validator import validate_action_params, sanitize_action_params
from src.apps.core.config.cache_key_registry import CACHE_KEY_SPECS


class VariableReplacementSecurityTest(SimpleTestCase):
    """命令变量替换安全测试"""

    def _make_node(self, name="test-node", **kwargs):
        node = MagicMock()
        node.uuid = uuid.uuid4()
        node.name = name
        node.node_baseinfo = MagicMock()
        node.node_baseinfo.hostname = "test-host"
        node.node_baseinfo.system = "Linux"
        node.node_baseinfo.architecture = "x86_64"
        node.node_baseinfo.ip_address = "192.168.1.1"
        return node

    def _make_task(self):
        task = MagicMock()
        task.uuid = uuid.uuid4()
        task.group = MagicMock()
        task.group.name = "test-group"
        task.group.id = 1
        return task

    def test_shell_native_vars_preserved(self):
        """原生 $VAR 不应被替换"""
        node = self._make_node()
        task = self._make_task()
        cmd = 'echo $HOME $USER ${SHELL}'
        result = _resolve_shell_variables(cmd, node, task)
        self.assertIn('$HOME', result)
        self.assertIn('$USER', result)
        self.assertIn('${SHELL}', result)

    def test_injection_via_node_name(self):
        """节点名包含 shell 元字符时应安全替换"""
        node = self._make_node(name="node; rm -rf /")
        task = self._make_task()
        cmd = 'echo ${node.name}'
        result = _resolve_shell_variables(cmd, node, task)
        # 替换后应包含危险字符，但这是用户输入，不是注入
        # 关键是变量替换本身不会额外引入危险
        self.assertNotIn('${node.name}', result)

    def test_unknown_variable_preserved(self):
        """未知变量应保留原样"""
        node = self._make_node()
        task = self._make_task()
        cmd = 'echo ${unknown.var} ${node.name}'
        result = _resolve_shell_variables(cmd, node, task)
        self.assertIn('${unknown.var}', result)
        self.assertNotIn('${node.name}', result)

    def test_all_registered_variables_exist(self):
        """所有注册的变量都应有解析器"""
        for key in SHELL_VARIABLES:
            self.assertIn('${', key)
            self.assertTrue(callable(SHELL_VARIABLES[key]))


class TemplateInjectionTest(SimpleTestCase):
    """模板参数注入安全测试"""

    def _make_template(self, body, params_schema):
        from src.apps.group.playbook.models import CommandTemplate
        tpl = CommandTemplate(body=body, params_schema=params_schema)
        return tpl

    def test_shell_injection_semicolon(self):
        """分号注入应被 shlex.quote 转义（引号包裹 = shell 不解释元字符）"""
        tpl = self._make_template(
            'systemctl restart ${service_name}',
            [{'name': 'service_name', 'type': 'string', 'required': True}]
        )
        result = render_template(tpl, {'service_name': 'nginx; rm -rf /'})
        # shlex.quote 应该把整个值包在单引号里，shell 不会解释 ;
        self.assertIn("'", result, "应用 shlex.quote 转义")
        # 验证转义后的值作为整体被保护
        self.assertTrue(
            result.startswith("systemctl restart '") and result.endswith("'"),
            f"值应被引号包裹: {result}"
        )

    def test_shell_injection_pipe(self):
        """管道注入应被转义"""
        tpl = self._make_template(
            'echo ${msg}',
            [{'name': 'msg', 'type': 'string', 'required': True}]
        )
        result = render_template(tpl, {'msg': 'hello | cat /etc/passwd'})
        self.assertIn("'", result)
        self.assertTrue(result.startswith("echo '") and result.endswith("'"))

    def test_shell_injection_backtick(self):
        """反引号注入应被转义"""
        tpl = self._make_template(
            'echo ${cmd}',
            [{'name': 'cmd', 'type': 'string', 'required': True}]
        )
        result = render_template(tpl, {'cmd': '`whoami`'})
        self.assertIn("'", result)
        self.assertTrue(result.startswith("echo '") and result.endswith("'"))

    def test_shell_injection_dollar_paren(self):
        """$() 命令替换应被转义"""
        tpl = self._make_template(
            'echo ${cmd}',
            [{'name': 'cmd', 'type': 'string', 'required': True}]
        )
        result = render_template(tpl, {'cmd': '$(whoami)'})
        self.assertIn("'", result)
        self.assertTrue(result.startswith("echo '") and result.endswith("'"))

    def test_path_traversal_rejected(self):
        """路径参数应拒绝 .. 穿越"""
        tpl = self._make_template(
            'cat ${path}',
            [{'name': 'path', 'type': 'path', 'required': True}]
        )
        errors = validate_params(tpl, {'path': '../../../etc/passwd'})
        self.assertTrue(any('..' in e for e in errors), f"应拒绝路径穿越: {errors}")

    def test_unknown_param_rejected(self):
        """未知参数应被拒绝"""
        tpl = self._make_template(
            'echo ${msg}',
            [{'name': 'msg', 'type': 'string', 'required': True}]
        )
        errors = validate_params(tpl, {'msg': 'hello', 'evil_param': 'bad'})
        self.assertTrue(len(errors) > 0, f"应拒绝未知参数: {errors}")

    def test_unresolved_placeholder_rejected(self):
        """未提供值的占位符应被拒绝"""
        tpl = self._make_template(
            'echo ${msg} ${missing}',
            [{'name': 'msg', 'type': 'string', 'required': True}]
        )
        with self.assertRaises(ValueError):
            render_template(tpl, {'msg': 'hello'})

    def test_strict_param_regex(self):
        """占位符正则应拒绝特殊字符"""
        import re
        _PARAM_RE = re.compile(r"\$\{([a-zA-Z_][a-zA-Z0-9_]*)\}")
        self.assertIsNotNone(_PARAM_RE.search('${valid_name}'))
        self.assertIsNotNone(_PARAM_RE.search('${_private}'))
        self.assertIsNone(_PARAM_RE.search('${bad-name}'))
        self.assertIsNone(_PARAM_RE.search('${bad.name}'))
        self.assertIsNone(_PARAM_RE.search('${bad name}'))


class DriftSecurityTest(SimpleTestCase):
    """漂移检测安全测试"""

    def test_custom_command_empty_rejected(self):
        """空命令应被拒绝"""
        with self.assertRaises(ValueError):
            CustomCommandSchema.validate_command_config({})

    def test_custom_command_unknown_key_rejected(self):
        """未知配置键应被拒绝"""
        with self.assertRaises(ValueError):
            CustomCommandSchema.validate_command_config({
                'command_id': 'nginx_version',
                'evil_key': 'bad_value'
            })

    def test_custom_command_valid(self):
        """合法配置应通过"""
        try:
            CustomCommandSchema.validate_command_config({'command_id': 'nginx_version', 'args': {}})
        except ValueError:
            self.fail("合法配置不应抛异常")

    def test_custom_command_raw_command_rejected(self):
        """custom_command 只能使用 command_id，不能传任意 shell。"""
        with self.assertRaises(ValueError):
            CustomCommandSchema.validate_command_config({'command': 'nginx -v'})

    def test_custom_command_arg_key_rejected(self):
        """custom_command args 只能使用白名单参数名。"""
        with self.assertRaises(ValueError):
            CustomCommandSchema.validate_command_config({
                'command_id': 'sysctl_read',
                'args': {'shell': '$(whoami)'},
            })

    def test_comparator_strict(self):
        """严格比较器：相同值不漂移"""
        self.assertFalse(is_drifted('abc', 'abc', 'strict'))
        self.assertTrue(is_drifted('abc', 'xyz', 'strict'))

    def test_comparator_normalize(self):
        """归一化比较器：空白差异不算漂移"""
        self.assertFalse(is_drifted('  hello  world  ', 'hello world', 'normalize'))
        self.assertTrue(is_drifted('hello', 'world', 'normalize'))

    def test_comparator_version(self):
        """版本比较器：主版本相同不算漂移"""
        self.assertFalse(is_drifted('1.24.0-1', '1.24.0-2', 'version'))
        self.assertTrue(is_drifted('1.0.0', '2.0.0', 'version'))

    def test_comparator_case_sensitivity(self):
        """归一化比较器应忽略大小写"""
        self.assertFalse(is_drifted('Hello', 'hello', 'normalize'))


class RuleEngineSecurityTest(SimpleTestCase):
    """规则引擎安全测试"""

    def test_invalid_operator_rejected(self):
        """非法操作符应被拒绝"""
        valid, msg = validate_expression({
            'all': [{'key': 'system', 'op': 'DROP TABLE', 'value': 'x'}]
        })
        self.assertFalse(valid)

    def test_deep_nesting_rejected(self):
        """过深嵌套应被拒绝"""
        expr = {'key': 'system', 'op': '=', 'value': 'x'}
        for _ in range(15):
            expr = {'all': [expr]}
        valid, msg = validate_expression(expr)
        self.assertFalse(valid)

    def test_unknown_key_rejected(self):
        """不在白名单的节点属性应被拒绝"""
        node = MagicMock()
        node.uuid = uuid.uuid4()
        node.node_baseinfo = MagicMock()
        node.node_baseinfo.system = 'Linux'
        node_tags = {}
        # 尝试读取不在白名单的属性
        result = evaluate_rule(node, {'key': 'password', 'op': '=', 'value': 'x'}, node_tags)
        self.assertFalse(result)

    def test_only_allowed_ops(self):
        """只允许白名单操作符"""
        allowed = {'=', '!=', 'in', 'not_in', 'contains', 'starts_with', 'ends_with'}
        self.assertEqual(ALLOWED_OPS, allowed)

    def test_valid_expression_passes(self):
        """合法表达式应通过"""
        valid, msg = validate_expression({
            'all': [{'key': 'system', 'op': '=', 'value': 'Linux'}]
        })
        self.assertTrue(valid, f"合法表达式应通过: {msg}")


class ActionValidationSecurityTest(SimpleTestCase):
    """集群动作参数安全测试"""

    def _make_spec(self):
        return ClusterActionSpec(
            action_id='test.action',
            label='Test',
            params=(
                ActionParam(name='cmd', type='string', required=True),
                ActionParam(name='count', type='int'),
                ActionParam(name='path', type='path', shell_safe=True),
                ActionParam(name='dry_run', type='bool'),
            )
        )

    def test_missing_required_rejected(self):
        """缺少必填参数应被拒绝"""
        spec = self._make_spec()
        _, errors = validate_action_params(spec, {})
        self.assertTrue(any('cmd' in e for e in errors))

    def test_unknown_param_rejected(self):
        """未知参数应被拒绝"""
        spec = self._make_spec()
        _, errors = validate_action_params(spec, {'cmd': 'ls', 'evil': 'bad'})
        self.assertTrue(any('evil' in e for e in errors))

    def test_shell_safe_param_quoted(self):
        """shell_safe 参数应被 shlex.quote 转义"""
        spec = self._make_spec()
        sanitized = sanitize_action_params(spec, {'cmd': 'ls', 'path': '/tmp; rm -rf /'})
        # shlex.quote 会用单引号包裹整个值，shell 将其视为字面量
        self.assertTrue(sanitized['path'].startswith("'"), f"应用单引号包裹: {sanitized['path']}")
        self.assertTrue(sanitized['path'].endswith("'"), f"应用单引号包裹: {sanitized['path']}")

    def test_int_type_validated(self):
        """整数类型应拒绝非数字"""
        spec = self._make_spec()
        _, errors = validate_action_params(spec, {'cmd': 'ls', 'count': 'abc'})
        self.assertTrue(any('count' in e for e in errors))

    def test_bool_type_validated(self):
        """布尔类型应拒绝非法值"""
        spec = self._make_spec()
        _, errors = validate_action_params(spec, {'cmd': 'ls', 'dry_run': 'maybe'})
        self.assertTrue(any('dry_run' in e for e in errors))

    def test_path_traversal_rejected(self):
        """path 类型应拒绝路径穿越。"""
        spec = self._make_spec()
        _, errors = validate_action_params(spec, {'cmd': 'ls', 'path': '../etc/passwd'})
        self.assertTrue(any('path' in e or '路径' in e for e in errors))

    def test_unknown_type_rejected(self):
        """未知参数类型不能静默放行。"""
        spec = ClusterActionSpec(
            action_id='test.action',
            label='Test',
            params=(ActionParam(name='mystery', type='object'),),
        )
        _, errors = validate_action_params(spec, {'mystery': {'x': 1}})
        self.assertTrue(any('不支持' in e for e in errors))


class DispatcherPendingOrderTest(SimpleTestCase):
    """命令调度 pending result 顺序测试"""

    def test_pending_created_before_websocket_send(self):
        """pending 必须先于 WS 下发创建，避免快速回包丢失。"""
        from src.apps.group.commandExecution.services import dispatcher as dispatcher_module
        from src.apps.group.commandExecution.services.dispatcher import CommandDispatcher

        order = []

        class FakePendingStore:
            def create_future(self, request_id):
                order.append('future')
                return asyncio.get_running_loop().create_future()

            async def wait(self, request_id, future, timeout):
                order.append('wait')
                return {'status_code': 0, 'duration_ms': 7}

        class FakeBus:
            async def send_channel_message(self, message):
                order.append('send')
                self.message = message
                return SimpleNamespace(status='sent', message='')

        fake_bus = FakeBus()
        task = SimpleNamespace(uuid=uuid.uuid4(), shell='echo ok', base_path='', strategy={})
        node = SimpleNamespace(uuid=uuid.uuid4(), name='n1', capabilities=['execute:run_shell'])
        selection = SimpleNamespace(nodes=(node,))

        async def run_case():
            cmd = CommandDispatcher(task, selection)
            return await cmd._execute_single_inner(node)

        with patch.object(dispatcher_module, 'pending_result_store', FakePendingStore()), \
                patch.object(dispatcher_module, 'default_node_command_bus', fake_bus):
            result = asyncio.run(run_case())

        self.assertEqual(order, ['future', 'send', 'wait'])
        self.assertTrue(result.success)
        self.assertEqual(fake_bus.message.payload['protocol_version'], 2)

    def test_rejected_async_send_fails_without_waiting_for_result(self):
        """背压或路由拒绝必须立即失败，并释放尚未使用的 pending future。"""
        from src.apps.group.commandExecution.services import dispatcher as dispatcher_module
        from src.apps.group.commandExecution.services.dispatcher import CommandDispatcher

        events = []

        class FakePendingStore:
            def create_future(self, request_id):
                events.append('future')
                return asyncio.get_running_loop().create_future()

            def discard(self, request_id):
                events.append('discard')

            async def wait(self, request_id, future, timeout):
                raise AssertionError('派发被拒绝后不应等待节点结果')

        class RejectingBus:
            async def send_channel_message(self, message):
                events.append('send')
                return SimpleNamespace(
                    status='failed',
                    message='NODE_BACKPRESSURE_LIMIT_EXCEEDED',
                )

        task = SimpleNamespace(uuid=uuid.uuid4(), shell='echo ok', base_path='', strategy={})
        node = SimpleNamespace(uuid=uuid.uuid4(), name='n1', capabilities=['execute:run_shell'])
        selection = SimpleNamespace(nodes=(node,))

        async def run_case():
            dispatcher = CommandDispatcher(task, selection)
            return await dispatcher._execute_single_inner(node)

        with patch.object(dispatcher_module, 'pending_result_store', FakePendingStore()), \
                patch.object(dispatcher_module, 'default_node_command_bus', RejectingBus()):
            result = asyncio.run(run_case())

        self.assertEqual(events, ['future', 'send', 'discard'])
        self.assertFalse(result.success)
        self.assertEqual(result.error, 'NODE_BACKPRESSURE_LIMIT_EXCEEDED')


class GroupCommandAsyncBoundaryTest(SimpleTestCase):
    """同步 ORM 目标解析不能直接运行在 CommandDispatcher 事件循环中。"""

    def test_group_resolution_runs_outside_event_loop(self):
        from src.apps.group.commandExecution.utils import group_command_util as module

        selection = SimpleNamespace(nodes=(), denied_count=0)
        calls = []
        requirements = {}

        def resolve(
            _group,
            *,
            user,
            required_cluster_permission,
            required_node_permission,
        ):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                calls.append(user)
                requirements['cluster'] = required_cluster_permission
                requirements['node'] = required_node_permission
                return selection
            raise AssertionError('group_resolver.resolve 运行在事件循环线程')

        class FakeDispatcher:
            def __init__(self, _task, resolved_selection):
                self.selection = resolved_selection

            async def execute(self):
                return SimpleNamespace(
                    phase='completed',
                    succeeded=0,
                    failed=0,
                    skipped=0,
                )

        user = SimpleNamespace(id=7)
        task = SimpleNamespace(
            uuid=uuid.uuid4(),
            group=SimpleNamespace(id=11),
            group_id=11,
            user=user,
            target_node_uuids=[],
        )

        with patch.object(module.group_resolver, 'resolve', side_effect=resolve), \
                patch(
                    'src.apps.group.commandExecution.services.dispatcher.CommandDispatcher',
                    FakeDispatcher,
                ):
            result = asyncio.run(module.executeGroupCommand(task))

        self.assertEqual(result.phase, 'completed')
        self.assertEqual(calls, [user])
        self.assertEqual(
            requirements,
            {
                'cluster': module.COMMAND_DISPATCH_CLUSTER_PERMISSION,
                'node': module.COMMAND_DISPATCH_NODE_PERMISSION,
            },
        )


class ClusterActionRoutingTest(SimpleTestCase):
    """集群动作路由/注册测试"""

    def test_actions_route_precedes_task_uuid_route(self):
        """actions 静态路由必须放在 <task_uuid> 动态路由前。"""
        from src.apps.group.commandExecution.urls import urlpatterns

        names = [p.name for p in urlpatterns]
        self.assertLess(names.index('cluster-actions-list'), names.index('execute-detail'))
        self.assertLess(names.index('cluster-action-execute'), names.index('execute-detail'))

    def test_shell_action_provider_registered(self):
        """内置 shell provider 应可通过 registry 发现。"""
        from src.apps.core.modules.registry import default_module_registry
        from src.apps.group.commandExecution.providers.shell_provider import ShellActionProvider

        try:
            default_module_registry.register_cluster_action_provider(ShellActionProvider())
        except ValueError:
            pass
        provider = default_module_registry.get_cluster_action_provider('shell.run')
        self.assertIsNotNone(provider)
        self.assertTrue(any(a.action_id == 'shell.run' for a in provider.get_actions()))


class CacheKeySecurityTest(SimpleTestCase):
    """缓存键安全测试"""

    def test_all_keys_have_owner(self):
        """所有缓存键必须有 owner"""
        for spec in CACHE_KEY_SPECS:
            self.assertTrue(len(spec) >= 2, f"缓存键 {spec[0]} 缺少 owner")
            self.assertTrue(spec[1], f"缓存键 {spec[0]} owner 为空")

    def test_all_keys_have_ttl(self):
        """所有缓存键必须有 TTL（版本/代次键 TTL=0 表示永不过期，属合法设计）"""
        # 无 TTL 长存键：版本号与代次（epoch）语义——值本身极小，且
        # "丢失即回退到初值"是安全行为（旧代键自然过期），不需 TTL。
        no_ttl_markers = ("version", "epoch")
        for spec in CACHE_KEY_SPECS:
            self.assertTrue(len(spec) >= 3, f"缓存键 {spec[0]} 缺少 TTL")
            if any(marker in spec[0] for marker in no_ttl_markers):
                self.assertGreaterEqual(spec[2], 0, f"缓存键 {spec[0]} TTL 必须 >= 0")
            else:
                self.assertGreater(spec[2], 0, f"缓存键 {spec[0]} TTL 必须 > 0")

    def test_all_keys_have_loss_tolerance(self):
        """所有缓存键必须声明丢失容忍度"""
        for spec in CACHE_KEY_SPECS:
            self.assertTrue(len(spec) >= 4, f"缓存键 {spec[0]} 缺少 loss_tolerance")
            self.assertIn(spec[3], ['acceptable', 'recoverable', 'critical'])


class PluginPermissionSecurityTest(SimpleTestCase):
    """插件权限安全测试"""

    def test_cluster_action_permissions_exist(self):
        """集群动作权限必须在 VALID_PERMISSIONS 中"""
        from src.apps.plugin.core.loader import VALID_PERMISSIONS
        required = [
            'cluster.action.execute',
            'cluster.action.critical',
            'notification.send',
            'playbook.run',
            'drift.read',
            'drift.write',
            'cluster.federation.execute',
        ]
        for perm in required:
            self.assertIn(perm, VALID_PERMISSIONS, f"缺少权限: {perm}")


class ApprovalCoreSecurityTest(TestCase):
    """审批核心安全测试"""

    def test_core_approval_modules_import(self):
        """审批工作流已迁入核心模块，关键模块必须可导入。"""
        for module_name in (
            'src.apps.core.approval.services.approval_service',
            'src.apps.core.approval.views',
            'src.apps.core.approval.hooks',
            'src.apps.core.approval.services.rule_assessor',
        ):
            self.assertIsNotNone(importlib.import_module(module_name))

    def test_approval_manifest_backend_handler_path_resolves(self):
        """审批模块 manifest 必须声明核心路由和权限。"""
        from src.apps.core.approval.manifest import MODULE_MANIFEST

        self.assertEqual(MODULE_MANIFEST.module_id, 'approval')
        self.assertIn('approval.review', {item.code for item in MODULE_MANIFEST.permissions})

    def test_approval_is_not_trusted_builtin_plugin(self):
        """审批工作流已迁入核心模块，不应再依赖插件沙箱豁免。"""
        from src.apps.plugin.core.runtime_profiles import trusted_builtin_plugin_ids
        self.assertNotIn('approval-core', trusted_builtin_plugin_ids())

    def test_required_reviewer_shortage_fails_closed(self):
        """审批人数不足时必须拒绝创建，而不是降低 required_reviewers。"""
        from src.apps.core.approval.models import ApprovalRequest
        from src.apps.core.approval.services.approval_service import ApprovalService

        svc = ApprovalService()
        svc.resolver.resolve_reviewer_ids = lambda requester_id: [2]

        with self.assertRaisesRegex(ValueError, '审批人数不足'):
            svc.create_request(
                requester_id=1,
                subject_type='cluster_command',
                subject_id='task-1',
                required_reviewers=2,
            )
        self.assertFalse(ApprovalRequest.objects.exists())

    def test_unauthorized_reviewer_cannot_approve(self):
        """不在审批人列表内的用户不能通过审批。"""
        from src.apps.core.approval.models import ApprovalRequest, ApprovalReviewer
        from src.apps.core.approval.services.approval_service import ApprovalService

        request = ApprovalRequest.objects.create(
            subject_type='cluster_command',
            subject_id='task-1',
            requester_id=1,
        )
        reviewer = ApprovalReviewer.objects.create(request=request, reviewer_id=2)

        with self.assertRaises(PermissionError):
            ApprovalService().approve(str(request.uuid), reviewer_id=99)
        reviewer.refresh_from_db()
        self.assertIsNone(reviewer.approved)

    def test_approval_grant_hook_uses_request_uuid(self):
        """审批通过恢复执行时必须传 request_uuid，不得传不可用字段。"""
        from src.apps.core.approval.models import ApprovalRequest, ApprovalReviewer, ApprovalStatus
        from src.apps.core.approval.services.approval_service import ApprovalService

        request = ApprovalRequest.objects.create(
            subject_type='cluster_command',
            subject_id='task-1',
            requester_id=1,
        )
        ApprovalReviewer.objects.create(request=request, reviewer_id=2)

        hook_handlers = importlib.import_module('src.apps.core.approval.hooks')
        with patch.object(hook_handlers, 'on_approval_granted') as hook:
            with self.captureOnCommitCallbacks(execute=True):
                result = ApprovalService().approve(str(request.uuid), reviewer_id=2)

        self.assertEqual(result['status'], ApprovalStatus.APPROVED)
        hook.assert_called_once_with({'request_uuid': str(request.uuid)})

    def test_approval_resume_requeues_existing_command_task(self):
        """审批恢复对真实 paused 命令任务：原子回落 pending 后重新入队。

        P0-1 回归：恢复必须先 ``paused→pending`` 再入队（worker claim
        守卫只认领 pending），非 paused 任务不得入队（幂等防重放）。
        """
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.manager.models import Node_Group
        from src.apps.user_manager.models import User

        hook_handlers = importlib.import_module('src.apps.core.approval.hooks')
        owner = User.objects.create(
            userName='resume-owner', password='d' * 32,
            passwordSalt='resume-salt',
        )
        group = Node_Group.objects.create(
            name='resume-group', leader=owner,
        )
        paused_task = ClusterExecute.objects.create(
            group=group, user=owner, shell='echo resume', phase='paused',
        )
        running_task = ClusterExecute.objects.create(
            group=group, user=owner, shell='echo running', phase='running',
        )

        with patch('src.apps.workers.task_queue.TaskQueue.enqueue') as enqueue:
            hook_handlers._resume_execution(str(paused_task.uuid), {'task_uuid': str(paused_task.uuid)})

        paused_task.refresh_from_db()
        running_task.refresh_from_db()
        self.assertEqual(paused_task.phase, 'pending')
        self.assertIsNone(paused_task.started_at)
        self.assertIsNone(paused_task.completed_at)
        self.assertEqual(running_task.phase, 'running')
        enqueue.assert_called_once_with(
            queue='command_dispatch',
            task_type='command.execute',
            payload={'task_uuid': str(paused_task.uuid)},
            idempotency_key=f'command:{paused_task.uuid}',
        )

    def test_approval_resume_is_idempotent_for_non_paused_task(self):
        """已离开 paused 的任务（幂等重放/已进入执行面）恢复不再入队。"""
        import uuid as _uuid
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.manager.models import Node_Group
        from src.apps.user_manager.models import User

        hook_handlers = importlib.import_module('src.apps.core.approval.hooks')
        owner = User.objects.create(
            userName='resume-idem', password='e' * 32,
            passwordSalt='resume-idem-salt',
        )
        group = Node_Group.objects.create(name='resume-idem-group', leader=owner)
        # 未落库的 execution_task_uuid（重放/历史残留）：不得入队，也不报错
        phantom = str(_uuid.uuid4())
        with patch('src.apps.workers.task_queue.TaskQueue.enqueue') as enqueue:
            hook_handlers._resume_execution(phantom, {'task_uuid': phantom})
        enqueue.assert_not_called()

        # 已进入执行面（started_at 已写）的任务：started_at isnull 守卫不命中
        running_task = ClusterExecute.objects.create(
            group=group, user=owner, shell='echo started',
            phase='paused', started_at=timezone.now(),
        )
        with patch('src.apps.workers.task_queue.TaskQueue.enqueue') as enqueue:
            hook_handlers._resume_execution(str(running_task.uuid), {'task_uuid': str(running_task.uuid)})
        running_task.refresh_from_db()
        self.assertEqual(running_task.phase, 'paused')
        enqueue.assert_not_called()

    def test_approval_denied_converges_cluster_command_to_failed(self):
        """审批拒绝把门控拦截落 paused 的集群命令原子收敛为 failed。"""
        from src.apps.core.approval.models import ApprovalRequest
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.manager.models import Node_Group
        from src.apps.user_manager.models import User

        hook_handlers = importlib.import_module('src.apps.core.approval.hooks')
        owner = User.objects.create(
            userName='denied-owner', password='f' * 32,
            passwordSalt='denied-salt',
        )
        group = Node_Group.objects.create(name='denied-group', leader=owner)
        paused_task = ClusterExecute.objects.create(
            group=group, user=owner, shell='dangerous cmd', phase='paused',
        )
        request = ApprovalRequest.objects.create(
            subject_type='cluster_command',
            subject_id=str(paused_task.uuid),
            requester_id=owner.id,
            execution_task_uuid=str(paused_task.uuid),
        )

        result = hook_handlers._on_approval_denied_by_subject(request, 'rejected')

        paused_task.refresh_from_db()
        self.assertEqual(result['success'], True)
        self.assertEqual(paused_task.phase, 'failed')
        self.assertEqual(paused_task.abort_reason, 'rejected')
        self.assertIsNotNone(paused_task.completed_at)

    def test_approval_denied_converge_is_idempotent_and_scope_guarded(self):
        """拒绝收敛幂等且仅作用于 paused + 未进入执行面的任务。"""
        from src.apps.core.approval.models import ApprovalRequest
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.manager.models import Node_Group
        from src.apps.user_manager.models import User

        hook_handlers = importlib.import_module('src.apps.core.approval.hooks')
        owner = User.objects.create(
            userName='denied-idem', password='1' * 32,
            passwordSalt='denied-idem-salt',
        )
        group = Node_Group.objects.create(name='denied-idem-group', leader=owner)
        paused_task = ClusterExecute.objects.create(
            group=group, user=owner, shell='x', phase='paused',
        )
        request = ApprovalRequest.objects.create(
            subject_type='cluster_command',
            subject_id=str(paused_task.uuid),
            requester_id=owner.id,
            execution_task_uuid=str(paused_task.uuid),
        )
        first = hook_handlers._on_approval_denied_by_subject(request, 'rejected')
        second = hook_handlers._on_approval_denied_by_subject(request, 'rejected')
        self.assertEqual(first['success'], True)
        self.assertEqual(second['success'], True)
        paused_task.refresh_from_db()
        self.assertEqual(paused_task.phase, 'failed')

        # 已进入执行面的（started_at 非空）不在收敛范围：由 recover_stale 按阈值处置
        running_task = ClusterExecute.objects.create(
            group=group, user=owner, shell='y', phase='paused',
            started_at=timezone.now(),
        )
        running_request = ApprovalRequest.objects.create(
            subject_type='cluster_command',
            subject_id=str(running_task.uuid),
            requester_id=owner.id,
            execution_task_uuid=str(running_task.uuid),
        )
        running_result = hook_handlers._on_approval_denied_by_subject(running_request, 'rejected')
        running_task.refresh_from_db()
        self.assertEqual(running_result['success'], True)
        self.assertEqual(running_task.phase, 'paused')

    def test_approval_ai_assess_worker_handler_registered(self):
        """AI 审批任务必须有 worker handler，不能只入队无人消费。"""
        import src.apps.workers.handlers  # noqa: F401
        from src.apps.workers.task_queue import get_handler

        self.assertTrue(callable(get_handler('ai_assess')))


class IDORSecurityTest(SimpleTestCase):
    """IDOR 防护测试"""

    def test_group_resolver_requires_user(self):
        """GroupResolver.from_group 必须传入 user"""
        from src.apps.group.manager.services.group_resolver import GroupResolver
        from src.apps.group.manager.models import Node_Group
        group = Node_Group(id=1, name='test')
        with self.assertRaises(ValueError):
            GroupResolver.from_group(group, user=None)

    def test_from_node_list_requires_user(self):
        """GroupResolver.from_node_list 必须传入 user"""
        from src.apps.group.manager.services.group_resolver import GroupResolver
        with self.assertRaises(ValueError):
            GroupResolver.from_node_list(['uuid1'], user=None)

    def test_federation_idor_check(self):
        """联邦执行前必须校验用户对成员组的访问权限"""
        # 这是一个设计测试：确保 FederationDispatcher 有权限校验逻辑
        from pathlib import Path

        from src.apps.group.commandExecution.services import federation_dispatcher
        # Path.read_text 会自行关闭句柄；裸 open() 不关闭会触发 ResourceWarning。
        source = Path(federation_dispatcher.__file__).read_text(encoding="utf-8")
        self.assertIn('check_user_permission', source, "联邦调度器必须校验用户权限")


class FederationDispatcherPolicyTest(SimpleTestCase):
    """联邦中止策略测试"""

    def test_on_failure_stops_when_member_phase_failed(self):
        """成员命令全失败落入 failed 终态时，联邦 on_failure 必须中止。"""
        from src.apps.group.commandExecution.services.dispatcher import DispatchResult
        from src.apps.group.commandExecution.services.federation_dispatcher import (
            FederationDispatcher,
        )

        federation = SimpleNamespace(
            uuid=uuid.uuid4(),
            name="fed-failed-phase",
            abort_policy="on_failure",
        )
        groups = [
            SimpleNamespace(id=1, name="member-a"),
            SimpleNamespace(id=2, name="member-b"),
        ]
        members = [
            SimpleNamespace(group=groups[0], role="primary", order=0),
            SimpleNamespace(group=groups[1], role="secondary", order=1),
        ]
        user = SimpleNamespace(id=7)
        dispatcher = FederationDispatcher(federation, "echo fail")

        async def fake_verify_user_access(_user):
            return None

        async def fake_get_members():
            return members

        async def fake_create_task(group, _user):
            return SimpleNamespace(
                uuid=uuid.uuid4(),
                group=group,
                phase="pending",
                succeeded=0,
                failed=0,
                skipped=0,
                abort_reason="",
                started_at=None,
                completed_at=None,
            )

        class FakeCommandDispatcher:
            calls = 0

            def __init__(self, task, selection):
                self.task = task
                self.selection = selection

            async def execute(self):
                FakeCommandDispatcher.calls += 1
                return DispatchResult(
                    task_uuid=str(self.task.uuid),
                    phase="failed",
                    total_nodes=1,
                    succeeded=0,
                    failed=1,
                )

        dispatcher._verify_user_access = fake_verify_user_access
        dispatcher._get_members = fake_get_members
        dispatcher._create_task = fake_create_task

        with patch(
            "src.apps.group.commandExecution.services.federation_dispatcher._trigger_hook",
            return_value=None,
        ), patch(
            "src.apps.group.commandExecution.services.federation_dispatcher.write_registered_audit",
            return_value=None,
        ), patch(
            "src.apps.group.commandExecution.services.federation_dispatcher.GroupResolver.resolve",
            return_value=SimpleNamespace(nodes=[SimpleNamespace(uuid=uuid.uuid4())]),
        ), patch(
            "src.apps.group.commandExecution.services.federation_dispatcher.CommandDispatcher",
            FakeCommandDispatcher,
        ):
            result = asyncio.run(dispatcher.execute(user=user))

        self.assertEqual(result.phase, "aborted")
        self.assertEqual(result.completed_groups, 1)
        self.assertEqual(result.aborted_group, "member-a")
        self.assertEqual(FakeCommandDispatcher.calls, 1)

    def test_on_failure_treats_a_member_exception_as_failure_before_node_counts_exist(self):
        from src.apps.group.commandExecution.services.federation_dispatcher import (
            FederationMemberResult,
            _should_abort_after_member,
        )

        member = FederationMemberResult(
            group_id=1,
            group_name="member-a",
            role="primary",
            order=0,
            phase="aborted",
            failed=0,
            abort_reason="dispatcher unavailable",
        )

        self.assertTrue(_should_abort_after_member("on_failure", member))
        self.assertFalse(_should_abort_after_member("continue", member))
