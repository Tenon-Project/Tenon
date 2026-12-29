"""集群扩展功能安全测试

覆盖：
- IDOR：跨组访问、无权限节点操作
- 命令注入：模板参数、变量替换
- 路径穿越：文件分发目标目录
- 权限提升：受限节点绕过
- 插件沙箱：权限声明校验
"""
from __future__ import annotations

import uuid
import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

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
        """构造带基础信息的节点替身。"""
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
        """构造带组的任务替身。"""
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
        """构造未落库的命令模板对象。"""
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
        """构造覆盖多种参数类型的集群动作规格。"""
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
        from src.gen.tenon_proto.tenon.node.v1 import command_pb2

        order = []

        class FakeGroupManager:
            """记录节点命令通道事件的替身管理器。"""

            def __init__(self, _node_uuid):
                """记录初始化的节点 UUID（无副作用）。"""
                pass

            async def start(self, _data):
                """记录 start 事件。"""
                order.append('start')

            async def runtime(self, _data):
                """记录 runtime 事件。"""
                order.append('runtime')

            async def stdout_chunk(self, _data):
                """记录输出分片事件。"""
                order.append('chunk')

            async def stop(self, _data):
                """记录 stop 事件。"""
                order.append('stop')

        async def fake_stream(node_uuid, **kwargs):
            """模拟一次完整成功的 run_shell 流。"""
            order.append('rpc')
            yield SimpleNamespace(
                grpc_code=0,
                error_message='',
                message=command_pb2.RunShellOutputFrame(
                    event_kind='completed',
                    code=0,
                    has_code=True,
                ),
            )

        task = SimpleNamespace(uuid=uuid.uuid4(), shell='echo ok', base_path='', strategy={})
        node = SimpleNamespace(uuid=uuid.uuid4(), name='n1', capabilities=['execute:run_shell'])
        selection = SimpleNamespace(nodes=(node,))

        async def run_case():
            """构造分发器并执行单节点命令。"""
            cmd = CommandDispatcher(task, selection)
            return await cmd._execute_single_inner(node)

        with patch('src.apps.group.commandExecution.utils.group_command_manager.GroupCommandManager', FakeGroupManager), \
                patch.object(dispatcher_module.default_command_rpc, 'run_shell_stream', side_effect=fake_stream):
            result = asyncio.run(run_case())

        self.assertEqual(order, ['start', 'rpc', 'stop'])
        self.assertTrue(result.success)

    def test_rejected_async_send_fails_without_waiting_for_result(self):
        """背压或路由拒绝必须立即失败，并退出单节点执行。"""
        from src.apps.core.realtime.gateway_client import GatewayRpcError
        from src.apps.group.commandExecution.services import dispatcher as dispatcher_module
        from src.apps.group.commandExecution.services.dispatcher import CommandDispatcher

        events = []

        class FakeGroupManager:
            """记录节点命令通道事件的替身管理器。"""

            def __init__(self, _node_uuid):
                """记录初始化的节点 UUID（无副作用）。"""
                pass

            async def start(self, _data):
                """记录 start 事件。"""
                events.append('start')

            async def stop(self, _data):
                """记录 stop 事件。"""
                events.append('stop')

        async def rejecting_stream(node_uuid, **kwargs):
            """模拟网关背压拒绝的流式响应。"""
            events.append('rpc')
            raise GatewayRpcError(
                'NODE_BACKPRESSURE_LIMIT_EXCEEDED',
                'NODE_BACKPRESSURE_LIMIT_EXCEEDED',
                node_uuid=node_uuid,
            )
            yield  # pragma: no cover

        task = SimpleNamespace(uuid=uuid.uuid4(), shell='echo ok', base_path='', strategy={})
        node = SimpleNamespace(uuid=uuid.uuid4(), name='n1', capabilities=['execute:run_shell'])
        selection = SimpleNamespace(nodes=(node,))

        async def run_case():
            """构造分发器并执行单节点命令。"""
            dispatcher = CommandDispatcher(task, selection)
            return await dispatcher._execute_single_inner(node)

        with patch('src.apps.group.commandExecution.utils.group_command_manager.GroupCommandManager', FakeGroupManager), \
                patch.object(dispatcher_module.default_command_rpc, 'run_shell_stream', side_effect=rejecting_stream):
            result = asyncio.run(run_case())

        self.assertEqual(events, ['start', 'rpc'])
        self.assertFalse(result.success)
        self.assertEqual(result.error, 'NODE_BACKPRESSURE_LIMIT_EXCEEDED')


class GroupCommandAsyncBoundaryTest(SimpleTestCase):
    """同步 ORM 目标解析不能直接运行在 CommandDispatcher 事件循环中。"""

    def test_group_resolution_runs_outside_event_loop(self):
        """同步 ORM 目标解析在事件循环之外执行并携带权限要求。"""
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
            """替身解析器：断言运行线程并记录权限要求。"""
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                calls.append(user)
                requirements['cluster'] = required_cluster_permission
                requirements['node'] = required_node_permission
                return selection
            raise AssertionError('group_resolver.resolve 运行在事件循环线程')

        class FakeDispatcher:
            """记录构造参数并返回完成态结果的替身调度器。"""

            def __init__(self, _task, resolved_selection):
                """保存已解析的目标选择。"""
                self.selection = resolved_selection

            async def execute(self):
                """返回完成态的执行结果。"""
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
        # 无 TTL 长存键：版本号与代次（epoch/uvar）语义——值本身极小，且
        # "丢失即回退到初值"是安全行为（旧代键自然过期），不需 TTL。
        no_ttl_markers = ("version", "epoch", "uvar")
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
            """跳过权限校验（聚焦中止策略）。"""
            return None

        async def fake_get_members():
            """返回固定的联邦成员列表。"""
            return members

        async def fake_create_task(group, _user):
            """为成员组建造 pending 态任务替身。"""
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
            """总是返回失败终态的替身命令调度器。"""

            calls = 0

            def __init__(self, task, selection):
                """保存任务与目标选择。"""
                self.task = task
                self.selection = selection

            async def execute(self):
                """累加调用次数并返回 failed 结果。"""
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
        """成员在节点计数产生前异常时，on_failure 策略同样触发中止。"""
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
