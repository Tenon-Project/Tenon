"""幻键对账测试（P1-7）：node_usage_ 读取方改读真实键 + command_result_ 补写入方。

此前两条链各自断链：
- ``NodePortAdapter.get_usage`` 读 ``node_usage_{uuid}`` —— 一个从无生产写入方的
  幻键（真实键 ``{CACHE_KEY_NODE_USAGE}_{uuid}`` 由遥测心跳写入），故插件 SDK
  ``nodes.usage`` 恒返回 None。修复：改读真实键并按真实遥测帧字段解析。
- ``BasePlugin.get_command_result`` 读 ``command_result_{task_uuid}`` —— 有读取方
  却从无写入方，恒返回空。修复：任务终态后由 dispatcher 聚合各节点结果文件写入该键。
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import uuid

from django.core.cache import cache
from django.test import TransactionTestCase

from src.tests.base import BaseTestCase

from src.apps.group.commandExecution.models import ClusterExecute, ClusterExecuteResult
from src.apps.group.commandExecution.services.dispatcher import (
    _read_recent_lines,
    write_task_command_result_cache,
)
from src.apps.plugin.core.port_adapters import NodePortAdapter
from src.util.cache_keys import CACHE_KEY_NODE_USAGE, CACHE_PREFIX_COMMAND_RESULT

NODE_UUID = str(uuid.uuid4())


def _real_usage_frame() -> dict:
    """遥测心跳落缓存的真实帧形状（与 node_client/telemetry.py 一致）。"""
    return {
        "timestamp": "2026-11-17T00:00:00Z",
        "cpu_usage": 37.5,
        "memory": 2_048_000_000,
        "memory_used": 32.0,
        "swap": 512_000,
        "disk_io": {"read": 10_000, "write": 20_000},
        "loadavg": {"one_minute": 1.1, "five_minute": 0.8, "fifteen_minute": 0.5},
        "network_io": {"_all": {"bytes_sent": 100, "bytes_recv": 200}},
    }


class NodeUsagePortReconciliationTests(BaseTestCase):
    """节点用量读数面（SDK）改读真实键、解析真实帧。"""

    def setUp(self):
        """创建用于用量读取测试的节点。"""
        super().setUp()
        self.node = self.create_node("p17-node-usage")

    def test_get_usage_reads_real_node_usage_key(self):
        """遥测心跳落真实键后，SDK 读数面能解析 cpu/内存/swap/磁盘 IO。"""
        cache.set(f"{CACHE_KEY_NODE_USAGE}_{NODE_UUID}", _real_usage_frame(), timeout=30)
        from src.apps.node_manager.models import Node, Node_BaseInfo

        node = Node.objects.create(
            uuid=NODE_UUID,
            name="real-usage-node",
            token_hash="th_p17real",
            token_salt="salt_p17real",
        )
        Node_BaseInfo.objects.create(node=node, online=True, memory_total=8_000_000_000)

        usage = NodePortAdapter().get_usage(NODE_UUID)

        self.assertIsNotNone(usage)
        self.assertEqual(usage.cpu_usage, 37.5)
        self.assertEqual(usage.memory_used, 2_048_000_000)
        self.assertEqual(usage.memory_total, 8_000_000_000)  # 来自 base_info，非帧
        self.assertEqual(usage.swap_used, 512_000)
        self.assertEqual(usage.disk_io_read, 10_000)
        self.assertEqual(usage.disk_io_write, 20_000)

    def test_get_usage_ignores_legacy_phantom_key(self):
        """旧的幻键 ``node_usage_{uuid}`` 不再被读取——只写旧键应返回 None。"""
        cache.set(f"node_usage_{NODE_UUID}", {"cpu": {"usage": 99}}, timeout=30)
        usage = NodePortAdapter().get_usage(NODE_UUID)
        self.assertIsNone(usage)

    def test_get_usage_returns_none_when_offline(self):
        """无遥测缓存（离线/未上报）时返回 None，而非空对象或抛错。"""
        self.assertIsNone(NodePortAdapter().get_usage(str(uuid.uuid4())))

    def test_get_usage_missing_baseinfo_memory_total_zero(self):
        """帧无 memory_total 字段，Node_BaseInfo 缺行时 memory_total 回退 0。"""
        from src.apps.node_manager.models import Node

        node = Node.objects.create(
            uuid=NODE_UUID,
            name="no-baseinfo-node",
            token_hash="th_p17nobase",
            token_salt="salt_p17nobase",
        )
        cache.set(f"{CACHE_KEY_NODE_USAGE}_{NODE_UUID}", _real_usage_frame(), timeout=30)
        usage = NodePortAdapter().get_usage(NODE_UUID)
        self.assertIsNotNone(usage)
        self.assertEqual(usage.memory_total, 0)
        self.assertEqual(usage.cpu_usage, 37.5)


class _ResultFileWriter:
    """按 ClusterExecuteResult 语义把节点 stdout 写入权威结果文件。"""

    def __init__(self, save_dir: str, result_uuid, lines: list[str]):
        """按结果 UUID 在指定目录写入节点输出文件。"""
        self.result_uuid = result_uuid
        import os

        path = os.path.join(save_dir, str(result_uuid))
        with open(path, "w", encoding="utf-8") as handle:
            for line in lines:
                handle.write(f"{line}\n")


def _same_thread_sync_to_async(func, **kwargs):
    """保留备查：不再使用，writer 测试改用 TransactionTestCase。

    ``sync_to_async`` 跨线程读 django TestCase 的未提交事务数据不可见，
    多线程 DB 测试须用 TransactionTestCase（既有口径：
    sync_to_async + ORM 需 TransactionTestCase）。
    """

    async def wrapper(*args, **wkwargs):
        """直接同步调用原函数（不做跨线程切换）。"""
        return func(*args, **wkwargs)

    return wrapper


class CommandResultWriterReconciliationTests(TransactionTestCase):
    """任务终态后聚合各节点结果文件写入 command_result_{task_uuid}，补上缺失写入方。

    用 TransactionTestCase：``write_task_command_result_cache`` 经
    ``sync_to_async(thread_sensitive=True)`` 把 ORM 查询丢到线程池线程，
    该线程看不到 TestCase 的未提交事务数据；TransactionTestCase 用真实
    提交/flush，跨线程可见（与 sync_to_async + ORM 的标准测试口径一致）。
    """

    def setUp(self):
        """准备管理员账户、结果落盘目录与文件清理列表。"""
        super().setUp()
        from django.apps import apps as django_apps

        self.admin_user = self._bootstrap_admin()
        self.save_dir = django_apps.get_app_config("node_manager").group_command_result_save_dir
        os.makedirs(self.save_dir, exist_ok=True)
        self._created_files: list[str] = []

    def tearDown(self):
        """删除本用例创建的节点结果文件。"""
        for path in self._created_files:
            try:
                os.remove(path)
            except OSError:
                pass
        super().tearDown()

    def _bootstrap_admin(self):
        """无测试用户夹具可用，自建管理员账户。"""
        from src.apps.user_manager.models import User

        from src.apps.permission_manager.models import (
            GroupPermissionNode,
            PermissionGroup,
            UserGroupMembership,
        )

        user, _ = User.objects.update_or_create(
            id=1,
            defaults={
                "userName": "admin",
                "realName": "Administrator",
                "email": "admin@test.com",
                "password": hashlib.md5("Admin@123456".encode()).hexdigest(),
                "passwordSalt": "testsalt_admin_txn",
                "disable": False,
                "isNewUser": False,
            },
        )
        group, _ = PermissionGroup.objects.get_or_create(
            key="super_admin",
            defaults={"name": "超级管理员(super_admin)", "disable": False, "builtin": True, "weight": 1000},
        )
        GroupPermissionNode.objects.get_or_create(
            group=group,
            node="*",
            context_hash="global",
            defaults={"value": True, "contexts": {}},
        )
        UserGroupMembership.objects.get_or_create(
            user=user, group=group, context_hash="global", defaults={"contexts": {}}
        )
        return user

    def _create_node(self, name: str):
        """创建测试节点。"""
        from src.apps.node_manager.models import Node

        node_uuid = str(uuid.uuid4())
        return Node.objects.create(
            uuid=node_uuid,
            name=name,
            token_hash=f"hash_{uuid.uuid4().hex[:8]}",
            token_salt=f"salt_{uuid.uuid4().hex[:8]}",
        )

    def _create_group(self, name: str):
        """创建测试集群。"""
        from src.apps.group.manager.models import Node_Group

        return Node_Group.objects.create(
            name=name, description="", leader=self.admin_user
        )

    def _make_task_and_result(self, task, node, hostname: str, lines: list[str]) -> str:
        """为节点创建执行结果行并把输出写入结果文件。"""
        from src.apps.node_manager.models import Node_BaseInfo

        Node_BaseInfo.objects.update_or_create(
            node=node, defaults={"online": True, "hostname": hostname, "memory_total": 4_000_000_000, "core_count": 8}
        )
        result_uuid = uuid.uuid4()
        ClusterExecuteResult.objects.create(
            task=task, node=node, status_code=0, result_uuid=result_uuid
        )
        _ResultFileWriter(self.save_dir, result_uuid, lines).result_uuid  # 写入文件
        self._created_files.append(
            self._path(result_uuid)
        )
        return str(result_uuid)

    def _path(self, result_uuid) -> str:
        """返回结果文件的完整路径。"""
        import os

        return os.path.join(self.save_dir, str(result_uuid))

    def test_write_aggregates_node_files_in_node_order(self):
        """各节点文件尾部行按节点名聚合，含分隔行，与服务端 getResult 同源。"""
        group = self._create_group("p17-cmd-agg")
        task = ClusterExecute.objects.create(
            group=group, user=self.admin_user, shell="uptime", base_path="/tmp", phase="completed"
        )
        node_a = self._create_node("p17-node-a")
        node_b = self._create_node("p17-node-b")
        self._make_task_and_result(task, node_a, "host-a", ["alpha-line1", "alpha-line2"])
        self._make_task_and_result(task, node_b, "host-b", ["beta-line1"])

        written = asyncio.run(write_task_command_result_cache(str(task.uuid)))

        lines = cache.get(f"{CACHE_PREFIX_COMMAND_RESULT}{task.uuid}")
        self.assertIsNotNone(lines)
        self.assertEqual(written, len(lines))
        # 按节点名排序 + 分隔行 + 内容行
        self.assertIn("===== [node host-a] =====", lines)
        self.assertIn("===== [node host-b] =====", lines)
        self.assertIn("alpha-line1", lines)
        self.assertIn("alpha-line2", lines)
        self.assertIn("beta-line1", lines)
        # 分隔行在前、内容跟在对应分隔行之后
        self.assertLess(lines.index("===== [node host-a] ====="), lines.index("alpha-line1"))
        self.assertLess(lines.index("===== [node host-b] ====="), lines.index("beta-line1"))

    def test_write_skips_missing_files_keeps_partial(self):
        """部分节点文件缺失时只聚合存在的节点，不整体失败。"""
        group = self._create_group("p17-cmd-partial")
        task = ClusterExecute.objects.create(
            group=group, user=self.admin_user, shell="id", base_path="/", phase="completed"
        )
        node_a = self._create_node("p17-node-pa")
        node_b = self._create_node("p17-node-pb")
        self._make_task_and_result(task, node_a, "host-present", ["present-line"])
        # host-missing：建结果行但不落文件
        from src.apps.node_manager.models import Node_BaseInfo

        Node_BaseInfo.objects.create(node=node_b, online=True, hostname="host-missing")
        ClusterExecuteResult.objects.create(
            task=task, node=node_b, status_code=1, result_uuid=uuid.uuid4()
        )

        written = asyncio.run(write_task_command_result_cache(str(task.uuid)))

        lines = cache.get(f"{CACHE_PREFIX_COMMAND_RESULT}{task.uuid}")
        self.assertEqual(written, 2)  # 分隔行 + 1 行内容
        self.assertIn("===== [node host-present] =====", lines)
        self.assertIn("present-line", lines)
        self.assertNotIn("host-missing", lines)

    def test_write_no_results_writes_nothing(self):
        """无 ClusterExecuteResult 不写缓存键（避免空键污染）。"""
        group = self._create_group("p17-cmd-empty")
        task = ClusterExecute.objects.create(
            group=group, user=self.admin_user, shell="true", base_path="/", phase="completed"
        )
        written = asyncio.run(write_task_command_result_cache(str(task.uuid)))
        self.assertEqual(written, 0)
        self.assertIsNone(cache.get(f"{CACHE_PREFIX_COMMAND_RESULT}{task.uuid}"))

    def test_write_caps_per_node_lines_to_recent_window(self):
        """单节点超大输出只保留尾部窗口，防止把 Redis 值 / 响应撑爆。"""
        from src.apps.group.commandExecution.services.dispatcher import (
            _COMMAND_RESULT_MAX_LINES_PER_NODE,
        )

        group = self._create_group("p17-cmd-cap")
        task = ClusterExecute.objects.create(
            group=group, user=self.admin_user, shell="yes", base_path="/", phase="completed"
        )
        node = self._create_node("p17-node-cap")
        total = _COMMAND_RESULT_MAX_LINES_PER_NODE + 5
        self._make_task_and_result(task, node, "host-big", [f"line-{i}" for i in range(total)])

        asyncio.run(write_task_command_result_cache(str(task.uuid)))

        lines = cache.get(f"{CACHE_PREFIX_COMMAND_RESULT}{task.uuid}")
        # 1 分隔行 + 尾部 N 行；最早 5 行被截掉
        self.assertEqual(len(lines), 1 + _COMMAND_RESULT_MAX_LINES_PER_NODE)
        self.assertIn(f"line-{total - 1}", lines)
        self.assertNotIn("line-0", lines)

    def test_reader_reads_writer_output(self):
        """端到端：writer 聚合后，SDK 读取面（同键）读到聚合行。

        BasePlugin.get_command_result 直接 cache.get(f'command_result_{uuid}')，
        此处断言该键值即 writer 产出，证明读/写两侧契约闭合。
        """
        group = self._create_group("p17-cmd-e2e")
        task = ClusterExecute.objects.create(
            group=group, user=self.admin_user, shell="echo ok", base_path="/", phase="completed"
        )
        node = self._create_node("p17-node-e2e")
        self._make_task_and_result(task, node, "host-e2e", ["ok"])

        asyncio.run(write_task_command_result_cache(str(task.uuid)))

        # 读侧正是 BasePlugin.get_command_result 的取数语句
        reader_lines = cache.get(f"command_result_{task.uuid}")
        self.assertIsNotNone(reader_lines)
        self.assertIn("ok", reader_lines)
        self.assertIn("===== [node host-e2e] =====", reader_lines)

    def test_read_recent_lines_missing_file_returns_empty(self):
        """尾部行读取函数对不存在的文件返回空列表（不抛错）。"""
        self.assertEqual(_read_recent_lines(self._path(uuid.uuid4()), 100), [])


class CommandResultReaderGuardTests(BaseTestCase):
    """读侧权限/不存在边界（守住写入方接入后读取面不越权、不 500）。

    按 ``apps/plugin/tests.py BasePluginTests`` 的正法构造插件：ConcretePlugin +
    PluginContext（含 ``command.read``），不使用 ``__new__`` 跳过初始化。
    """

    def setUp(self):
        """构造带 command.read 权限的测试插件实例。"""
        super().setUp()
        from src.apps.plugin.base import BasePlugin, PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry

        class ConcretePlugin(BasePlugin):
            """测试用最小插件实现。"""

            def on_load(self):
                """插件加载钩子（测试桩，无实际逻辑）。"""
                pass

        ctx = PluginContext(
            plugin_id="p17",
            event_bus=EventBus(),
            registry=PluginRegistry(),
            permissions=["command.read"],
            plugin_dir="/tmp/p17",
        )
        self.plugin = ConcretePlugin()
        self.plugin.plugin_id = "p17"
        self.plugin.set_context(ctx)
        self.save_dir = app_config_save_dir()
        os.makedirs(self.save_dir, exist_ok=True)
        self._created_files: list[str] = []

    def tearDown(self):
        """删除本用例创建的节点结果文件。"""
        for path in self._created_files:
            try:
                os.remove(path)
            except OSError:
                pass
        super().tearDown()

    def _actor(self, user, groups):
        """构造 actor 权限上下文（用户 + 可访问集群列表）。"""
        return {"user_id": user.id, "is_superuser": False, "allowed_node_groups": groups}

    def test_get_command_result_denotes_cross_group(self):
        """普通用户对无权的集群任务读命令输出返回空行（IDOR 防护不因写入方接入而放宽）。"""
        group = self.create_group("p17-cmd-deny")
        other = self.create_group("p17-cmd-other")
        task_deny = ClusterExecute.objects.create(
            group=group, user=self.admin_user, shell="secret", base_path="/", phase="completed"
        )
        node = self.create_node("p17-node-deny")
        from src.apps.node_manager.models import Node_BaseInfo

        Node_BaseInfo.objects.create(node=node, online=True, hostname="secret-host")
        result_uuid = uuid.uuid4()
        ClusterExecuteResult.objects.create(
            task=task_deny, node=node, status_code=0, result_uuid=result_uuid
        )
        _ResultFileWriter(self.save_dir, result_uuid, ["top-secret"]).result_uuid
        self._created_files.append(os.path.join(self.save_dir, str(result_uuid)))

        out = self.plugin.get_command_result(
            str(task_deny.uuid), actor_context=self._actor(self.regular_user, [other.id])
        )
        self.assertEqual(out["lines"], [])
        self.assertFalse(out["too_big"])

    def test_get_command_result_missing_task_returns_empty(self):
        """任务不存在时返回空结构而非 KeyError。"""
        out = self.plugin.get_command_result(
            str(uuid.uuid4()), actor_context=self._actor(self.admin_user, [])
        )
        self.assertEqual(out["lines"], [])
        self.assertFalse(out["too_big"])


def app_config_save_dir() -> str:
    """取集群命令结果落盘目录（独立函数便于 setUp 复用）。"""
    from django.apps import apps as django_apps

    return django_apps.get_app_config("node_manager").group_command_result_save_dir
