"""插件 nodes 系统服务的可见性、授权、脱敏与范围隔离回归。"""

from __future__ import annotations

import pytest
from django.core.cache import cache

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity, SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.node_manager.plugin_services import NODES_PLUGIN_SERVICE
from src.plugin_sdk.errors import PluginNotFoundError, PluginPermissionError
from src.plugin_sdk.system.nodes import (
    NodeDetailRequest,
    NodeListRequest,
    NodePerformanceRequest,
    NodeRuntimeRequest,
)
from src.tests.base import BaseTestCase
from src.util.cache_keys import CACHE_KEY_NODE_USAGE


@pytest.mark.security
class NodesPluginServiceTests(BaseTestCase):
    """插件经 nodes 服务读取节点数据时的宿主侧约束。"""

    @staticmethod
    def _grants():
        """返回节点列表、详情、运行时与性能四类操作授权。"""
        return (
            SystemOperationGrant("nodes", "visible.list", "list visible nodes"),
            SystemOperationGrant("nodes", "detail.read", "read visible node state"),
            SystemOperationGrant("nodes", "runtime.read", "read redacted runtime state"),
            SystemOperationGrant("nodes", "performance.read", "read scoped history"),
        )

    @staticmethod
    def _identity(user_id):
        """构造指定最终用户的插件调用身份。"""
        return PluginInvocationIdentity(
            caller_plugin_id="agent-ops-module", final_user_id=user_id, project_ids=(),
            invocation_id="nodes-plugin-service-test", source="event",
        )

    @staticmethod
    def _dispatcher():
        """构造只注册了 nodes 服务的分发器。"""
        return SystemServiceDispatcher(SystemServiceRegistry((NODES_PLUGIN_SERVICE,)))

    def test_regular_directory_reads_are_not_audited_but_delegation_is(self):
        """普通可见目录、概览不记操作审计，委托调用仍留痕。"""
        node = self.create_node(name="routine-audit-directory")
        from dataclasses import replace
        records = []
        dispatch = SystemServiceDispatcher(SystemServiceRegistry((NODES_PLUGIN_SERVICE,)), audit_sink=records.append)
        admin = self._identity(self.admin_user.id)
        grants = self._grants()
        assert any(row.node_id == str(node.uuid) for row in dispatch.dispatch(
            admin, grants, "nodes", "visible.list", NodeListRequest()).nodes)
        dispatch.dispatch(admin, grants, "nodes", "detail.read", NodeDetailRequest(str(node.uuid)))
        assert not records
        plain = self._identity(self.regular_user.id)
        assert not dispatch.dispatch(plain, grants, "nodes", "visible.list", NodeListRequest()).nodes
        with self.assertRaises(PluginNotFoundError):
            dispatch.dispatch(plain, grants, "nodes", "detail.read", NodeDetailRequest(str(node.uuid)))
        assert not records
        dispatch.dispatch(replace(admin, delegation_id="approved"), grants, "nodes", "visible.list", NodeListRequest())
        assert len(records) == 1 and records[0].operation == "visible.list"

    def test_detail_uses_host_visibility_and_sanitizes_live_usage(self):
        """节点详情按宿主可见性判定，并剔除实时用量中的无关字段。"""
        node = self.create_node(name="nodes-service-admin")
        cache.set(f"{CACHE_KEY_NODE_USAGE}_{node.uuid}", {
            "cpu": 34, "memory": 55.5, "disk": 120, "ignored": "secret",
        })

        detail = self._dispatcher().dispatch(
            self._identity(self.admin_user.id), self._grants(), "nodes", "detail.read",
            NodeDetailRequest(str(node.uuid)),
        )

        self.assertEqual(detail.cpu_usage, 34)
        self.assertEqual(detail.memory_usage, 55.5)
        self.assertEqual(detail.disk_usage, 100)
        self.assertFalse(hasattr(detail, "ignored"))

    def test_regular_user_cannot_expand_visibility_with_plugin_payload(self):
        """普通用户无法借插件入参扩大可见范围。"""
        node = self.create_node(name="nodes-service-hidden")
        result = self._dispatcher().dispatch(
            self._identity(self.regular_user.id), self._grants(), "nodes", "visible.list",
            NodeListRequest(page=1, page_size=100),
        )
        self.assertEqual(result.nodes, ())
        with self.assertRaises(PluginNotFoundError):
            self._dispatcher().dispatch(
                self._identity(self.regular_user.id), self._grants(), "nodes", "detail.read",
                NodeDetailRequest(str(node.uuid)),
            )

    def test_count_read_exposes_only_aggregate_numbers_to_regular_users(self):
        """普通用户可读取聚合节点数，但拿不到任何节点身份。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.plugin_sdk.system.nodes import NodeCountRequest

        offline = self.create_node(name="count-offline")
        online = self.create_node(name="count-online")
        Node_BaseInfo.objects.create(node=offline, online=False)
        Node_BaseInfo.objects.create(node=online, online=True)
        grant = SystemOperationGrant("nodes", "count.read", "aggregate node count")

        result = self._dispatcher().dispatch(
            self._identity(self.regular_user.id), (grant,), "nodes", "count.read",
            NodeCountRequest(),
        )

        self.assertEqual(result.total, 2)
        self.assertEqual(result.online, 1)
        self.assertFalse(hasattr(result, "nodes"))
        self.assertFalse(any(str(online.uuid) in repr(result) for _ in (0,)))

    def test_count_read_scopes_to_requested_node_ids(self):
        """给定节点集合时只统计该集合内的节点，供资源池容量计算使用。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.plugin_sdk.system.nodes import NodeCountRequest

        inside = self.create_node(name="count-inside")
        outside = self.create_node(name="count-outside")
        Node_BaseInfo.objects.create(node=inside, online=True)
        Node_BaseInfo.objects.create(node=outside, online=True)
        grant = SystemOperationGrant("nodes", "count.read", "aggregate node count")

        result = self._dispatcher().dispatch(
            self._identity(self.regular_user.id), (grant,), "nodes", "count.read",
            NodeCountRequest(node_ids=(str(inside.uuid),)),
        )

        self.assertEqual(result.total, 1)
        self.assertEqual(result.online, 1)

    def test_count_read_requires_declared_grant(self):
        """未声明 count.read 授权的插件不得调用该操作。"""
        from src.plugin_sdk.system.nodes import NodeCountRequest

        with self.assertRaises(PluginPermissionError):
            self._dispatcher().dispatch(
                self._identity(self.regular_user.id), (), "nodes", "count.read",
                NodeCountRequest(),
            )

    def test_online_filter_is_applied_inside_visible_scope(self):
        """在线过滤在可见范围内生效，不越界返回不可见节点。"""
        offline = self.create_node(name="nodes-service-offline")
        online = self.create_node(name="nodes-service-online")
        from src.apps.node_manager.models import Node_BaseInfo

        Node_BaseInfo.objects.create(node=offline, online=False)
        Node_BaseInfo.objects.create(node=online, online=True)

        result = self._dispatcher().dispatch(
            self._identity(self.admin_user.id), self._grants(), "nodes", "visible.list",
            NodeListRequest(page=1, page_size=100, online_only=True),
        )

        self.assertEqual(tuple(node.node_id for node in result.nodes), (str(online.uuid),))

    def test_background_inventory_lists_only_online_nodes_without_admin_identity(self):
        """后台清单身份只列在线节点，且不需要管理员身份。"""
        offline = self.create_node(name="inventory-offline")
        online = self.create_node(name="inventory-online")
        from src.apps.node_manager.models import Node_BaseInfo

        Node_BaseInfo.objects.create(node=offline, online=False)
        Node_BaseInfo.objects.create(node=online, online=True)
        identity = PluginInvocationIdentity(
            caller_plugin_id="inventory-consumer-fixture",
            final_user_id=None,
            project_ids=(),
            invocation_id="inventory-worker",
            source="worker",
        )
        grant = SystemOperationGrant(
            "nodes", "inventory.online.list", "refresh GPU inventory"
        )

        result = self._dispatcher().dispatch(
            identity,
            (grant,),
            "nodes",
            "inventory.online.list",
            NodeListRequest(page=1, page_size=100, online_only=True),
        )

        self.assertEqual(tuple(node.node_id for node in result.nodes), (str(online.uuid),))

    def test_inventory_service_identity_rejects_non_background_sources(self):
        """清单服务只接受后台来源，HTTP/事件/插件 API 调用被拒。"""
        for source in ("http", "event", "plugin_api"):
            with self.subTest(source=source):
                identity = PluginInvocationIdentity(
                    caller_plugin_id="inventory-consumer-fixture",
                    final_user_id=None,
                    project_ids=(),
                    invocation_id=f"inventory-{source}",
                    source=source,
                )
                grant = SystemOperationGrant(
                    "nodes", "inventory.online.list", "refresh GPU inventory"
                )

                with self.assertRaises(PluginPermissionError):
                    self._dispatcher().dispatch(
                        identity,
                        (grant,),
                        "nodes",
                        "inventory.online.list",
                        NodeListRequest(page=1, page_size=100, online_only=True),
                    )

    def test_runtime_snapshot_drops_process_commands_and_invalid_network_values(self):
        """运行时快照剔除进程命令行与环境变量，并丢弃非法网卡数值。"""
        node = self.create_node(name="nodes-service-runtime")
        cache.set(f"{CACHE_KEY_NODE_USAGE}_{node.uuid}", {
            "cpu_usage": 12,
            "network": {
                "eth0": {"bytes_sent": 10, "bytes_recv": 20},
                "invalid": {"bytes_sent": -1, "bytes_recv": 20},
            },
        })
        cache.set(f"node_{node.uuid}_process_list", {"process_list": [{
            "pid": 42, "name": "worker", "cpu_percent": 7, "memory_percent": 8,
            "status": "running", "cmdline": "worker --token=secret", "environ": {"TOKEN": "secret"},
        }]})

        snapshot = self._dispatcher().dispatch(
            self._identity(self.admin_user.id), self._grants(), "nodes", "runtime.read",
            NodeRuntimeRequest(str(node.uuid), process_limit=10),
        )

        self.assertEqual(snapshot.cpu_usage, 12)
        self.assertEqual(tuple(item.name for item in snapshot.network), ("eth0",))
        self.assertEqual(snapshot.processes[0].name, "worker")
        self.assertFalse(hasattr(snapshot.processes[0], "cmdline"))
        self.assertFalse(hasattr(snapshot.processes[0], "environ"))

    def test_performance_read_enforces_visibility_before_tdengine(self):
        """性能读取在访问 TDengine 前先做可见性校验。"""
        node = self.create_node(name="nodes-service-hidden-performance")
        with self.assertRaises(PluginNotFoundError):
            self._dispatcher().dispatch(
                self._identity(self.regular_user.id), self._grants(), "nodes", "performance.read",
                NodePerformanceRequest(
                    str(node.uuid), "cpu", "2026-07-17T00:00:00+00:00", "2026-07-17T01:00:00+00:00",
                ),
            )

    def test_performance_read_returns_typed_bounded_points(self):
        """性能读取返回类型化的有界数据点与派生百分比。"""
        from unittest.mock import AsyncMock, patch
        from src.apps.node_manager.models import Node_BaseInfo

        node = self.create_node(name="nodes-service-performance")
        Node_BaseInfo.objects.create(node=node, memory_total=2000)
        rows = [{"timestamp": "2026-07-17T00:00:00+00:00", "memory_used": 500}]
        with patch(
            "src.apps.tdengine.query.TDengineQuery.query_performance_record",
            new=AsyncMock(return_value=rows),
        ):
            result = self._dispatcher().dispatch(
                self._identity(self.admin_user.id), self._grants(), "nodes", "performance.read",
                NodePerformanceRequest(
                    str(node.uuid), "memory", "2026-07-17T00:00:00+00:00", "2026-07-17T01:00:00+00:00",
                ),
            )
        self.assertEqual(result.metric, "memory")
        self.assertEqual(result.points[0].value, 25)
        self.assertEqual(result.points[0].memory_used, 500)
