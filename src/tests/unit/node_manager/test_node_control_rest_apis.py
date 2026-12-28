"""6 组节点控制同步 REST API 端点测试（overview / docker / files / processes / performance / remote-desktop）。"""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from django.core.cache import cache
from django.test import override_settings

from src.apps.audit.models import Audit
from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.tests.base import BaseTestCase
from src.util.cache_keys import CACHE_KEY_NODE_USAGE
from src.util.jwtUtils import generate_access_token


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    REMOTE_DESKTOP={
        "GATEWAY_URL": "https://rdp-gw.example.test",
        "GATEWAY_VERIFY_SECRET": "rdp-verify-secret",
        "NODE_RELAY_URL": "wss://relay.example.test/rdp",
        "CLIENT_GATEWAY_URL": "wss://rdp-gw.example.test/ws",
        "CLIENT_CONNECT_URL": "https://rdp-gw.example.test/connect",
        "SESSION_TTL": 600,
        "SESSION_MAX_TTL": 3600,
    },
)
class NodeControlRestApisTests(BaseTestCase):
    """验证 6 组节点控制同步 REST API 的成功、离线与 RBAC 行为。"""

    def _create_online_node(self, name: str = "rest-ctrl-node"):
        """创建带完整基础信息的在线节点。"""
        node = self.create_node(name)
        Node_BaseInfo.objects.create(
            node=node,
            online=True,
            hostname=name,
            system="Linux",
            system_release="6.8",
            architecture="x86_64",
            core_count=4,
            processor_count=8,
            memory_total=16 * 1024**3,
        )
        return node

    def test_overview_endpoint_returns_base_info_and_usage_and_enforces_rbac(self):
        """overview 返回基础信息与用量缓存，并执行 RBAC 校验。"""
        node = self._create_online_node("overview-node")
        cache.set(f"{CACHE_KEY_NODE_USAGE}_{node.uuid}", json.dumps({"cpu": {"usage": 21.5}}), timeout=60)

        self.auth_client()
        resp = self.client.get(f"/api/nodes/{node.uuid}/overview")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["base_info"]["node_uuid"], str(node.uuid))
        self.assertTrue(data["base_info"]["node_online"])
        self.assertEqual(data["usage"], {"cpu": {"usage": 21.5}})

        # 未知节点返回 404
        missing = self.client.get("/api/nodes/00000000-0000-0000-0000-000000000000/overview")
        self.assertEqual(missing.status_code, 404)

        # 无权限用户返回 403
        self.auth_client(self.regular_token)
        denied = self.client.get(f"/api/nodes/{node.uuid}/overview")
        self.assertEqual(denied.status_code, 403)

    def test_overview_base_info_exposes_node_safe_flags(self):
        """base_info 必须透传节点握手持久化的功能开关，前端据此隐藏节点侧未启用的功能域。"""
        node = self._create_online_node("safe-flags-node")
        Node.objects.filter(uuid=node.uuid).update(
            safe_flags={"process_list": True, "file_manager": False, "docker_manager": True}
        )
        self.auth_client()
        resp = self.client.get(f"/api/nodes/{node.uuid}/overview")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.json()["data"]["base_info"]["safe_flags"],
            {"process_list": True, "file_manager": False, "docker_manager": True},
        )
        # 未握手过的节点没有开关快照：字段存在且为空对象，前端按未知态 fail-closed。
        empty = self.create_node("no-handshake-node")
        resp2 = self.client.get(f"/api/nodes/{empty.uuid}/overview")
        self.assertEqual(resp2.json()["data"]["base_info"]["safe_flags"], {})

    def test_docker_action_endpoint_sync_rpc_success_offline_and_rbac(self):
        """Docker 动作端点同步 RPC：成功透传结果、节点离线返回 503、无权限 403。"""
        node = self._create_online_node("docker-rest-node")
        self.auth_client()

        with patch(
            "src.apps.node_manager.api.docker_manager.default_node_rpc.docker.dispatch_action",
            return_value={"ok": True, "request_id": "req-dk-1", "containers": [{"id": "c1"}]},
        ) as dispatch_mock:
            ok_resp = self.client.post(
                f"/api/nodes/{node.uuid}/docker/container/list",
                {"all": True},
                format="json",
            )
        self.assertEqual(ok_resp.status_code, 200)
        self.assertTrue(ok_resp.json()["data"]["ok"])
        self.assertEqual(ok_resp.json()["data"]["result"]["containers"], [{"id": "c1"}])
        dispatch_mock.assert_called_once()

        with patch(
            "src.apps.node_manager.api.docker_manager.default_node_rpc.docker.dispatch_action",
            side_effect=GatewayRpcError("NODE_OFFLINE", "offline"),
        ):
            offline_resp = self.client.post(
                f"/api/nodes/{node.uuid}/docker/container/list",
                {},
                format="json",
            )
        self.assertEqual(offline_resp.status_code, 503)

        self.auth_client(self.regular_token)
        denied = self.client.post(f"/api/nodes/{node.uuid}/docker/container/list", {}, format="json")
        self.assertEqual(denied.status_code, 403)

    def test_file_action_endpoint_validation_rbac_and_rpc(self):
        """文件动作端点校验参数、拒绝未知字段与路径穿越，并隔离细粒度权限。"""
        node = self._create_online_node("files-rest-node")
        self.auth_client()

        with patch(
            "src.apps.node_manager.api.file_actions.default_node_rpc.files.dispatch_file_action",
            return_value={"ok": True, "path": "/etc", "entries": [{"name": "hosts"}]},
        ):
            resp = self.client.post(
                f"/api/nodes/{node.uuid}/files/actions/list",
                {"path": "/etc"},
                format="json",
            )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["data"]["ok"])
        self.assertEqual(resp.json()["data"]["entries"], [{"name": "hosts"}])

        # 未知字段拒绝
        unknown_field = self.client.post(
            f"/api/nodes/{node.uuid}/files/actions/list",
            {"path": "/etc", "unexpected_param": 1},
            format="json",
        )
        self.assertEqual(unknown_field.status_code, 400)

        # 路径穿越拒绝
        traversal = self.client.post(
            f"/api/nodes/{node.uuid}/files/actions/read",
            {"path": "../../etc/shadow"},
            format="json",
        )
        self.assertEqual(traversal.status_code, 400)

        # 细粒度权限隔离：仅授予 node.file.manage 不应允许 delete
        read_role = self.create_role("file-list-only", permissions=["node.view", "node.view_all", "node.file.manage"])
        read_user = self.create_user("file-list-user", role=read_role)
        self.auth_client(generate_access_token(read_user.id, read_user.userName))
        del_denied = self.client.post(
            f"/api/nodes/{node.uuid}/files/actions/delete",
            {"path": "/tmp/a"},
            format="json",
        )
        self.assertEqual(del_denied.status_code, 403)

    def test_process_list_and_kill_endpoints(self):
        """进程列表与终止端点：快照缓存、失败回退、审计与 RBAC 校验。"""
        node = self._create_online_node("proc-rest-node")
        self.auth_client()
        snapshot_rows = [{"pid": 1234, "name": "python3"}]

        with patch(
            "src.apps.node_manager.api.process_manager.default_node_rpc.process.get_process_snapshot",
            return_value=snapshot_rows,
        ) as snapshot_mock:
            list_resp = self.client.get(f"/api/nodes/{node.uuid}/processes")
            self.assertEqual(list_resp.status_code, 200)
            self.assertEqual(list_resp.json()["data"]["process_list"], snapshot_rows)
            snapshot_mock.assert_called_once()
            self.assertEqual(snapshot_mock.call_args.kwargs["interval_seconds"], 0)

            # 短时新鲜缓存：同一轮询窗口内的第二个请求不再穿透到节点。
            cached_resp = self.client.get(f"/api/nodes/{node.uuid}/processes")
            self.assertEqual(cached_resp.status_code, 200)
            self.assertEqual(cached_resp.json()["data"]["process_list"], snapshot_rows)
            snapshot_mock.assert_called_once()

            # fresh=true 强制重新采集（杀进程后立即刷新）。
            fresh_resp = self.client.get(f"/api/nodes/{node.uuid}/processes", {"fresh": "true"})
            self.assertEqual(fresh_resp.status_code, 200)
            self.assertEqual(snapshot_mock.call_count, 2)

        # 节点 RPC 失败时回退到最近一次快照缓存。
        with patch(
            "src.apps.node_manager.api.process_manager.default_node_rpc.process.get_process_snapshot",
            side_effect=GatewayRpcError("UPSTREAM_ERROR", "boom"),
        ):
            fallback_resp = self.client.get(f"/api/nodes/{node.uuid}/processes", {"fresh": "true"})
        self.assertEqual(fallback_resp.status_code, 200)
        self.assertEqual(fallback_resp.json()["data"]["process_list"], snapshot_rows)

        unknown_query = self.client.get(f"/api/nodes/{node.uuid}/processes", {"unexpected": 1})
        self.assertEqual(unknown_query.status_code, 400)

        with patch(
            "src.apps.node_manager.api.process_manager.default_node_rpc.process.kill_process",
            return_value=SimpleNamespace(ok=True, code="OK", message="killed"),
        ) as kill_mock:
            kill_resp = self.client.post(
                f"/api/nodes/{node.uuid}/processes/kill",
                {"pid": 1234, "tree_mode": True},
                format="json",
            )
        self.assertEqual(kill_resp.status_code, 200)
        self.assertTrue(kill_resp.json()["data"]["ok"])
        kill_mock.assert_called_once()
        self.assertTrue(Audit.objects.filter(action="终止节点进程").exists())

        # 终止成功会清理面板快照缓存，下一次列表请求必须重新向节点拉取。
        with patch(
            "src.apps.node_manager.api.process_manager.default_node_rpc.process.get_process_snapshot",
            return_value=snapshot_rows,
        ) as after_kill_mock:
            after_kill_resp = self.client.get(f"/api/nodes/{node.uuid}/processes")
        self.assertEqual(after_kill_resp.status_code, 200)
        self.assertEqual(after_kill_resp.json()["data"]["process_list"], snapshot_rows)
        after_kill_mock.assert_called_once()

        # 无效 pid 拒绝
        bad_pid = self.client.post(
            f"/api/nodes/{node.uuid}/processes/kill",
            {"pid": "not-an-int"},
            format="json",
        )
        self.assertEqual(bad_pid.status_code, 400)

        # 普通用户 403
        self.auth_client(self.regular_token)
        self.assertEqual(self.client.get(f"/api/nodes/{node.uuid}/processes").status_code, 403)

    def test_process_list_maps_node_safe_flag_denial_to_403_without_stale_fallback(self):
        """节点侧 safe flag 关闭（gRPC PERMISSION_DENIED）：数据已不可用，
        不得回退旧快照缓存，必须返回 403 + NODE_FEATURE_DISABLED 明确语义。"""
        node = self._create_online_node("proc-denied-node")
        self.auth_client()
        snapshot_rows = [{"pid": 1234, "name": "python3"}]

        # 先取到一份真实快照：新鲜窗口内它已被写入缓存。
        with patch(
            "src.apps.node_manager.api.process_manager.default_node_rpc.process.get_process_snapshot",
            return_value=snapshot_rows,
        ):
            warm_resp = self.client.get(f"/api/nodes/{node.uuid}/processes")
        self.assertEqual(warm_resp.status_code, 200)

        denial = GatewayRpcError(
            "PERMISSION_DENIED",
            "Operation disabled by safe flag: process_list",
            node_uuid=str(node.uuid),
        )
        with patch(
            "src.apps.node_manager.api.process_manager.default_node_rpc.process.get_process_snapshot",
            side_effect=denial,
        ):
            # 节点刚关闭开关：强制重拉被拒，必须 403，
            # 而不是把开关关闭前缓存的快照当实时数据返回。
            denied = self.client.get(f"/api/nodes/{node.uuid}/processes", {"fresh": "true"})
        self.assertEqual(denied.status_code, 403)
        body = denied.json()
        self.assertEqual(body["status"], 0)
        self.assertEqual(body["code"], "NODE_FEATURE_DISABLED")
        self.assertEqual(body["message"]["key"], "api.node.featureDisabledOnNode")
        self.assertTrue(body["message"]["fallback"])

        # kill 口径一致。
        with patch(
            "src.apps.node_manager.api.process_manager.default_node_rpc.process.kill_process",
            side_effect=denial,
        ):
            kill_resp = self.client.post(
                f"/api/nodes/{node.uuid}/processes/kill",
                {"pid": 1234, "tree_mode": False},
                format="json",
            )
        self.assertEqual(kill_resp.status_code, 403)
        self.assertEqual(kill_resp.json()["code"], "NODE_FEATURE_DISABLED")

    def test_performance_records_endpoint(self):
        """性能记录端点返回 TDengine 查询结果并拒绝非法设备名。"""
        node = self._create_online_node("perf-rest-node")
        self.auth_client()

        with patch(
            "src.apps.node_manager.api.performance.TDengineQuery.query_performance_record",
            new=AsyncMock(return_value=[{"ts": "2026-12-07T00:00:00Z", "usage": 15.0}]),
        ):
            resp = self.client.get(
                f"/api/nodes/{node.uuid}/performance/records",
                {"device": "cpu", "start_time": "2026-12-06T00:00:00Z", "end_time": "2026-12-07T00:00:00Z"},
            )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["data"]["usage_data"], [{"ts": "2026-12-07T00:00:00Z", "usage": 15.0}])

        bad = self.client.get(
            f"/api/nodes/{node.uuid}/performance/records",
            {"device": "evil_table"},
        )
        self.assertEqual(bad.status_code, 400)

    def test_remote_desktop_session_endpoint(self):
        """远程桌面会话端点准备会话并对普通用户拒绝。"""
        node = self._create_online_node("rdp-rest-node")
        self.auth_client()

        with patch(
            "src.apps.node_manager.api.remote_desktop.default_node_rpc.lifecycle_control.prepare_remote_desktop",
            return_value={"ready": True},
        ) as prep_mock:
            ok_resp = self.client.post(
                f"/api/nodes/{node.uuid}/remote-desktop/sessions",
                {"protocol": "vnc", "host": "10.20.30.40", "port": 5900},
                format="json",
            )
        self.assertEqual(ok_resp.status_code, 200)
        self.assertEqual(ok_resp.json()["data"]["protocol"], "vnc")
        prep_mock.assert_called_once()

        self.auth_client(self.regular_token)
        denied = self.client.post(
            f"/api/nodes/{node.uuid}/remote-desktop/sessions",
            {"protocol": "vnc", "host": "10.20.30.40", "port": 5900},
            format="json",
        )
        self.assertEqual(denied.status_code, 403)
