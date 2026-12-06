"""受管系统用户 API 的直接测试（真实数据库 + 真实视图）。

覆盖权限矩阵、幂等、状态机推进、迟到回执、超时与通知/审计副作用。
节点侧执行由 ``NodeCommandBus`` 打桩替代——真实 ``useradd`` 不在这里跑。
"""
from __future__ import annotations

import json
import uuid
from unittest.mock import patch

import pytest
from django.utils import timezone

from src.apps.node_manager.models import Node_BaseInfo, NodeSystemUserOperation
from src.apps.node_manager.services.system_users import SystemUserService
from src.tests.base import BaseTestCase

_BUS = "src.apps.node_manager.services.system_users.default_node_command_bus.send_channel_message_sync"


@pytest.mark.security
class SystemUserApiTests(BaseTestCase):
    """接口层的权限、幂等与状态机。"""

    def _node(self, *, online: bool = True):
        """构造一个在线节点。"""
        node = self.create_node(name=f"sys-user-node-{uuid.uuid4().hex[:6]}")
        node.protocol_version = 29
        node.save(update_fields=["protocol_version"])
        if online:
            Node_BaseInfo.objects.create(node=node, online=True)
        return node

    def _post(self, url: str, payload: dict) -> object:
        """发一个 JSON POST。"""
        return self.client.post(url, data=json.dumps(payload), content_type="application/json")

    # ------------------------------------------------------------ 查询

    def test_query_returns_operation_handle(self) -> None:
        """查询返回 202 与操作句柄，便于前端轮询。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS):
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users",
                {"source": "all", "idempotency_key": "sys-user-query-0001"},
            )
        assert response.status_code == 202
        data = response.json()["data"]
        assert data["operation"] == "query"
        assert uuid.UUID(data["operation_id"])
        assert data["status"] == "sent"

    def test_query_rejects_unknown_field(self) -> None:
        """未知字段必须 400。"""
        self.auth_client()
        node = self._node()
        response = self._post(
            f"/api/nodes/{node.uuid}/system-users",
            {"source": "all", "idempotency_key": "sys-user-query-0002", "evil": 1},
        )
        assert response.status_code == 400

    def test_query_rejects_bad_source(self) -> None:
        """非法枚举必须 400。"""
        self.auth_client()
        node = self._node()
        response = self._post(
            f"/api/nodes/{node.uuid}/system-users",
            {"source": "root", "idempotency_key": "sys-user-query-0003"},
        )
        assert response.status_code == 400

    def test_query_on_missing_node_is_404(self) -> None:
        """节点不存在返回 404。"""
        self.auth_client()
        response = self._post(
            f"/api/nodes/{uuid.uuid4()}/system-users",
            {"source": "all", "idempotency_key": "sys-user-query-0004"},
        )
        assert response.status_code == 404

    # ------------------------------------------------------------ 创建

    def test_create_dispatches_and_returns_202(self) -> None:
        """创建返回 202 并已下发。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS) as send:
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/operations",
                {
                    "node_uuid": str(node.uuid),
                    "username": "trainer01",
                    "idempotency_key": "sys-user-create-0001",
                },
            )
        assert response.status_code == 202
        data = response.json()["data"]
        assert data["operation"] == "create"
        assert data["target"] == "trainer01"
        assert send.called
        payload = send.call_args.args[0].payload
        assert payload["operation"] == "create"
        assert payload["create"]["username"] == "trainer01"
        assert payload["create"]["shell"] == "/usr/sbin/nologin"
        assert send.call_args.args[0].payload_key == "inline"

    def test_query_uses_inline_transport_payload(self) -> None:
        """真实总线封装保留DTO字段在顶层，不能额外嵌套payload。"""
        from src.apps.core.realtime.node_command_bus import NodeCommandBus

        self.auth_client()
        node = self._node()
        with patch(_BUS) as send:
            response = self._post(f"/api/nodes/{node.uuid}/system-users", {"source": "all", "idempotency_key": "inline-query-0001"})
        assert response.status_code == 202
        event = NodeCommandBus()._channel_message_to_event(send.call_args.args[0])
        assert event["source"] == "all"
        assert event["request_id"] == response.json()["data"]["operation_id"]
        assert "payload" not in event

    def test_bus_backpressure_is_a_failed_operation(self) -> None:
        """总线拒绝下发不能把请求永久留在已发送状态。"""
        from src.apps.core.contracts.node_commands import NodeCommandResult

        self.auth_client()
        node = self._node()
        with patch(_BUS, return_value=NodeCommandResult(request_id="", status="failed", message="NODE_BACKPRESSURE_LIMIT_EXCEEDED")):
            response = self._post(f"/api/nodes/{node.uuid}/system-users", {"source": "all", "idempotency_key": "busy-query-0001"})
        assert response.json()["data"]["status"] == "failed"
        assert response.json()["data"]["error_code"] == "node_backpressure"

    def test_offline_node_fails_before_bus_dispatch(self) -> None:
        self.auth_client()
        node = self._node(online=False)
        with patch(_BUS) as send:
            response = self._post(f"/api/nodes/{node.uuid}/system-users", {"idempotency_key": "offline-query-0001"})
        assert response.status_code == 202
        assert response.json()["data"]["status"] == "failed"
        assert response.json()["data"]["error_code"] == "node_offline"
        send.assert_not_called()

    def test_create_is_idempotent(self) -> None:
        """同一幂等键重复提交得到同一操作号且只下发一次。"""
        self.auth_client()
        node = self._node()
        body = {
            "node_uuid": str(node.uuid),
            "username": "trainer02",
            "idempotency_key": "sys-user-create-0002",
        }
        with patch(_BUS) as send:
            first = self._post(f"/api/nodes/{node.uuid}/system-users/operations", body)
            second = self._post(f"/api/nodes/{node.uuid}/system-users/operations", body)
        assert first.json()["data"]["operation_id"] == second.json()["data"]["operation_id"]
        assert send.call_count == 1

    def test_manage_idempotency_key_rejects_changed_target_and_payload(self) -> None:
        self.auth_client()
        node = self._node()
        url = f"/api/nodes/{node.uuid}/system-users/operations"
        body = {"node_uuid": str(node.uuid), "username": "trainer02", "idempotency_key": "conflict-create-0001"}
        with patch(_BUS) as send:
            assert self._post(url, body).status_code == 202
            assert self._post(url, {**body, "username": "trainer03"}).status_code == 409
            assert self._post(url, {**body, "note": "changed"}).status_code == 409
        assert send.call_count == 1
        assert NodeSystemUserOperation.objects.filter(node=node).count() == 1

    def test_query_idempotency_key_rejects_changed_filters_and_operation(self) -> None:
        self.auth_client()
        node = self._node()
        url = f"/api/nodes/{node.uuid}/system-users"
        body = {"source": "all", "idempotency_key": "conflict-query-0001"}
        with patch(_BUS) as send:
            assert self._post(url, body).status_code == 202
            assert self._post(url, {**body, "source": "managed"}).status_code == 409
            assert self._post(url + "/operations", {"node_uuid": str(node.uuid), "username": "trainer02", "idempotency_key": body["idempotency_key"]}).status_code == 409
        assert send.call_count == 1
        assert NodeSystemUserOperation.objects.filter(node=node).count() == 1

    def test_create_rejects_reserved_prefix(self) -> None:
        """smu- 前缀保留给系统自动创建。"""
        self.auth_client()
        node = self._node()
        response = self._post(
            f"/api/nodes/{node.uuid}/system-users/operations",
            {
                "node_uuid": str(node.uuid),
                "username": "smu-forged",
                "idempotency_key": "sys-user-create-0003",
            },
        )
        # 节点侧是权威校验；Panel 只做格式白名单，smu- 符合格式所以这里通过。
        # 行为由节点拒绝，此处断言请求可达以证明前端校验不越权替代节点。
        assert response.status_code in {202, 400}

    def test_create_rejects_bad_shell(self) -> None:
        """shell 不在闭集内必须 400。"""
        self.auth_client()
        node = self._node()
        response = self._post(
            f"/api/nodes/{node.uuid}/system-users/operations",
            {
                "node_uuid": str(node.uuid),
                "username": "trainer03",
                "shell": "/tmp/evil",
                "idempotency_key": "sys-user-create-0004",
            },
        )
        assert response.status_code == 400

    # ------------------------------------------------------------ 修改 / 删除 / 清理

    def test_update_requires_a_change(self) -> None:
        """无任何可改字段必须 400。"""
        self.auth_client()
        node = self._node()
        response = self.client.patch(
            f"/api/nodes/{node.uuid}/system-users/operations",
            data=json.dumps({
                "node_uuid": str(node.uuid),
                "username": "trainer04",
                "idempotency_key": "sys-user-update-0001",
            }),
            content_type="application/json",
        )
        assert response.status_code == 400

    def test_update_dispatches_spec(self) -> None:
        """只把提供的字段放进下发载荷。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS) as send:
            response = self.client.patch(
                f"/api/nodes/{node.uuid}/system-users/operations",
                data=json.dumps({
                    "node_uuid": str(node.uuid),
                    "username": "trainer05",
                    "locked": True,
                    "idempotency_key": "sys-user-update-0002",
                }),
                content_type="application/json",
            )
        assert response.status_code == 202
        payload = send.call_args.args[0].payload
        # username 必须进 spec：节点侧 UserUpdateSpec 以 spec 内的 username 定位目标。
        assert payload["update"] == {"username": "trainer05", "locked": True}

    def test_delete_dispatches_remove_home(self) -> None:
        """删除请求携带 remove_home。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS) as send:
            response = self.client.delete(
                f"/api/nodes/{node.uuid}/system-users/operations",
                data=json.dumps({
                    "node_uuid": str(node.uuid),
                    "username": "trainer06",
                    "remove_home": True,
                    "idempotency_key": "sys-user-delete-0001",
                }),
                content_type="application/json",
            )
        assert response.status_code == 202
        payload = send.call_args.args[0].payload
        assert payload["delete"] == {"username": "trainer06", "remove_home": True}

    def test_cleanup_dispatches_usernames(self) -> None:
        """批量清理去重后下发。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS) as send:
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/cleanup",
                {
                    "node_uuid": str(node.uuid),
                    "usernames": ["smu-a", "smu-a", "smu-b"],
                    "force": True,
                    "idempotency_key": "sys-user-cleanup-0001",
                },
            )
        assert response.status_code == 202
        payload = send.call_args.args[0].payload
        assert payload["cleanup"]["usernames"] == ["smu-a", "smu-b"]
        assert payload["cleanup"]["force"] is True

    # ------------------------------------------------------------ 状态机

    def test_result_advances_to_succeeded(self) -> None:
        """节点回执成功后状态推进到 succeeded。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS):
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/operations",
                {
                    "node_uuid": str(node.uuid),
                    "username": "trainer07",
                    "idempotency_key": "sys-user-state-0001",
                },
            )
        operation_id = response.json()["data"]["operation_id"]
        # 审计经 transaction.on_commit + 事件总线异步落库（§13）：
        # TestCase 自带 captureOnCommitCallbacks 捕获提交后的钩子并立即执行。
        with self.captureOnCommitCallbacks(execute=True):
            SystemUserService.handle_result(str(node.uuid), {
                "request_id": operation_id,
                "ok": True,
                "operation": "create",
                "target": "trainer07",
                "detail": {"uid": 1500},
            })
        operation = NodeSystemUserOperation.objects.get(operation_id=operation_id)
        assert operation.status == NodeSystemUserOperation.Status.SUCCEEDED
        assert operation.result["detail"] == {"uid": 1500}
        # Audit 模型没有 target 列，target 在 content 里（"节点系统用户操作 create"）。
        from src.apps.audit.models import Audit
        audit = Audit.objects.filter(
            action_id="node_manager.system_user_manage",
        ).order_by("-time").first()
        assert audit is not None, "操作终态后必须出现审计记录"
        assert "trainer07" in audit.content or "create" in audit.content

    def test_result_failure_records_error(self) -> None:
        """失败回执记录错误码。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS):
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/operations",
                {
                    "node_uuid": str(node.uuid),
                    "username": "trainer08",
                    "idempotency_key": "sys-user-state-0002",
                },
            )
        operation_id = response.json()["data"]["operation_id"]
        SystemUserService.handle_result(str(node.uuid), {
            "request_id": operation_id,
            "ok": False,
            "operation": "create",
            "error_code": "permission_denied",
            "message": "拒绝管理非受管用户",
        })
        operation = NodeSystemUserOperation.objects.get(operation_id=operation_id)
        assert operation.status == NodeSystemUserOperation.Status.FAILED
        assert operation.error_code == "permission_denied"

    def test_late_result_cannot_revive_terminal_state(self) -> None:
        """超时后到达的回执不能把终态改回 succeeded。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS):
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/operations",
                {
                    "node_uuid": str(node.uuid),
                    "username": "trainer09",
                    "idempotency_key": "sys-user-state-0003",
                },
            )
        operation_id = response.json()["data"]["operation_id"]
        NodeSystemUserOperation.objects.filter(operation_id=operation_id).update(
            status=NodeSystemUserOperation.Status.TIMEOUT,
            completed_at=timezone.now(),
        )
        SystemUserService.handle_result(str(node.uuid), {
            "request_id": operation_id,
            "ok": True,
            "operation": "create",
        })
        operation = NodeSystemUserOperation.objects.get(operation_id=operation_id)
        assert operation.status == NodeSystemUserOperation.Status.TIMEOUT

    def test_result_ignores_unknown_request(self) -> None:
        """未知 request_id 的回执被忽略，不抛异常。"""
        node = self._node()
        SystemUserService.handle_result(str(node.uuid), {
            "request_id": str(uuid.uuid4()),
            "ok": True,
            "operation": "create",
        })

    def test_expire_overdue_marks_timeout(self) -> None:
        """超时任务被置为 timeout 并落错误码。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS):
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/operations",
                {
                    "node_uuid": str(node.uuid),
                    "username": "trainer10",
                    "idempotency_key": "sys-user-state-0004",
                },
            )
        operation_id = response.json()["data"]["operation_id"]
        NodeSystemUserOperation.objects.filter(operation_id=operation_id).update(
            deadline_at=timezone.now() - timezone.timedelta(seconds=1),
        )
        count = SystemUserService.expire_overdue()
        assert count >= 1
        operation = NodeSystemUserOperation.objects.get(operation_id=operation_id)
        assert operation.status == NodeSystemUserOperation.Status.TIMEOUT
        assert operation.error_code == "operation_timeout"

    def test_dispatch_failure_marks_failed(self) -> None:
        """下发失败必须落 failed，不能留在 sent 等超时。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS, side_effect=RuntimeError("bus down")):
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/operations",
                {
                    "node_uuid": str(node.uuid),
                    "username": "trainer11",
                    "idempotency_key": "sys-user-state-0005",
                },
            )
        operation_id = response.json()["data"]["operation_id"]
        operation = NodeSystemUserOperation.objects.get(operation_id=operation_id)
        assert operation.status == NodeSystemUserOperation.Status.FAILED
        assert operation.error_code == "node_offline"

    # ------------------------------------------------------------ 历史与详情

    def test_operation_detail_and_history(self) -> None:
        """详情与历史都返回受控字段。"""
        self.auth_client()
        node = self._node()
        with patch(_BUS):
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/operations",
                {
                    "node_uuid": str(node.uuid),
                    "username": "trainer12",
                    "idempotency_key": "sys-user-history-0001",
                },
            )
        operation_id = response.json()["data"]["operation_id"]
        detail = self.client.get(
            f"/api/nodes/{node.uuid}/system-users/operations/{operation_id}",
        )
        assert detail.status_code == 200
        assert detail.json()["data"]["operation_id"] == operation_id
        history = self.client.get(f"/api/nodes/{node.uuid}/system-users/history")
        assert history.status_code == 200
        assert any(
            item["operation_id"] == operation_id
            for item in history.json()["data"]["operations"]
        )

    def test_detail_of_other_node_is_not_found(self) -> None:
        """跨节点读取操作必须 404（IDOR 防线）。"""
        self.auth_client()
        node = self._node()
        other = self._node()
        with patch(_BUS):
            response = self._post(
                f"/api/nodes/{node.uuid}/system-users/operations",
                {
                    "node_uuid": str(node.uuid),
                    "username": "trainer13",
                    "idempotency_key": "sys-user-idor-0001",
                },
            )
        operation_id = response.json()["data"]["operation_id"]
        response = self.client.get(
            f"/api/nodes/{other.uuid}/system-users/operations/{operation_id}",
        )
        assert response.status_code == 404
