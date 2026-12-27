"""节点系统操作 API 测试：覆盖重启/关机操作、插件预留、幂等、恢复、审计与越权回归。"""
import json
from datetime import timedelta
from unittest.mock import AsyncMock, patch

from django.test import override_settings
from django.utils import timezone

from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class NodeSystemOperationApiTests(BaseTestCase):
    """节点系统操作 API 测试：验证电源操作全生命周期及其门控、预留、恢复与审计。"""

    def create_node(self, name=None, **kwargs):
        """创建一台启用系统操作能力与安全开关的节点。"""
        node = super().create_node(name=name, **kwargs)
        node.capabilities = ["node:system_operation"]
        node.safe_flags = {"system_operation": True}
        node.save(update_fields=["capabilities", "safe_flags"])
        return node

    def test_agent_system_service_creates_an_auditable_controlled_reboot(self):
        """验证插件服务入口能创建受控且可审计的 Agent 来源重启操作。"""
        from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.plugin_services import start_node_system_operation
        from src.plugin_sdk.system.node_system_operations import NodeSystemOperationStartRequest

        node = self.create_node(name="agent-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        identity = PluginInvocationIdentity(
            caller_plugin_id="agent-ops-module",
            final_user_id=self.admin_user.id,
            project_ids=(),
            invocation_id="agent-system-operation-001",
            source="plugin_api",
        )
        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"):
            result = start_node_system_operation(
                identity,
                NodeSystemOperationStartRequest(
                    node_id=str(node.uuid), operation="reboot",
                    idempotency_key="agent-reboot-20260715", reason="完成安全更新",
                ),
            )

        self.assertEqual(result.operation, "reboot")
        self.assertEqual(result.source, "agent")
        self.assertEqual(result.status, "sent")

    def test_reboot_creates_a_persisted_operation_and_dispatches_only_the_allowlisted_action(self):
        """验证重启创建持久化操作，且只派发白名单内的动作。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation

        self.auth_client()
        node = self.create_node(name="system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        with patch(
            "src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"
        ) as send:
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({
                    "operation": "reboot",
                    "idempotency_key": "reboot-20260715-001",
                    "reason": "应用内核安全更新",
                }),
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 202)
        payload = response.json()
        self.assertEqual(payload["status"], 1)
        operation = NodeSystemOperation.objects.get(node=node)
        self.assertEqual(operation.operation, NodeSystemOperation.Operation.REBOOT)
        self.assertEqual(operation.status, NodeSystemOperation.Status.SENT)
        self.assertEqual(operation.reason, "应用内核安全更新")
        sent = send.call_args.kwargs
        self.assertEqual(sent["operation"], "reboot")
        self.assertEqual(sent["request_id"], str(operation.operation_id))

    def test_system_operation_rejects_offline_node_and_does_not_create_record(self):
        """验证离线节点被拒绝（409/NODE_OFFLINE）且不创建操作记录。"""
        from src.apps.node_manager.models import NodeSystemOperation

        self.auth_client()
        node = self.create_node(name="offline-system-operation-node")
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-operations",
            data=json.dumps({"operation": "shutdown", "idempotency_key": "shutdown-20260715-001"}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "NODE_OFFLINE")
        self.assertFalse(NodeSystemOperation.objects.filter(node=node).exists())

    def test_system_operation_rejects_nodes_without_the_declared_capability_and_safe_flag(self):
        """验证缺少声明能力与安全开关的节点被拒绝。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation

        self.auth_client()
        node = self.create_node(name="disabled-system-operation-node")
        node.capabilities = []
        node.safe_flags = {}
        node.save(update_fields=["capabilities", "safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)

        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-operations",
            data=json.dumps({"operation": "reboot", "idempotency_key": "disabled-reboot-20260717"}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "SYSTEM_OPERATION_DISABLED")
        self.assertFalse(NodeSystemOperation.objects.filter(node=node).exists())

    def test_system_operation_rejects_a_missing_node(self):
        """验证节点不存在时返回 404/NODE_NOT_FOUND。"""
        self.auth_client()
        response = self.client.post(
            "/api/nodes/00000000-0000-0000-0000-000000000000/system-operations",
            data=json.dumps({"operation": "reboot", "idempotency_key": "missing-node-20260715"}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["code"], "NODE_NOT_FOUND")

    def test_system_operation_rejects_node_with_running_task_without_dispatching(self):
        """验证有运行中集群任务的节点被拒绝且不派发操作。"""
        from src.apps.group.group_task.models import GroupTask, Group_Task_Audit
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation

        self.auth_client()
        node = self.create_node(name="busy-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        group = self.create_group("system-operation-busy-group")
        task = GroupTask.objects.create(
            name="system-operation-busy-task",
            node_group=group,
            exec_type="interval",
            command="echo protected",
            interval=60,
            enable=True,
        )
        Group_Task_Audit.objects.create(group_task=task, node=node, status="running")

        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation") as dispatch:
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "shutdown", "idempotency_key": "busy-node-20260715-001"}),
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "NODE_HAS_RUNNING_TASKS")
        self.assertFalse(NodeSystemOperation.objects.filter(node=node).exists())
        dispatch.assert_not_called()

    def test_system_operation_rejects_plugin_managed_running_workloads_without_dispatching(self):
        """验证插件托管的运行中工作负载被拒绝，操作记为 failed 且不派发。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation

        self.auth_client()
        node = self.create_node(name="plugin-busy-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node",
            return_value=2,
        ), patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation") as dispatch:
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "shutdown", "idempotency_key": "plugin-busy-node-20260717"}),
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "NODE_HAS_RUNNING_TASKS")
        operation = NodeSystemOperation.objects.get(node=node)
        self.assertEqual(operation.status, NodeSystemOperation.Status.FAILED)
        self.assertEqual(operation.error_code, "NODE_HAS_RUNNING_TASKS")
        self.assertEqual(operation.affected_task_count, 2)
        dispatch.assert_not_called()

    def test_system_operation_fails_closed_when_plugin_workload_precheck_fails(self):
        """验证插件工作负载预检失败时 fail-closed 并记录失败操作。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
        from src.apps.node_manager.services.system_operation_hooks import SystemOperationHookError

        self.auth_client()
        node = self.create_node(name="plugin-precheck-failure-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node",
            side_effect=SystemOperationHookError("plugin unavailable"),
        ):
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "reboot", "idempotency_key": "plugin-precheck-failure-20260717"}),
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "NODE_WORKLOAD_PRECHECK_FAILED")
        operation = NodeSystemOperation.objects.get(node=node)
        self.assertEqual(operation.status, NodeSystemOperation.Status.FAILED)
        self.assertEqual(operation.error_code, "NODE_WORKLOAD_PRECHECK_FAILED")

    def test_system_operation_fails_closed_before_reservation_when_plugin_precheck_fails(self):
        """验证插件预检失败时在预留前 fail-closed，且不执行预留。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
        from src.apps.node_manager.services.system_operation_hooks import SystemOperationHookError

        self.auth_client()
        node = self.create_node(name="plugin-precheck-before-reservation-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.precheck_node",
            side_effect=SystemOperationHookError("precheck unavailable"),
        ), patch("src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node") as reserve:
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "reboot", "idempotency_key": "precheck-before-reserve-20260717"}),
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "NODE_WORKLOAD_PRECHECK_FAILED")
        self.assertEqual(NodeSystemOperation.objects.get(node=node).status, NodeSystemOperation.Status.FAILED)
        reserve.assert_not_called()

    def test_partial_plugin_reservation_releases_only_plugins_that_reserved_successfully(self):
        """验证部分插件预留失败时只释放已成功预留的插件。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
        from src.apps.node_manager.services.system_operation_hooks import SystemOperationHookError

        self.auth_client()
        node = self.create_node(name="partial-plugin-reservation-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        def partially_reserve(*, on_reserved, **_kwargs):
            """模拟部分插件预留：plugin-a 成功，plugin-b 抛错。"""
            on_reserved("plugin-a")
            raise SystemOperationHookError("plugin-b unavailable")

        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node",
            side_effect=partially_reserve,
        ), patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node",
        ) as release:
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "reboot", "idempotency_key": "partial-plugin-reservation-20260717"}),
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 409)
        operation = NodeSystemOperation.objects.get(node=node)
        self.assertEqual(operation.reservation_participants, ["plugin-a"])
        self.assertEqual(release.call_args.kwargs["participant_ids"], ("plugin-a",))

    def test_recovery_reuses_persisted_reservation_plan_when_hooks_change(self):
        """验证 Hook 集合变化时恢复复用持久化的预留计划。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operation_hooks import SystemOperationHookError
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="reservation-plan-recovery-node")
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.PENDING,
            reservation_release_pending=True,
            reservation_participants=["plugin-a"],
            reservation_plan=["plugin-a", "plugin-b"],
            idempotency_key="reservation-plan-recovery-20260717",
            requested_by=self.admin_user,
            deadline_at=timezone.now() + timedelta(minutes=5),
        )
        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reservation_participants",
            side_effect=AssertionError("recovery must reuse the persisted plan"),
        ), patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.precheck_node",
            return_value=0,
        ), patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node",
            side_effect=SystemOperationHookError("plugin set changed"),
        ) as reserve, patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node",
        ) as release:
            self.assertEqual(NodeSystemOperationService.recover_pending(), 1)

        reserve.assert_called_once()
        self.assertEqual(reserve.call_args.kwargs["participant_ids"], ("plugin-a", "plugin-b"))
        self.assertEqual(release.call_args.kwargs["participant_ids"], ("plugin-a",))
        operation.refresh_from_db()
        self.assertEqual(operation.reservation_participants, ["plugin-a"])

    def test_recovery_backfills_legacy_participants_as_the_reservation_plan(self):
        """验证恢复时把遗留 participants 回填为预留计划。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operation_hooks import SystemOperationHookError
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="legacy-reservation-plan-recovery-node")
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.PENDING,
            reservation_release_pending=True,
            reservation_participants=["plugin-a"],
            reservation_plan=[],
            idempotency_key="legacy-reservation-plan-20260717",
            requested_by=self.admin_user,
            deadline_at=timezone.now() + timedelta(minutes=5),
        )
        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reservation_participants",
            side_effect=AssertionError("legacy snapshot must be reused"),
        ), patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.precheck_node",
            return_value=0,
        ), patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node",
            side_effect=SystemOperationHookError("plugin set changed"),
        ) as reserve, patch("src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node"):
            self.assertEqual(NodeSystemOperationService.recover_pending(), 1)

        self.assertEqual(reserve.call_args.kwargs["participant_ids"], ("plugin-a",))
        operation.refresh_from_db()
        self.assertEqual(operation.reservation_plan, ["plugin-a"])

    def test_reservation_release_retry_skips_participants_already_released(self):
        """验证预留释放重试跳过已释放的参与者，只重试未释放者。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operation_hooks import SystemOperationHookError
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="incremental-reservation-release-node")
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.FAILED,
            reservation_release_pending=True,
            reservation_participants=["plugin-a", "plugin-b"],
            idempotency_key="incremental-release-20260717",
            requested_by=self.admin_user,
            deadline_at=timezone.now(),
        )

        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node",
            side_effect=[None, SystemOperationHookError("plugin-b unavailable"), None],
        ) as release:
            self.assertEqual(NodeSystemOperationService.retry_reservation_releases(), 1)
            operation.refresh_from_db()
            self.assertEqual(operation.reservation_released_participants, ["plugin-a"])
            self.assertTrue(operation.reservation_release_pending)
            self.assertEqual(NodeSystemOperationService.retry_reservation_releases(), 1)
            self.assertEqual(NodeSystemOperationService.retry_reservation_releases(), 1)

        self.assertEqual(
            [call.kwargs["participant_ids"] for call in release.call_args_list],
            [("plugin-a",), ("plugin-b",), ("plugin-b",)],
        )
        operation.refresh_from_db()
        self.assertFalse(operation.reservation_release_pending)

    def test_active_release_claim_prevents_a_second_caller_from_releasing_the_same_plugin(self):
        """验证活动释放认领阻止第二个调用方释放同一插件。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="claimed-reservation-release-node")
        NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.FAILED,
            reservation_release_pending=True,
            reservation_participants=["plugin-a"],
            reservation_release_claimed_plugin="plugin-a",
            reservation_release_claimed_at=timezone.now(),
            idempotency_key="claimed-release-20260717",
            requested_by=self.admin_user,
            deadline_at=timezone.now(),
        )
        with patch("src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node") as release:
            self.assertEqual(NodeSystemOperationService.retry_reservation_releases(), 1)
        release.assert_not_called()

    def test_online_node_releases_all_pending_successful_shutdown_reservations(self):
        """验证节点上线时释放所有待释放的成功关机预留。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="all-shutdown-release-online-node")
        for index in range(2):
            NodeSystemOperation.objects.create(
                node=node,
                operation=NodeSystemOperation.Operation.SHUTDOWN,
                status=NodeSystemOperation.Status.SUCCEEDED,
                dispatch_ready=True,
                reservation_release_pending=True,
                reservation_participants=[f"plugin-{index}"],
                idempotency_key=f"all-shutdown-release-{index}-20260717",
                requested_by=self.admin_user,
                completed_at=timezone.now(),
                deadline_at=timezone.now(),
            )
        with patch("src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node") as release:
            NodeSystemOperationService.mark_node_online(str(node.uuid))
        self.assertEqual(release.call_count, 2)

    def test_idempotent_retry_returns_existing_operation_without_repeating_plugin_reservation(self):
        """验证幂等重试返回已有操作，不重复插件预留。"""
        from src.apps.node_manager.models import Node_BaseInfo

        self.auth_client()
        node = self.create_node(name="idempotent-plugin-reservation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        request_data = json.dumps({"operation": "reboot", "idempotency_key": "idempotent-reservation-20260717"})
        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node",
            side_effect=[0, Exception("must not reserve twice")],
        ) as reserve, patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"):
            first = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations", data=request_data, content_type="application/json",
            )
            second = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations", data=request_data, content_type="application/json",
            )

        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 202)
        self.assertEqual(first.json()["data"]["operation_id"], second.json()["data"]["operation_id"])
        reserve.assert_called_once()

    def test_idempotent_retry_of_rejected_plugin_workload_returns_the_original_failure(self):
        """验证被拒插件工作负载的幂等重试返回原始失败结果。"""
        from src.apps.node_manager.models import Node_BaseInfo

        self.auth_client()
        node = self.create_node(name="idempotent-rejected-plugin-workload-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        request_data = json.dumps({"operation": "shutdown", "idempotency_key": "idempotent-rejected-20260717"})
        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node",
            side_effect=[1, Exception("must not reserve twice")],
        ) as reserve:
            first = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations", data=request_data, content_type="application/json",
            )
            second = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations", data=request_data, content_type="application/json",
            )

        self.assertEqual(first.status_code, 409)
        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.json()["code"], "NODE_HAS_RUNNING_TASKS")
        reserve.assert_called_once()

    def test_recovery_retries_reservation_before_dispatch_for_unready_pending_operation(self):
        """验证恢复对未就绪的 pending 操作先重试预留再派发。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="recover-unready-system-operation-node")
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.PENDING,
            idempotency_key="recover-unready-20260717",
            requested_by=self.admin_user,
            deadline_at=timezone.now() + timedelta(minutes=5),
        )
        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.reserve_node",
            return_value=0,
        ) as reserve, patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation") as dispatch:
            self.assertEqual(NodeSystemOperationService.recover_pending(), 1)

        operation.refresh_from_db()
        self.assertTrue(operation.dispatch_ready)
        self.assertEqual(operation.status, NodeSystemOperation.Status.SENT)
        reserve.assert_called_once()
        dispatch.assert_called_once()

    def test_failed_reservation_release_is_persisted_and_retried(self):
        """验证预留释放失败被持久化记录并在后续重试成功。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operation_hooks import SystemOperationHookError
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="retry-release-system-operation-node")
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.FAILED,
            dispatch_ready=True,
            reservation_release_pending=True,
            reservation_participants=["plugin-a"],
            idempotency_key="retry-release-20260717",
            requested_by=self.admin_user,
            deadline_at=timezone.now(),
        )
        with patch(
            "src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node",
            side_effect=SystemOperationHookError("release unavailable"),
        ):
            self.assertEqual(NodeSystemOperationService.retry_reservation_releases(), 1)

        operation.refresh_from_db()
        self.assertTrue(operation.reservation_release_pending)
        self.assertIn("release unavailable", operation.reservation_release_error)
        with patch("src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node") as release:
            self.assertEqual(NodeSystemOperationService.retry_reservation_releases(), 1)
        operation.refresh_from_db()
        self.assertFalse(operation.reservation_release_pending)
        self.assertIsNotNone(operation.reservation_released_at)
        release.assert_called_once()

    def test_successful_shutdown_does_not_release_reservation_until_node_returns_online(self):
        """验证成功关机在节点重新上线前不释放预留。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="shutdown-release-after-online-node")
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.SHUTDOWN,
            status=NodeSystemOperation.Status.SUCCEEDED,
            dispatch_ready=True,
            reservation_release_pending=True,
            idempotency_key="shutdown-release-after-online-20260717",
            requested_by=self.admin_user,
            completed_at=timezone.now(),
            deadline_at=timezone.now(),
        )
        with patch("src.apps.node_manager.services.system_operations.SystemOperationHookService.release_node") as release:
            self.assertEqual(NodeSystemOperationService.retry_reservation_releases(), 1)
            release.assert_not_called()
            NodeSystemOperationService.mark_node_online(str(node.uuid))

        operation.refresh_from_db()
        self.assertFalse(operation.reservation_release_pending)

    def test_conflicting_second_system_operation_is_rejected(self):
        """验证冲突的第二个系统操作被拒绝（SYSTEM_OPERATION_CONFLICT）。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation

        self.auth_client()
        node = self.create_node(name="conflicting-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"):
            first = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "reboot", "idempotency_key": "reboot-20260715-002"}),
                content_type="application/json",
            )
            second = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "shutdown", "idempotency_key": "shutdown-20260715-002"}),
                content_type="application/json",
            )

        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.json()["code"], "SYSTEM_OPERATION_CONFLICT")
        self.assertEqual(NodeSystemOperation.objects.filter(node=node).count(), 1)

    def test_same_idempotency_key_returns_the_original_operation_without_second_dispatch(self):
        """验证相同幂等键返回原操作，不产生第二次派发。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation

        self.auth_client()
        node = self.create_node(name="idempotent-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        request_data = json.dumps({"operation": "reboot", "idempotency_key": "reboot-idempotent-20260715"})
        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation") as dispatch:
            first = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations", data=request_data, content_type="application/json",
            )
            second = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations", data=request_data, content_type="application/json",
            )

        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 202)
        self.assertEqual(first.json()["data"]["operation_id"], second.json()["data"]["operation_id"])
        self.assertEqual(NodeSystemOperation.objects.filter(node=node).count(), 1)
        self.assertEqual(dispatch.call_count, 1)

    def test_agent_failure_transitions_operation_to_failed_and_preserves_error(self):
        """验证 Agent 失败回执把操作转为 failed 并保留错误码与信息。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        self.auth_client()
        node = self.create_node(name="failed-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"):
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "shutdown", "idempotency_key": "failed-shutdown-20260715"}),
                content_type="application/json",
            )
            NodeSystemOperationService.handle_node_result(str(node.uuid), {
                "request_id": response.json()["data"]["operation_id"],
                "status": "failed",
                "error_code": "SYSTEM_OPERATION_FAILED",
                "error_message": "sudoers denied",
            })

        operation = NodeSystemOperation.objects.get(node=node)
        self.assertEqual(operation.status, NodeSystemOperation.Status.FAILED)
        self.assertEqual(operation.error_code, "SYSTEM_OPERATION_FAILED")
        self.assertEqual(operation.error_message, "sudoers denied")

    def test_reboot_only_succeeds_after_ack_offline_and_reconnect(self):
        """验证重启在确认、离线与重连后才转为 succeeded。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        self.auth_client()
        node = self.create_node(name="reconnect-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"):
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "reboot", "idempotency_key": "reboot-20260715-003"}),
                content_type="application/json",
            )
            operation_id = response.json()["data"]["operation_id"]
            NodeSystemOperationService.handle_node_result(str(node.uuid), {"request_id": operation_id, "status": "accepted"})
            self.assertEqual(
                NodeSystemOperation.objects.get(operation_id=operation_id).status,
                NodeSystemOperation.Status.ACCEPTED,
            )
            NodeSystemOperationService.handle_node_result(str(node.uuid), {"request_id": operation_id, "status": "executing"})
            NodeSystemOperationService.mark_node_offline(str(node.uuid))
            operation = NodeSystemOperation.objects.get(operation_id=operation_id)
            self.assertEqual(operation.status, NodeSystemOperation.Status.EXECUTING)
            NodeSystemOperationService.mark_node_online(str(node.uuid))

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeSystemOperation.Status.SUCCEEDED)

    def test_shutdown_succeeds_only_after_agent_acceptance_and_expected_disconnect(self):
        """验证关机在 Agent 接受与预期断连后才转为 succeeded。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        self.auth_client()
        node = self.create_node(name="shutdown-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"):
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "shutdown", "idempotency_key": "shutdown-20260715-003"}),
                content_type="application/json",
            )
            operation_id = response.json()["data"]["operation_id"]
            NodeSystemOperationService.handle_node_result(str(node.uuid), {"request_id": operation_id, "status": "accepted"})
            self.assertEqual(
                NodeSystemOperation.objects.get(operation_id=operation_id).status,
                NodeSystemOperation.Status.ACCEPTED,
            )
            NodeSystemOperationService.handle_node_result(str(node.uuid), {"request_id": operation_id, "status": "executing"})
            self.assertEqual(
                NodeSystemOperation.objects.get(operation_id=operation_id).status,
                NodeSystemOperation.Status.EXECUTING,
            )
            NodeSystemOperationService.mark_node_offline(str(node.uuid))

        self.assertEqual(
            NodeSystemOperation.objects.get(operation_id=operation_id).status,
            NodeSystemOperation.Status.SUCCEEDED,
        )

    def test_expired_operation_is_recovered_as_timeout(self):
        """验证过期操作被恢复为 timeout 并记录超时错误码。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="timeout-system-operation-node")
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.EXECUTING,
            idempotency_key="timeout-20260715-001",
            requested_by=self.admin_user,
            deadline_at=timezone.now() - timedelta(seconds=1),
        )
        self.assertEqual(NodeSystemOperationService.expire_overdue(), 1)

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeSystemOperation.Status.TIMEOUT)
        self.assertEqual(operation.error_code, "SYSTEM_OPERATION_TIMEOUT")

    def test_acknowledged_operation_does_not_succeed_when_the_node_disconnects_before_execution(self):
        """验证已确认但执行前断连的操作保持 accepted，不误判为成功。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        self.auth_client()
        node = self.create_node(name="acknowledged-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"):
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({"operation": "shutdown", "idempotency_key": "acknowledged-shutdown-20260717"}),
                content_type="application/json",
            )
            operation_id = response.json()["data"]["operation_id"]
            NodeSystemOperationService.handle_node_result(str(node.uuid), {"request_id": operation_id, "status": "accepted"})
            NodeSystemOperationService.mark_node_offline(str(node.uuid))

        operation = NodeSystemOperation.objects.get(operation_id=operation_id)
        self.assertEqual(operation.status, NodeSystemOperation.Status.ACCEPTED)
        self.assertIsNone(operation.offline_observed_at)

    def test_expire_overdue_does_not_overwrite_a_terminal_operation(self):
        """验证过期扫描不覆盖已达终态的操作。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="terminal-system-operation-node")
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.SUCCEEDED,
            idempotency_key="terminal-timeout-20260717",
            requested_by=self.admin_user,
            completed_at=timezone.now(),
            deadline_at=timezone.now() - timedelta(seconds=1),
        )

        self.assertEqual(NodeSystemOperationService.expire_overdue(), 0)
        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeSystemOperation.Status.SUCCEEDED)

    def test_pending_operation_is_redispatched_after_server_restart_without_replaying_sent_operations(self):
        """验证服务重启后 pending 操作被重新派发，sent 操作不被重放。"""
        from src.apps.node_manager.models import NodeSystemOperation
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        node = self.create_node(name="pending-recovery-system-operation-node")
        pending = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.REBOOT,
            status=NodeSystemOperation.Status.PENDING,
            dispatch_ready=True,
            idempotency_key="pending-recovery-20260717",
            requested_by=self.admin_user,
            deadline_at=timezone.now() + timedelta(minutes=5),
        )
        sent = NodeSystemOperation.objects.create(
            node=self.create_node(name="sent-recovery-system-operation-node"),
            operation=NodeSystemOperation.Operation.SHUTDOWN,
            status=NodeSystemOperation.Status.SENT,
            dispatch_ready=True,
            idempotency_key="sent-recovery-20260717",
            requested_by=self.admin_user,
            deadline_at=timezone.now() + timedelta(minutes=5),
        )

        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation") as dispatch:
            self.assertEqual(NodeSystemOperationService.recover_pending(), 1)

        pending.refresh_from_db()
        sent.refresh_from_db()
        self.assertEqual(pending.status, NodeSystemOperation.Status.SENT)
        self.assertEqual(sent.status, NodeSystemOperation.Status.SENT)
        dispatch.assert_called_once()
        self.assertEqual(dispatch.call_args.kwargs["request_id"], str(pending.operation_id))

    def test_stale_online_sweep_confirms_accepted_shutdown_disconnect(self):
        """验证过期在线清扫确认已接受关机的断连并转为 succeeded。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
        from src.apps.node_manager.tasks import tasks

        node = self.create_node(name="stale-sweep-shutdown-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        operation = NodeSystemOperation.objects.create(
            node=node,
            operation=NodeSystemOperation.Operation.SHUTDOWN,
            status=NodeSystemOperation.Status.EXECUTING,
            idempotency_key="stale-sweep-shutdown-20260717",
            requested_by=self.admin_user,
            accepted_at=timezone.now(),
            deadline_at=timezone.now() + timedelta(minutes=5),
        )

        self.assertEqual(tasks().sweep_stale_online_nodes(), 1)

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeSystemOperation.Status.SUCCEEDED)
        self.assertIsNotNone(operation.offline_observed_at)

    def test_submit_audit_captures_node_snapshot_and_high_risk_operation_context(self):
        """验证提交审计捕获节点快照与高风险操作上下文（来源、强制、原因）。"""
        from src.apps.audit.models import Audit
        from src.apps.node_manager.models import Node_BaseInfo

        self.auth_client()
        node = self.create_node(name="audited-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        with patch("src.apps.node_manager.services.system_operations.default_system_operation_rpc.execute_power_operation"), self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(
                f"/api/nodes/{node.uuid}/system-operations",
                data=json.dumps({
                    "operation": "shutdown",
                    "idempotency_key": "audit-shutdown-20260715-001",
                    "reason": "计划维护",
                }),
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 202)
        audit = Audit.objects.filter(module="节点系统操作").latest("id")
        self.assertEqual(audit.user_id, self.admin_user.id)
        self.assertEqual(audit.node_snapshot.get("uuid"), str(node.uuid))
        self.assertIn("操作来源: API", audit.content)
        self.assertIn("强制操作: 否", audit.content)
        self.assertIn("计划维护", audit.content)

    def test_regular_user_cannot_submit_operation_for_another_users_node(self):
        """验证普通用户不能为他人节点提交操作（IDOR 越权回归）。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation

        node = self.create_node(name="idor-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client(self.regular_token)
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-operations",
            data=json.dumps({"operation": "reboot", "idempotency_key": "reboot-20260715-004"}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "PERMISSION_DENIED")
        self.assertFalse(NodeSystemOperation.objects.filter(node=node).exists())
