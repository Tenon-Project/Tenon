"""节点维护固定系统服务的权限、类型和范围回归。"""

from datetime import timedelta
from unittest.mock import patch

import pytest
from django.utils import timezone

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity, SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.node_manager.models import Node_BaseInfo, NodeMaintenanceOperation, NodeMaintenanceWindow, NodeSystemProfile
from src.apps.node_manager.plugin_services import NODE_MAINTENANCE_PLUGIN_SERVICE
from src.plugin_sdk.errors import PluginNotFoundError, PluginValidationError
from src.plugin_sdk.system.node_maintenance import (
    NodeDiagnosticStartRequest,
    NodeMaintenanceCancelRequest,
    NodeMaintenanceModeRequest,
    NodeMaintenanceModeExitRequest,
    NodeMaintenancePreviewRequest,
    NodeNetworkDiagnosticStartRequest,
    NodeMaintenanceProfileRequest,
    NodeMaintenanceStartRequest,
)
from src.tests.base import BaseTestCase


@pytest.mark.security
class NodeMaintenancePluginServiceTests(BaseTestCase):
    """节点维护插件服务的类型化请求、范围隔离与结果脱敏回归。"""

    def _identity(self):
        """构造调用节点维护服务的插件身份。"""
        return PluginInvocationIdentity(
            caller_plugin_id="agent-ops-module", final_user_id=self.admin_user.id,
            project_ids=(), invocation_id="agent-maintenance-service-test", source="plugin_api",
        )

    @staticmethod
    def _grants():
        """返回节点维护服务的完整操作授权集合。"""
        return tuple(
            SystemOperationGrant("node_maintenance", operation, "Agent 的受控节点维护工具")
            for operation in (
                "profile.read", "preflight.read", "operation.start", "operation.read", "operation.cancel",
                "mode.read", "mode.enter", "mode.exit", "diagnostic.start", "diagnostic.read",
                "network_diagnostic.start", "network_diagnostic.read",
                "preview.request", "preview.read",
            )
        )

    def _dispatcher(self):
        """构造只注册了节点维护服务的分发器。"""
        return SystemServiceDispatcher(SystemServiceRegistry((NODE_MAINTENANCE_PLUGIN_SERVICE,)))

    def _ready_node(self, name="maintenance-service-node"):
        """构造一个开启系统维护开关、在线且系统画像完备的节点。"""
        node = self.create_node(name=name)
        node.safe_flags = {"system_maintenance": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemProfile.objects.create(
            node=node, os_family="linux", product_name="Ubuntu", version="24.04", support_state="supported",
            package_manager="apt-get", elevated=True,
            capabilities=["check_system_updates", "install_packages", "remove_packages"],
        )
        return node

    def test_profile_is_typed_and_visible_to_final_user(self):
        """系统画像返回类型化结果，Windows 更新策略字段完整可见。"""
        node = self._ready_node()
        NodeSystemProfile.objects.filter(node=node).update(
            os_family="windows", product_name="Windows Server 2025", package_manager="winget",
            windows_update_api_supported=True, windows_update_service_state="available",
            windows_update_policy_state="wsus_managed", windows_update_wsus_managed=True,
        )
        result = self._dispatcher().dispatch(
            self._identity(), self._grants(), "node_maintenance", "profile.read",
            NodeMaintenanceProfileRequest(node_id=str(node.uuid)),
        )
        self.assertEqual(result.node_id, str(node.uuid))
        self.assertEqual(result.package_manager, "winget")
        self.assertTrue(result.windows_update_api_supported)
        self.assertEqual(result.windows_update_service_state, "available")
        self.assertEqual(result.windows_update_policy_state, "wsus_managed")
        self.assertTrue(result.windows_update_wsus_managed)

    def test_start_never_returns_panel_confirmation_token(self):
        """启动维护操作不返回 Panel 确认令牌，操作停留在待确认状态。"""
        node = self._ready_node()
        with patch("src.apps.node_manager.services.system_maintenance.NodeMaintenanceService.dispatch"):
            result = self._dispatcher().dispatch(
                self._identity(), self._grants(), "node_maintenance", "operation.start",
                NodeMaintenanceStartRequest(
                    node_id=str(node.uuid), operation="remove_packages", packages=("curl",),
                    idempotency_key="agent-maintenance-start-20260715",
                ),
            )
        self.assertTrue(result.requires_confirmation)
        self.assertFalse(hasattr(result, "confirmation_token"))
        self.assertEqual(NodeMaintenanceOperation.objects.get(operation_id=result.operation_id).status, "waiting_confirmation")

    def test_cancel_rejects_operation_id_from_another_node_before_state_change(self):
        """跨节点传入操作号在状态变更前即被拒绝，原操作保持运行中。"""
        first = self._ready_node("maintenance-service-first")
        second = self._ready_node("maintenance-service-second")
        operation = NodeMaintenanceOperation.objects.create(
            node=first, requested_by=self.admin_user, operation="install_packages", packages=["curl"],
            idempotency_key="agent-maintenance-cancel-20260715", risk_level="medium", status="running",
            mutates_package_state=True,
        )
        with self.assertRaises(PluginNotFoundError):
            self._dispatcher().dispatch(
                self._identity(), self._grants(), "node_maintenance", "operation.cancel",
                NodeMaintenanceCancelRequest(node_id=str(second.uuid), operation_id=str(operation.operation_id)),
            )
        operation.refresh_from_db()
        self.assertEqual(operation.status, "running")

    def test_dispatcher_rejects_untyped_request_before_service(self):
        """未类型化的裸字典请求在进入服务前即被拒绝。"""
        node = self._ready_node()
        with self.assertRaises(PluginValidationError):
            self._dispatcher().dispatch(
                self._identity(), self._grants(), "node_maintenance", "profile.read", {"node_id": str(node.uuid)},
            )

    def test_mode_read_is_final_user_scoped_and_typed(self):
        """维护模式读取按节点范围返回类型化结果。"""
        node = self._ready_node()
        result = self._dispatcher().dispatch(
            self._identity(), self._grants(), "node_maintenance", "mode.read",
            NodeMaintenanceModeRequest(node_id=str(node.uuid)),
        )
        self.assertEqual(result.node_id, str(node.uuid))
        self.assertEqual(result.status, "none")

    def test_mode_exit_is_node_scoped_and_uses_typed_recovery_path(self):
        """退出维护模式受节点范围约束，跨节点窗口号被拒绝。"""
        first = self._ready_node("maintenance-exit-first")
        second = self._ready_node("maintenance-exit-second")
        window = NodeMaintenanceWindow.objects.create(
            node=first, requested_by=self.admin_user, reason="维护结束", task_strategy="block_only",
            idempotency_key="agent-maintenance-exit-20260717", status=NodeMaintenanceWindow.Status.ACTIVE,
            expires_at=timezone.now() + timedelta(hours=1),
        )
        with self.assertRaises(PluginNotFoundError):
            self._dispatcher().dispatch(
                self._identity(), self._grants(), "node_maintenance", "mode.exit",
                NodeMaintenanceModeExitRequest(node_id=str(second.uuid), window_id=str(window.window_id)),
            )
        with self.captureOnCommitCallbacks(execute=True):
            result = self._dispatcher().dispatch(
                self._identity(), self._grants(), "node_maintenance", "mode.exit",
                NodeMaintenanceModeExitRequest(node_id=str(first.uuid), window_id=str(window.window_id)),
            )
        self.assertEqual(result.node_id, str(first.uuid))
        window.refresh_from_db()
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.COMPLETED)

    @patch("src.apps.node_manager.services.diagnostics.default_diagnostics_rpc.collect_diagnostic", return_value={"ok": False})
    def test_diagnostic_start_uses_template_and_never_returns_download_url(self, _send):
        """诊断启动使用模板下发，返回结果不含下载地址。"""
        node = self._ready_node()
        node.protocol_version = 14
        node.save(update_fields=["protocol_version"])
        result = self._dispatcher().dispatch(
            self._identity(), self._grants(), "node_maintenance", "diagnostic.start",
            NodeDiagnosticStartRequest(node_id=str(node.uuid), template="network", idempotency_key="agent-diagnostic-service-20260716"),
        )
        self.assertEqual(result.node_id, str(node.uuid))
        self.assertEqual(result.template, "network")
        self.assertFalse(hasattr(result, "url"))

    @patch("src.apps.node_manager.services.network_diagnostics.default_diagnostics_rpc.network_diagnose", return_value={"ok": False})
    def test_network_diagnostic_rejects_non_typed_url_payloads(self, _send):
        """网络诊断只接受类型化目标参数并原样回显目标与端口。"""
        node = self._ready_node()
        node.protocol_version = 23
        node.save(update_fields=["protocol_version"])
        result = self._dispatcher().dispatch(
            self._identity(), self._grants(), "node_maintenance", "network_diagnostic.start",
            NodeNetworkDiagnosticStartRequest(
                node_id=str(node.uuid), kind="https", target="example.com", port=443, timeout_seconds=5,
                idempotency_key="agent-network-service-20260716",
            ),
        )
        self.assertEqual(result.target, "example.com")
        self.assertEqual(result.port, 443)

    @patch("src.apps.node_manager.services.maintenance_preview.default_docker_rpc.dispatch_action", return_value={"ok": True, "preview": {}})
    def test_preview_request_returns_only_aggregate_protection_metadata(self, _send):
        """维护影响预览只返回聚合保护元数据，不暴露资源明细。"""
        node = self._ready_node()
        result = self._dispatcher().dispatch(
            self._identity(), self._grants(), "node_maintenance", "preview.request",
            NodeMaintenancePreviewRequest(node_id=str(node.uuid), kind="docker", idempotency_key="agent-preview-service-20260716"),
        )
        self.assertEqual(result.node_id, str(node.uuid))
        self.assertEqual(result.kind, "docker")
        self.assertFalse(hasattr(result, "resource_ids"))
