from drf_spectacular.utils import OpenApiTypes, extend_schema
from rest_framework.permissions import AllowAny
from src.util.drf_views import SerializerAPIView

from src.apps.node_manager.api import (
    docker_manager,
    file_actions,
    file_manager,
    node_security,
    node_event,
    node_info,
    node_manager,
    node_tag,
    overview,
    performance as node_performance,
    process_manager,
    storage,
    system_operations,
    system_maintenance,
    system_management,
    system_users,
    remote_desktop,
    terminal_record,
)
from src.apps.node_manager.install import api as node_install
from src.apps.node_manager.authentication import RemoteDesktopGatewayAuthentication
from src.apps.node_manager.install.serializers import (
    NodeBatchInstallResponseSerializer,
    NodeBatchInstallSerializer,
    NodeInstallCancelSerializer,
    NodeInstallCredentialDeleteSerializer,
    NodeInstallCredentialResponseSerializer,
    NodeInstallCredentialSaveSerializer,
    NodeInstallCredentialTestSerializer,
    NodeInstallMessageResponseSerializer,
    NodeInstallStartResponseSerializer,
    NodeInstallStartSerializer,
    NodeInstallSudoPasswordSerializer,
    NodeInstallTaskListQuerySerializer,
    NodeInstallTaskListResponseSerializer,
    NodeInstallTaskResponseSerializer,
)
from src.apps.node_manager.serializers import (
    DiskPartitionResponseSerializer,
    DockerActionResponseSerializer,
    DockerActionQuerySerializer,
    DockerActionSerializer,
    NodeAlarmResponseSerializer,
    NodeAlarmSettingSerializer,
    NodeFileActionSerializer,
    NodePerformanceQuerySerializer,
    NodeProcessKillSerializer,
    NodeProcessListQuerySerializer,
    NodeBatchAgentUpgradeRequestSerializer,
    NodeBatchDeleteRequestSerializer,
    NodeCodeSerializer,
    NodeCreateSerializer,
    NodeCreateResponseSerializer,
    NodeDeleteRequestSerializer,
    NodeDetailResponseSerializer,
    NodeSmartAgentUpgradeRequestSerializer,
    NodeEventDetailResponseSerializer,
    NodeStorageCollectRequestSerializer,
    NodeStorageCredentialRequestSerializer,
    NodeStorageConfigRequestSerializer,
    NodeStorageOperationRequestSerializer,
    NodeStorageReservationRequestSerializer,
    NodeSystemUserCleanupSerializer,
    NodeSystemUserCreateSerializer,
    NodeSystemUserDeleteSerializer,
    NodeSystemUserQuerySerializer,
    NodeSystemUserUpdateSerializer,
    NodeEventsResponseSerializer,
    NodeEventsQuerySerializer,
    NodeFileCompleteResponseSerializer,
    NodeFileDownloadResponseSerializer,
    NodeFilePresignResponseSerializer,
    NodeFileUploadSerializer,
    NodeImportMergeResponseSerializer,
    NodeImportConfigTicketSerializer,
    NodeImportSaveSerializer,
    NodeImportSaveResponseSerializer,
    NodeListResponseSerializer,
    NodeBaseListResponseSerializer,
    NodeBootstrapTokenCreateSerializer,
    NodeListQuerySerializer,
    NodeMessageResponseSerializer,
    NodeResetTokenResponseSerializer,
    NodeSystemOperationRequestSerializer,
    NodeAgentUpgradeRequestSerializer,
    NodeSystemOperationResponseSerializer,
    NodeMaintenanceRequestSerializer,
    NodeMaintenanceConfirmSerializer,
    NodeMaintenanceCancelSerializer,
    NodeMaintenancePreviewCancelSerializer,
    NodeMaintenanceModeRequestSerializer,
    NodeMaintenanceModeExtendRequestSerializer,
    NodeMaintenancePreviewExecuteSerializer,
    NodeMaintenancePreviewRequestSerializer,
    MaintenanceProtectionRuleSerializer,
    MaintenanceProtectionRuleDeleteSerializer,
    NetworkDiagnosticRequestSerializer,
    NodeDiagnosticRequestSerializer,
    NodeGpuHealthCollectSerializer,
    NodeInventoryCollectSerializer,
    NodeSbomCreateSerializer,
    PatchBaselineCreateSerializer,
    NodePatchAssessmentRequestSerializer,
    VulnerabilityFindingQuerySerializer,
    VulnerabilityScanRequestSerializer,
    VulnerabilitySourceSerializer,
    NodeSystemLogQuerySerializer,
    NodeSystemLogFollowSerializer,
    NetworkDiagnosticRunResponseSerializer,
    NodeSystemManagementRequestSerializer,
    NodeSystemManagementConfirmSerializer,
    NodeSystemOperationSummaryResponseSerializer,
    NodeTagQuerySerializer,
    NodeTagResponseSerializer,
    NodeTagSerializer,
    NodeUpdateSerializer,
    NodeWsTicketCreateSerializer,
    RemoteDesktopConnectSerializer,
    RemoteDesktopConnectResponseSerializer,
    RemoteDesktopSessionSerializer,
    RemoteDesktopSessionResponseSerializer,
    RemoteDesktopVerifySerializer,
    TerminalTreeResponseSerializer,
    TerminalNodeQuerySerializer,
    TerminalRecordQuerySerializer,
    TerminalSessionQuerySerializer,
)
from src.apps.group.file_send.serializers import MergeChunkSerializer, UploadChunkSerializer


class NodeListCreateAPIView(SerializerAPIView):
    query_serializer_classes = {"get": NodeListQuerySerializer}
    request_serializer_classes = {"post": NodeCreateSerializer}
    response_serializer_classes = {
        "get": NodeListResponseSerializer,
        "post": NodeCreateResponseSerializer,
    }

    @extend_schema(parameters=[NodeListQuerySerializer], responses=NodeListResponseSerializer)
    def get(self, request):
        return node_manager.get_node_list(request)

    @extend_schema(request=NodeCreateSerializer, responses=NodeCreateResponseSerializer)
    def post(self, request):
        return node_manager.add_node(request)


class NodeBaseListAPIView(SerializerAPIView):
    query_serializer_classes = {"get": NodeListQuerySerializer}
    response_serializer_class = NodeBaseListResponseSerializer

    @extend_schema(parameters=[NodeListQuerySerializer], responses=NodeBaseListResponseSerializer)
    def get(self, request):
        return node_manager.get_base_node_list(request)


class NodeImportTemplateAPIView(SerializerAPIView):
    @extend_schema(responses=OpenApiTypes.BINARY)
    def get(self, request):
        return node_manager.download_node_table_template(request)


class NodeImportUploadAPIView(SerializerAPIView):
    request_serializer_classes = {"post": UploadChunkSerializer}
    response_serializer_classes = {"post": NodeMessageResponseSerializer}

    @extend_schema(request=UploadChunkSerializer, responses=NodeMessageResponseSerializer)
    def post(self, request):
        return node_manager.upload_node_list_file_chunk(request)


class NodeImportMergeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": MergeChunkSerializer}
    response_serializer_classes = {"post": NodeImportMergeResponseSerializer}

    @extend_schema(request=MergeChunkSerializer, responses=NodeImportMergeResponseSerializer)
    def post(self, request):
        return node_manager.merge_node_list_file(request)


class NodeImportSaveAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeImportSaveSerializer}
    response_serializer_classes = {"post": NodeImportSaveResponseSerializer}

    @extend_schema(request=NodeImportSaveSerializer, responses=NodeImportSaveResponseSerializer)
    def post(self, request):
        return node_manager.save_import_node_list(request)


class NodeImportConfigAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeImportConfigTicketSerializer}
    response_serializer_classes = {"post": NodeImportSaveResponseSerializer}

    @extend_schema(request=NodeImportConfigTicketSerializer, responses=NodeImportSaveResponseSerializer)
    def post(self, request):
        return node_manager.consume_import_node_config_ticket(request)


class NodeTagSearchAPIView(SerializerAPIView):
    query_serializer_classes = {"get": NodeTagQuerySerializer}
    request_serializer_classes = {"post": NodeTagSerializer}
    response_serializer_class = NodeTagResponseSerializer

    @extend_schema(parameters=[NodeTagQuerySerializer], responses=NodeTagResponseSerializer)
    def get(self, request):
        return node_tag.search_tag(request)

    @extend_schema(request=NodeTagSerializer, responses=NodeTagResponseSerializer)
    def post(self, request):
        return node_tag.search_tag(request)


class NodeWsSigningKeyAPIView(SerializerAPIView):
    """返回当前认证用户可领取的一次性 WebSocket 签名密钥。"""

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request):
        return node_security.get_ws_signing_key(request)


class NodeInstallBatchAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeBatchInstallSerializer}
    response_serializer_classes = {"post": NodeBatchInstallResponseSerializer}

    @extend_schema(request=NodeBatchInstallSerializer, responses=NodeBatchInstallResponseSerializer)
    def post(self, request):
        return node_install.batch_install(request)


class NodeInstallAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeInstallStartSerializer}
    response_serializer_classes = {"post": NodeInstallStartResponseSerializer}

    @extend_schema(request=NodeInstallStartSerializer, responses=NodeInstallStartResponseSerializer)
    def post(self, request, node_uuid):
        return node_install.start_install(request, node_uuid=node_uuid)


class NodeInstallCancelAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeInstallCancelSerializer}
    response_serializer_classes = {"post": NodeInstallTaskResponseSerializer}

    @extend_schema(request=NodeInstallCancelSerializer, responses=NodeInstallTaskResponseSerializer)
    def post(self, request, node_uuid):
        return node_install.cancel_install(request, node_uuid=node_uuid)


class NodeInstallSudoPasswordAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeInstallSudoPasswordSerializer}
    response_serializer_classes = {"post": NodeInstallTaskResponseSerializer}

    @extend_schema(request=NodeInstallSudoPasswordSerializer, responses=NodeInstallTaskResponseSerializer)
    def post(self, request, node_uuid, task_id):
        return node_install.submit_sudo_password(request, node_uuid=node_uuid, task_id=task_id)


class NodeInstallTasksAPIView(SerializerAPIView):
    query_serializer_classes = {"get": NodeInstallTaskListQuerySerializer}
    response_serializer_classes = {"get": NodeInstallTaskListResponseSerializer}

    @extend_schema(parameters=[NodeInstallTaskListQuerySerializer], responses=NodeInstallTaskListResponseSerializer)
    def get(self, request, node_uuid):
        return node_install.list_tasks(request, node_uuid=node_uuid)


class NodeInstallTaskDetailAPIView(SerializerAPIView):
    response_serializer_class = NodeInstallTaskResponseSerializer

    @extend_schema(responses=NodeInstallTaskResponseSerializer)
    def get(self, request, node_uuid, task_id):
        return node_install.get_task(request, node_uuid=node_uuid, task_id=task_id)


class NodeInstallCredentialAPIView(SerializerAPIView):
    request_serializer_classes = {
        "put": NodeInstallCredentialSaveSerializer,
        "delete": NodeInstallCredentialDeleteSerializer,
    }
    response_serializer_classes = {
        "get": NodeInstallCredentialResponseSerializer,
        "put": NodeInstallCredentialResponseSerializer,
        "delete": NodeInstallMessageResponseSerializer,
    }

    @extend_schema(responses=NodeInstallCredentialResponseSerializer)
    def get(self, request, node_uuid):
        return node_install.get_credential(request, node_uuid=node_uuid)

    @extend_schema(request=NodeInstallCredentialSaveSerializer, responses=NodeInstallCredentialResponseSerializer)
    def put(self, request, node_uuid):
        return node_install.save_credential(request, node_uuid=node_uuid)

    @extend_schema(request=NodeInstallCredentialDeleteSerializer, responses=NodeInstallMessageResponseSerializer)
    def delete(self, request, node_uuid):
        return node_install.delete_credential(request, node_uuid=node_uuid)


class NodeInstallCredentialTestAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeInstallCredentialTestSerializer}
    response_serializer_classes = {"post": NodeInstallMessageResponseSerializer}

    @extend_schema(request=NodeInstallCredentialTestSerializer, responses=NodeInstallMessageResponseSerializer)
    def post(self, request, node_uuid):
        return node_install.test_credential(request, node_uuid=node_uuid)


class NodeEventDetailAPIView(SerializerAPIView):
    response_serializer_class = NodeEventDetailResponseSerializer

    @extend_schema(responses=NodeEventDetailResponseSerializer)
    def get(self, request, event_id):
        return node_event.get_event_info(request, event_id=event_id)


class TerminalRecordNodesAPIView(SerializerAPIView):
    response_serializer_class = TerminalTreeResponseSerializer

    @extend_schema(responses=TerminalTreeResponseSerializer)
    def get(self, request):
        return terminal_record.load_node_list(request)


class TerminalRecordUsersAPIView(SerializerAPIView):
    query_serializer_classes = {"get": TerminalNodeQuerySerializer}
    response_serializer_class = TerminalTreeResponseSerializer

    @extend_schema(parameters=[TerminalNodeQuerySerializer], responses=TerminalTreeResponseSerializer)
    def get(self, request):
        return terminal_record.load_terminal_user_list(request)


class TerminalRecordSessionsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": TerminalSessionQuerySerializer}
    response_serializer_class = TerminalTreeResponseSerializer

    @extend_schema(parameters=[TerminalSessionQuerySerializer], responses=TerminalTreeResponseSerializer)
    def get(self, request):
        return terminal_record.load_terminal_session_list(request)


class TerminalRecordDownloadAPIView(SerializerAPIView):
    query_serializer_classes = {"get": TerminalRecordQuerySerializer}

    @extend_schema(parameters=[TerminalRecordQuerySerializer], responses=OpenApiTypes.BINARY)
    def get(self, request):
        return terminal_record.load_terminal_session_record(request)


# 单会话维度的终端回放与 AI 审计端点

class TerminalSessionCastAPIView(SerializerAPIView):
    """GET /terminal-records/<session_uuid>/cast"""
    response_serializer_class = NodeMessageResponseSerializer

    def get(self, request, session_uuid):
        return terminal_record.get_session_cast(request, session_uuid)


class TerminalSessionCommandsAPIView(SerializerAPIView):
    """GET /terminal-records/<session_uuid>/commands"""
    response_serializer_class = NodeMessageResponseSerializer

    def get(self, request, session_uuid):
        return terminal_record.get_session_commands(request, session_uuid)


class TerminalSessionAnalysisAPIView(SerializerAPIView):
    """GET /terminal-records/<session_uuid>/analysis"""
    response_serializer_class = NodeMessageResponseSerializer

    def get(self, request, session_uuid):
        return terminal_record.get_session_analysis(request, session_uuid)


class TerminalSessionAnalyzeAPIView(SerializerAPIView):
    """POST /terminal-records/<session_uuid>/analyze"""
    response_serializer_class = NodeMessageResponseSerializer

    def post(self, request, session_uuid):
        return terminal_record.trigger_session_analyze(request, session_uuid)


class TerminalSessionAskAPIView(SerializerAPIView):
    """POST /terminal-records/<session_uuid>/ask"""
    response_serializer_class = NodeMessageResponseSerializer

    def post(self, request, session_uuid):
        return terminal_record.ask_session_question(request, session_uuid)


class RemoteDesktopVerifyAPIView(SerializerAPIView):
    authentication_classes = [RemoteDesktopGatewayAuthentication]
    permission_classes = [AllowAny]
    request_serializer_classes = {"post": RemoteDesktopVerifySerializer}
    response_serializer_classes = {"post": RemoteDesktopSessionResponseSerializer}

    @extend_schema(request=RemoteDesktopVerifySerializer, responses=RemoteDesktopSessionResponseSerializer)
    def post(self, request):
        return remote_desktop.verify_session(request)


class NodeDetailAPIView(SerializerAPIView):
    request_serializer_classes = {
        "put": NodeUpdateSerializer,
        "delete": NodeDeleteRequestSerializer,
    }
    response_serializer_classes = {
        "get": NodeDetailResponseSerializer,
        "put": NodeMessageResponseSerializer,
        "delete": NodeMessageResponseSerializer,
    }

    @extend_schema(responses=NodeDetailResponseSerializer)
    def get(self, request, node_uuid):
        return node_manager.get_node_info(request, node_uuid=node_uuid)

    @extend_schema(request=NodeUpdateSerializer, responses=NodeMessageResponseSerializer)
    def put(self, request, node_uuid):
        return node_manager.edit_node(request, node_uuid=node_uuid)

    @extend_schema(request=NodeDeleteRequestSerializer, responses=NodeMessageResponseSerializer)
    def delete(self, request, node_uuid):
        return node_manager.del_node(request, node_uuid=node_uuid)


class NodeDeletePreflightAPIView(SerializerAPIView):
    response_serializer_class = NodeMessageResponseSerializer

    def get(self, request, node_uuid):
        return node_manager.delete_preflight(request, node_uuid=node_uuid)


class NodeBatchDeleteAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeBatchDeleteRequestSerializer}
    response_serializer_classes = {"post": NodeMessageResponseSerializer}

    def post(self, request):
        return node_manager.batch_delete_nodes(request)


class NodeAgentReleasesAPIView(SerializerAPIView):
    def get(self, request):
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.list_releases(request)


class NodeSmartAgentUpgradeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeSmartAgentUpgradeRequestSerializer}

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.smart_upgrade(request, node_uuid=node_uuid)


class NodeBatchAgentUpgradeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeBatchAgentUpgradeRequestSerializer}

    def post(self, request):
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.batch_upgrade(request)


class NodeResetTokenAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeCodeSerializer}
    response_serializer_classes = {"post": NodeResetTokenResponseSerializer}

    @extend_schema(request=NodeCodeSerializer, responses=NodeResetTokenResponseSerializer)
    def post(self, request, node_uuid):
        return node_manager.reset_node_token(request, node_uuid=node_uuid)


class NodeSystemOperationAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeSystemOperationRequestSerializer}
    response_serializer_classes = {"post": NodeSystemOperationResponseSerializer}

    @extend_schema(request=NodeSystemOperationRequestSerializer, responses=NodeSystemOperationResponseSerializer)
    def post(self, request, node_uuid):
        return system_operations.submit_system_operation(request, node_uuid=node_uuid)


class NodeAgentUpgradeOperationsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeAgentUpgradeRequestSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.operations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.operations(request, node_uuid=node_uuid)


class NodeMaintenanceProfileAPIView(SerializerAPIView):
    def get(self, request, node_uuid):
        return system_maintenance.profile(request, node_uuid=node_uuid)


class NodeMaintenancePreflightAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenanceRequestSerializer}

    def post(self, request, node_uuid):
        return system_maintenance.preflight(request, node_uuid=node_uuid)


class NodeMaintenanceOperationsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenanceRequestSerializer}

    def get(self, request, node_uuid):
        return system_maintenance.operations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        return system_maintenance.operations(request, node_uuid=node_uuid)


class NodeMaintenanceOperationDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, operation_id):
        return system_maintenance.operation_detail(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeMaintenanceConfirmAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenanceConfirmSerializer}

    def post(self, request, node_uuid, operation_id):
        return system_maintenance.confirm(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeMaintenanceCancelAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenanceCancelSerializer}

    def post(self, request, node_uuid, operation_id):
        return system_maintenance.cancel(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeMaintenanceModeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenanceModeRequestSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.current(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.enter(request, node_uuid=node_uuid)


class NodeMaintenanceModeExitAPIView(SerializerAPIView):
    def post(self, request, node_uuid, window_id):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.exit_mode(request, node_uuid=node_uuid, window_id=window_id)


class NodeMaintenanceModeExtendAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenanceModeExtendRequestSerializer}

    def post(self, request, node_uuid, window_id):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.extend(request, node_uuid=node_uuid, window_id=window_id)


class NodeMaintenanceProtectionRulesAPIView(SerializerAPIView):
    request_serializer_classes = {"post": MaintenanceProtectionRuleSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import maintenance_protection_rules
        return maintenance_protection_rules.list_rules(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import maintenance_protection_rules
        return maintenance_protection_rules.create_rule(request, node_uuid=node_uuid)


class NodeMaintenanceProtectionRuleDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": MaintenanceProtectionRuleSerializer, "delete": MaintenanceProtectionRuleDeleteSerializer}

    def put(self, request, node_uuid, rule_id):
        from src.apps.node_manager.api import maintenance_protection_rules
        return maintenance_protection_rules.update_rule(request, node_uuid=node_uuid, rule_id=rule_id)

    def delete(self, request, node_uuid, rule_id):
        from src.apps.node_manager.api import maintenance_protection_rules
        return maintenance_protection_rules.delete_rule(request, node_uuid=node_uuid, rule_id=rule_id)


class NodeMaintenanceDockerPreviewAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenancePreviewRequestSerializer}

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.docker_preview(request, node_uuid=node_uuid)


class NodeMaintenanceDockerPreviewDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, preview_id):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.docker_preview_detail(request, node_uuid=node_uuid, preview_id=preview_id)


class NodeMaintenanceDockerPreviewExecuteAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenancePreviewExecuteSerializer}

    def post(self, request, node_uuid, preview_id):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.docker_preview_execute(request, node_uuid=node_uuid, preview_id=preview_id)


class NodeMaintenancePackageCachePreviewAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenancePreviewRequestSerializer}

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.package_cache_preview(request, node_uuid=node_uuid)


class NodeMaintenancePackageCachePreviewDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, preview_id):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.package_cache_preview_detail(request, node_uuid=node_uuid, preview_id=preview_id)


class NodeMaintenancePackageCachePreviewExecuteAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenancePreviewExecuteSerializer}

    def post(self, request, node_uuid, preview_id):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.package_cache_preview_execute(request, node_uuid=node_uuid, preview_id=preview_id)


class NodeMaintenancePreviewCancelAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeMaintenancePreviewCancelSerializer}

    def post(self, request, node_uuid, kind, preview_id):
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.cancel_preview(request, node_uuid=node_uuid, kind=kind, preview_id=str(preview_id))


class NodeNetworkDiagnosticsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NetworkDiagnosticRequestSerializer}
    response_serializer_classes = {"post": NetworkDiagnosticRunResponseSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import network_diagnostics
        return network_diagnostics.list_runs(request, node_uuid=node_uuid)

    @extend_schema(request=NetworkDiagnosticRequestSerializer, responses=NetworkDiagnosticRunResponseSerializer)
    def post(self, request, node_uuid):
        from src.apps.node_manager.api import network_diagnostics
        return network_diagnostics.create(request, node_uuid=node_uuid)


class NodeNetworkDiagnosticDetailAPIView(SerializerAPIView):
    response_serializer_classes = {"get": NetworkDiagnosticRunResponseSerializer}

    @extend_schema(responses=NetworkDiagnosticRunResponseSerializer)
    def get(self, request, node_uuid, run_id):
        from src.apps.node_manager.api import network_diagnostics
        return network_diagnostics.detail(request, node_uuid=node_uuid, run_id=run_id)


class NodeDiagnosticJobsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeDiagnosticRequestSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import diagnostics
        return diagnostics.list_jobs(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import diagnostics
        return diagnostics.create(request, node_uuid=node_uuid)


class NodeDiagnosticJobDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, job_id):
        from src.apps.node_manager.api import diagnostics
        return diagnostics.detail(request, node_uuid=node_uuid, job_id=job_id)


class NodeDiagnosticDownloadAPIView(SerializerAPIView):
    def get(self, request, node_uuid, job_id):
        from src.apps.node_manager.api import diagnostics
        return diagnostics.download(request, node_uuid=node_uuid, job_id=job_id)


class NodeSystemLogQueriesAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeSystemLogQuerySerializer}
    def post(self, request, node_uuid):
        from src.apps.node_manager.api import system_logs
        return system_logs.create(request, node_uuid=node_uuid)


class NodeSystemLogQueryDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, export_id):
        from src.apps.node_manager.api import system_logs
        return system_logs.detail(request, node_uuid=node_uuid, export_id=export_id)


class NodeSystemLogDownloadAPIView(SerializerAPIView):
    def get(self, request, node_uuid, export_id):
        from src.apps.node_manager.api import system_logs
        return system_logs.download(request, node_uuid=node_uuid, export_id=export_id)


class NodeSystemLogFollowAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeSystemLogFollowSerializer}

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import system_logs
        return system_logs.start_follow(request, node_uuid=node_uuid)


class NodeSystemLogFollowDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, follow_id):
        from src.apps.node_manager.api import system_logs
        return system_logs.follow_detail(request, node_uuid=node_uuid, follow_id=str(follow_id))


class NodeSystemLogFollowStopAPIView(SerializerAPIView):
    def post(self, request, node_uuid, follow_id):
        from src.apps.node_manager.api import system_logs
        return system_logs.stop_follow(request, node_uuid=node_uuid, follow_id=str(follow_id))

class NodeInventoryAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeInventoryCollectSerializer}
    def get(self, request, node_uuid):
        from src.apps.node_manager.api import inventory
        return inventory.current(request, node_uuid=node_uuid)
    def post(self, request, node_uuid):
        from src.apps.node_manager.api import inventory
        return inventory.collect(request, node_uuid=node_uuid)


class NodeInventoryHistoryAPIView(SerializerAPIView):
    def get(self, request, node_uuid):
        from src.apps.node_manager.api import inventory
        return inventory.history(request, node_uuid=node_uuid)


class NodeInventoryHistoryDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, snapshot_id):
        from src.apps.node_manager.api import inventory
        return inventory.history_detail(request, node_uuid=node_uuid, snapshot_id=str(snapshot_id))


class NodeGpuHealthAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeGpuHealthCollectSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import gpu_health
        return gpu_health.current(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import gpu_health
        return gpu_health.collect(request, node_uuid=node_uuid)


class NodeGpuHealthHistoryAPIView(SerializerAPIView):
    def get(self, request, node_uuid):
        from src.apps.node_manager.api import gpu_health
        return gpu_health.history(request, node_uuid=node_uuid)


class NodePackageInventoryAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeInventoryCollectSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import inventory
        return inventory.current_packages(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import inventory
        return inventory.collect_packages(request, node_uuid=node_uuid)


class NodePackageInventoryHistoryAPIView(SerializerAPIView):
    def get(self, request, node_uuid):
        from src.apps.node_manager.api import inventory
        return inventory.package_history(request, node_uuid=node_uuid)


class NodePackageInventoryHistoryDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, snapshot_id):
        from src.apps.node_manager.api import inventory
        return inventory.package_history_detail(request, node_uuid=node_uuid, snapshot_id=str(snapshot_id))


class NodeSbomArtifactsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeSbomCreateSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import sbom
        return sbom.list_current(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import sbom
        return sbom.create(request, node_uuid=node_uuid)


class NodeSbomArtifactDownloadAPIView(SerializerAPIView):
    def get(self, request, node_uuid, artifact_id):
        from src.apps.node_manager.api import sbom
        return sbom.download(request, node_uuid=node_uuid, artifact_id=str(artifact_id))


class PatchBaselineAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PatchBaselineCreateSerializer}

    def get(self, request):
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.baselines(request)

    def post(self, request):
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.baselines(request)


class PatchPostureAPIView(SerializerAPIView):
    def get(self, request):
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.posture(request)


class NodePatchAssessmentAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodePatchAssessmentRequestSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.assessments(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.assessments(request, node_uuid=node_uuid)


class VulnerabilitySourcesAPIView(SerializerAPIView):
    request_serializer_classes = {"post": VulnerabilitySourceSerializer}

    def get(self, request):
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.sources(request)

    def post(self, request):
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.sources(request)


class VulnerabilitySourceDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": VulnerabilitySourceSerializer}

    def put(self, request, source_id):
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.source_detail(request, source_id=str(source_id))


class NodeVulnerabilityScansAPIView(SerializerAPIView):
    request_serializer_classes = {"post": VulnerabilityScanRequestSerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.scans(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.scans(request, node_uuid=node_uuid)


class NodeVulnerabilityScanDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, scan_id):
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.scan_detail(request, node_uuid=node_uuid, scan_id=str(scan_id))


class NodeVulnerabilityFindingsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": VulnerabilityFindingQuerySerializer}

    def get(self, request, node_uuid):
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.findings(request, node_uuid=node_uuid)


class NodeSystemOperationDetailAPIView(SerializerAPIView):
    response_serializer_classes = {"get": NodeSystemOperationResponseSerializer}

    @extend_schema(responses=NodeSystemOperationResponseSerializer)
    def get(self, request, node_uuid, operation_id):
        return system_operations.get_system_operation(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeSystemOperationSummaryAPIView(SerializerAPIView):
    response_serializer_classes = {"get": NodeSystemOperationSummaryResponseSerializer}

    @extend_schema(responses=NodeSystemOperationSummaryResponseSerializer)
    def get(self, request, node_uuid):
        return system_operations.get_system_operation_summary(request, node_uuid=node_uuid)


class NodeStorageInventoryAPIView(SerializerAPIView):
    def get(self, request, node_uuid):
        return storage.inventory(request, node_uuid=node_uuid)


class NodeStorageCollectAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeStorageCollectRequestSerializer}

    def post(self, request, node_uuid):
        return storage.collect_inventory(request, node_uuid=node_uuid)


class NodeStorageHealthAPIView(SerializerAPIView):
    def get(self, request, node_uuid):
        return storage.health(request, node_uuid=node_uuid)


class NodeStorageOverviewAPIView(SerializerAPIView):
    def get(self, request):
        return storage.overview(request)


class NodeStorageOperationsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeStorageOperationRequestSerializer}

    def get(self, request, node_uuid):
        return storage.operations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        return storage.operations(request, node_uuid=node_uuid)


class NodeStorageOperationDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, operation_id):
        return storage.operation_detail(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeSystemUsersAPIView(SerializerAPIView):
    """节点系统用户查询入口（POST 提交筛选，返回操作句柄）。"""

    request_serializer_classes = {"post": NodeSystemUserQuerySerializer}

    def post(self, request, node_uuid):
        return system_users.list_users(request, node_uuid=node_uuid)


class NodeSystemUserOperationsAPIView(SerializerAPIView):
    """受管用户的创建 / 修改 / 删除 / 批量清理入口。"""

    request_serializer_classes = {
        "post": NodeSystemUserCreateSerializer,
        "patch": NodeSystemUserUpdateSerializer,
        "delete": NodeSystemUserDeleteSerializer,
    }

    def post(self, request, node_uuid):
        return system_users.create_user(request)

    def patch(self, request, node_uuid):
        return system_users.update_user(request)

    def delete(self, request, node_uuid):
        return system_users.delete_user(request)


class NodeSystemUserCleanupAPIView(SerializerAPIView):
    """批量清理受管用户。"""

    request_serializer_classes = {"post": NodeSystemUserCleanupSerializer}

    def post(self, request, node_uuid):
        return system_users.cleanup_users(request)


class NodeSystemUserOperationListAPIView(SerializerAPIView):
    """列出该节点最近的系统用户操作。"""

    def get(self, request, node_uuid):
        return system_users.list_operations(request, node_uuid=node_uuid)


class NodeSystemUserOperationDetailAPIView(SerializerAPIView):
    """读取单个操作的状态与结果。"""

    def get(self, request, node_uuid, operation_id):
        return system_users.get_operation(
            request, node_uuid=node_uuid, operation_id=operation_id,
        )


class NodeStorageOperationCancelAPIView(SerializerAPIView):
    def post(self, request, node_uuid, operation_id):
        return storage.cancel_operation(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeStorageConfigAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeStorageConfigRequestSerializer, "put": NodeStorageConfigRequestSerializer}

    def get(self, request, node_uuid):
        return storage.storage_config(request, node_uuid=node_uuid)

    def put(self, request, node_uuid):
        return storage.storage_config(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        return storage.storage_config(request, node_uuid=node_uuid)


class NodeStorageCredentialAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeStorageCredentialRequestSerializer}

    def post(self, request, node_uuid):
        return storage.credentials(request, node_uuid=node_uuid)


class NodeStorageReservationsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeStorageReservationRequestSerializer}

    def get(self, request, node_uuid):
        return storage.reservations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        return storage.reservations(request, node_uuid=node_uuid)


class NodeStorageReservationReleaseAPIView(SerializerAPIView):
    def delete(self, request, node_uuid, reservation_id):
        return storage.release_reservation(request, node_uuid=node_uuid, reservation_id=reservation_id)


class NodeSystemManagementCapabilitiesAPIView(SerializerAPIView):
    def get(self, request, node_uuid):
        return system_management.capabilities(request, node_uuid=node_uuid)


class NodeSystemManagementRefreshAPIView(SerializerAPIView):
    def post(self, request, node_uuid):
        return system_management.refresh(request, node_uuid=node_uuid)


class NodeSystemManagementOperationsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeSystemManagementRequestSerializer}

    def get(self, request, node_uuid):
        return system_management.operations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        return system_management.operations(request, node_uuid=node_uuid)


class NodeSystemManagementOperationDetailAPIView(SerializerAPIView):
    def get(self, request, node_uuid, operation_id):
        return system_management.operation_detail(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeSystemManagementRollbackConfirmAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeSystemManagementConfirmSerializer}

    def post(self, request, node_uuid, operation_id):
        return system_management.confirm_rollback(request, node_uuid=node_uuid, operation_id=operation_id)


class RemoteDesktopSessionAPIView(SerializerAPIView):
    request_serializer_classes = {"post": RemoteDesktopSessionSerializer}
    response_serializer_classes = {"post": RemoteDesktopSessionResponseSerializer}

    @extend_schema(request=RemoteDesktopSessionSerializer, responses=RemoteDesktopSessionResponseSerializer)
    def post(self, request, node_uuid):
        return remote_desktop.create_session(request, node_uuid=node_uuid)


class RemoteDesktopConnectAPIView(SerializerAPIView):
    request_serializer_classes = {"post": RemoteDesktopConnectSerializer}
    response_serializer_classes = {"post": RemoteDesktopConnectResponseSerializer}

    @extend_schema(request=RemoteDesktopConnectSerializer, responses=RemoteDesktopConnectResponseSerializer)
    def post(self, request, node_uuid, session_id):
        return remote_desktop.create_connect_ticket(request, node_uuid=node_uuid, session_id=session_id)


class RemoteDesktopCloseAPIView(SerializerAPIView):
    response_serializer_class = NodeMessageResponseSerializer

    @extend_schema(request=None, responses=NodeMessageResponseSerializer)
    def post(self, request, node_uuid, session_id):
        return remote_desktop.close_session(request, node_uuid=node_uuid, session_id=session_id)


class NodeDockerActionAPIView(SerializerAPIView):
    query_serializer_classes = {"get": DockerActionQuerySerializer}
    request_serializer_classes = {
        "post": DockerActionSerializer,
        "put": DockerActionSerializer,
        "delete": DockerActionSerializer,
    }
    response_serializer_class = DockerActionResponseSerializer

    @extend_schema(parameters=[DockerActionQuerySerializer], responses=DockerActionResponseSerializer)
    def get(self, request, node_uuid, resource, operation):
        return docker_manager.docker_action(request, node_uuid=node_uuid, resource=resource, operation=operation)

    @extend_schema(request=DockerActionSerializer, responses=DockerActionResponseSerializer)
    def post(self, request, node_uuid, resource, operation):
        return docker_manager.docker_action(request, node_uuid=node_uuid, resource=resource, operation=operation)

    @extend_schema(request=DockerActionSerializer, responses=DockerActionResponseSerializer)
    def put(self, request, node_uuid, resource, operation):
        return docker_manager.docker_action(request, node_uuid=node_uuid, resource=resource, operation=operation)

    @extend_schema(request=DockerActionSerializer, responses=DockerActionResponseSerializer)
    def delete(self, request, node_uuid, resource, operation):
        return docker_manager.docker_action(request, node_uuid=node_uuid, resource=resource, operation=operation)


class NodeDisksAPIView(SerializerAPIView):
    response_serializer_class = DiskPartitionResponseSerializer

    @extend_schema(responses=DiskPartitionResponseSerializer)
    def get(self, request, node_uuid):
        return node_info.get_disk_partition_list(request, node_uuid=node_uuid)


class NodeAlarmAPIView(SerializerAPIView):
    request_serializer_classes = {"put": NodeAlarmSettingSerializer}
    response_serializer_classes = {
        "get": NodeAlarmResponseSerializer,
        "put": NodeMessageResponseSerializer,
    }

    @extend_schema(responses=NodeAlarmResponseSerializer)
    def get(self, request, node_uuid):
        return node_info.get_alarm_setting(request, node_uuid=node_uuid)

    @extend_schema(request=NodeAlarmSettingSerializer, responses=NodeMessageResponseSerializer)
    def put(self, request, node_uuid):
        return node_info.save_alarm_setting(request, node_uuid=node_uuid)


class NodeEventsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": NodeEventsQuerySerializer}
    response_serializer_class = NodeEventsResponseSerializer

    @extend_schema(parameters=[NodeEventsQuerySerializer], responses=NodeEventsResponseSerializer)
    def get(self, request, node_uuid):
        return node_event.get_node_events(request, node_uuid=node_uuid)


class NodeFileUploadPresignAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeFileUploadSerializer}
    response_serializer_classes = {"post": NodeFilePresignResponseSerializer}

    @extend_schema(request=NodeFileUploadSerializer, responses=NodeFilePresignResponseSerializer)
    def post(self, request, node_uuid):
        return file_manager.presign_upload(request, node_uuid=node_uuid)


class NodeFileUploadCompleteAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeFileUploadSerializer}
    response_serializer_classes = {"post": NodeFileCompleteResponseSerializer}

    @extend_schema(request=NodeFileUploadSerializer, responses=NodeFileCompleteResponseSerializer)
    def post(self, request, node_uuid):
        return file_manager.complete_upload(request, node_uuid=node_uuid)


class NodeFileDownloadAPIView(SerializerAPIView):
    response_serializer_class = NodeFileDownloadResponseSerializer

    @extend_schema(responses=NodeFileDownloadResponseSerializer)
    def get(self, request, node_uuid, file_hash):
        return file_manager.node_download_file(request, node_uuid=node_uuid, file_hash=file_hash)


class NodeBootstrapTokenAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeBootstrapTokenCreateSerializer}

    @extend_schema(request=NodeBootstrapTokenCreateSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request, node_uuid):
        from src.apps.node_manager.api import pki
        return pki.create_bootstrap_token(request, node_uuid=node_uuid)


class NodeWsTicketAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeWsTicketCreateSerializer}

    @extend_schema(request=NodeWsTicketCreateSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request, node_uuid):
        from src.apps.node_manager.api import ws_ticket
        return ws_ticket.issue_browser_ws_ticket(request, node_uuid=node_uuid)


class NodeOverviewAPIView(SerializerAPIView):
    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request, node_uuid):
        return overview.get_node_overview(request, node_uuid=node_uuid)


class NodeFileActionAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeFileActionSerializer}

    @extend_schema(request=NodeFileActionSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request, node_uuid, action):
        return file_actions.execute_file_action(request, node_uuid=node_uuid, action=action)


class NodeProcessListAPIView(SerializerAPIView):
    query_serializer_classes = {"get": NodeProcessListQuerySerializer}

    @extend_schema(parameters=[NodeProcessListQuerySerializer], responses=OpenApiTypes.OBJECT)
    def get(self, request, node_uuid):
        return process_manager.list_processes(request, node_uuid=node_uuid)


class NodeProcessKillAPIView(SerializerAPIView):
    request_serializer_classes = {"post": NodeProcessKillSerializer}

    @extend_schema(request=NodeProcessKillSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request, node_uuid):
        return process_manager.kill_process(request, node_uuid=node_uuid)


class NodePerformanceRecordsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": NodePerformanceQuerySerializer}

    @extend_schema(parameters=[NodePerformanceQuerySerializer], responses=OpenApiTypes.OBJECT)
    def get(self, request, node_uuid):
        return node_performance.get_performance_records(request, node_uuid=node_uuid)
