"""节点管理模块的 DRF API 视图层，将 HTTP 请求分派到 ``api`` 子模块的业务处理函数。"""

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
    NodeManualGuideResponseSerializer,
    NodeManualGuideSerializer,
    NodeSafeConfigSchemaResponseSerializer,
    NodeSshProbeResponseSerializer,
    NodeSshProbeSerializer,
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
    NodeNameValidateResponseSerializer,
    NodeNameValidateSerializer,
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
    """节点列表查询与创建入口。"""

    query_serializer_classes = {"get": NodeListQuerySerializer}
    request_serializer_classes = {"post": NodeCreateSerializer}
    response_serializer_classes = {
        "get": NodeListResponseSerializer,
        "post": NodeCreateResponseSerializer,
    }

    @extend_schema(parameters=[NodeListQuerySerializer], responses=NodeListResponseSerializer)
    def get(self, request):
        """获取节点列表。"""
        return node_manager.get_node_list(request)

    @extend_schema(request=NodeCreateSerializer, responses=NodeCreateResponseSerializer)
    def post(self, request):
        """创建（添加）节点。"""
        return node_manager.add_node(request)


class NodeBaseListAPIView(SerializerAPIView):
    """节点基础信息列表入口。"""

    query_serializer_classes = {"get": NodeListQuerySerializer}
    response_serializer_class = NodeBaseListResponseSerializer

    @extend_schema(parameters=[NodeListQuerySerializer], responses=NodeBaseListResponseSerializer)
    def get(self, request):
        """获取节点基础信息列表。"""
        return node_manager.get_base_node_list(request)


class NodeImportTemplateAPIView(SerializerAPIView):
    """节点导入模板下载入口。"""

    @extend_schema(responses=OpenApiTypes.BINARY)
    def get(self, request):
        """下载节点导入表格模板。"""
        return node_manager.download_node_table_template(request)


class NodeImportUploadAPIView(SerializerAPIView):
    """节点导入文件分块上传入口。"""

    request_serializer_classes = {"post": UploadChunkSerializer}
    response_serializer_classes = {"post": NodeMessageResponseSerializer}

    @extend_schema(request=UploadChunkSerializer, responses=NodeMessageResponseSerializer)
    def post(self, request):
        """上传节点列表文件分块。"""
        return node_manager.upload_node_list_file_chunk(request)


class NodeImportMergeAPIView(SerializerAPIView):
    """节点导入文件分块合并入口。"""

    request_serializer_classes = {"post": MergeChunkSerializer}
    response_serializer_classes = {"post": NodeImportMergeResponseSerializer}

    @extend_schema(request=MergeChunkSerializer, responses=NodeImportMergeResponseSerializer)
    def post(self, request):
        """合并节点列表文件分块。"""
        return node_manager.merge_node_list_file(request)


class NodeImportSaveAPIView(SerializerAPIView):
    """节点导入数据保存入口。"""

    request_serializer_classes = {"post": NodeImportSaveSerializer}
    response_serializer_classes = {"post": NodeImportSaveResponseSerializer}

    @extend_schema(request=NodeImportSaveSerializer, responses=NodeImportSaveResponseSerializer)
    def post(self, request):
        """保存解析后的导入节点数据。"""
        return node_manager.save_import_node_list(request)


class NodeImportConfigAPIView(SerializerAPIView):
    """节点导入配置票据核销入口。"""

    request_serializer_classes = {"post": NodeImportConfigTicketSerializer}
    response_serializer_classes = {"post": NodeImportSaveResponseSerializer}

    @extend_schema(request=NodeImportConfigTicketSerializer, responses=NodeImportSaveResponseSerializer)
    def post(self, request):
        """核销节点导入配置票据并保存配置。"""
        return node_manager.consume_import_node_config_ticket(request)


class NodeTagSearchAPIView(SerializerAPIView):
    """节点标签搜索入口。"""

    query_serializer_classes = {"get": NodeTagQuerySerializer}
    request_serializer_classes = {"post": NodeTagSerializer}
    response_serializer_class = NodeTagResponseSerializer

    @extend_schema(parameters=[NodeTagQuerySerializer], responses=NodeTagResponseSerializer)
    def get(self, request):
        """按查询条件搜索节点标签。"""
        return node_tag.search_tag(request)

    @extend_schema(request=NodeTagSerializer, responses=NodeTagResponseSerializer)
    def post(self, request):
        """按请求体条件搜索节点标签。"""
        return node_tag.search_tag(request)


class NodeWsSigningKeyAPIView(SerializerAPIView):
    """返回当前认证用户可领取的一次性 WebSocket 签名密钥。"""

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request):
        """获取一次性 WebSocket 签名密钥。"""
        return node_security.get_ws_signing_key(request)


class NodeNameValidateAPIView(SerializerAPIView):
    """节点创建前名称批量预检入口。"""

    request_serializer_classes = {"post": NodeNameValidateSerializer}
    response_serializer_classes = {"post": NodeNameValidateResponseSerializer}

    @extend_schema(request=NodeNameValidateSerializer, responses=NodeNameValidateResponseSerializer)
    def post(self, request):
        """预检节点名称格式、批次重复与库内重名。"""
        return node_manager.validate_node_names(request)


class NodeInstallBatchAPIView(SerializerAPIView):
    """节点批量安装入口。"""

    request_serializer_classes = {"post": NodeBatchInstallSerializer}
    response_serializer_classes = {"post": NodeBatchInstallResponseSerializer}

    @extend_schema(request=NodeBatchInstallSerializer, responses=NodeBatchInstallResponseSerializer)
    def post(self, request):
        """批量安装节点。"""
        return node_install.batch_install(request)


class NodeInstallProbeSshAPIView(SerializerAPIView):
    """创建节点前 SSH 连通性预检入口。"""

    request_serializer_classes = {"post": NodeSshProbeSerializer}
    response_serializer_classes = {"post": NodeSshProbeResponseSerializer}

    @extend_schema(request=NodeSshProbeSerializer, responses=NodeSshProbeResponseSerializer)
    def post(self, request):
        """创建节点前探测 SSH 连通性、系统架构、主机指纹与提权状态。"""
        return node_install.probe_ssh(request)


class NodeInstallSafeConfigSchemaAPIView(SerializerAPIView):
    """节点安全配置预设与默认值元数据入口。"""

    response_serializer_classes = {"get": NodeSafeConfigSchemaResponseSerializer}

    @extend_schema(responses=NodeSafeConfigSchemaResponseSerializer)
    def get(self, request):
        """获取节点安全配置权威默认值与官方预设。"""
        return node_install.safe_config_schema(request)


class NodeInstallManualGuideAPIView(SerializerAPIView):
    """节点手动部署引导渲染入口。"""

    request_serializer_classes = {"post": NodeManualGuideSerializer}
    response_serializer_classes = {"post": NodeManualGuideResponseSerializer}

    @extend_schema(request=NodeManualGuideSerializer, responses=NodeManualGuideResponseSerializer)
    def post(self, request, node_uuid):
        """生成节点手动部署所需的 config.toml、CA 证书与受控安装命令。"""
        return node_install.manual_guide(request, node_uuid=node_uuid)


class NodeInstallAPIView(SerializerAPIView):
    """单节点安装启动入口。"""

    request_serializer_classes = {"post": NodeInstallStartSerializer}
    response_serializer_classes = {"post": NodeInstallStartResponseSerializer}

    @extend_schema(request=NodeInstallStartSerializer, responses=NodeInstallStartResponseSerializer)
    def post(self, request, node_uuid):
        """启动指定节点的安装任务。"""
        return node_install.start_install(request, node_uuid=node_uuid)


class NodeInstallCancelAPIView(SerializerAPIView):
    """节点安装取消入口。"""

    request_serializer_classes = {"post": NodeInstallCancelSerializer}
    response_serializer_classes = {"post": NodeInstallTaskResponseSerializer}

    @extend_schema(request=NodeInstallCancelSerializer, responses=NodeInstallTaskResponseSerializer)
    def post(self, request, node_uuid):
        """取消指定节点的安装任务。"""
        return node_install.cancel_install(request, node_uuid=node_uuid)


class NodeInstallSudoPasswordAPIView(SerializerAPIView):
    """安装 sudo 密码提交入口。"""

    request_serializer_classes = {"post": NodeInstallSudoPasswordSerializer}
    response_serializer_classes = {"post": NodeInstallTaskResponseSerializer}

    @extend_schema(request=NodeInstallSudoPasswordSerializer, responses=NodeInstallTaskResponseSerializer)
    def post(self, request, node_uuid, task_id):
        """向等待中的安装任务提交 sudo 密码。"""
        return node_install.submit_sudo_password(request, node_uuid=node_uuid, task_id=task_id)


class NodeInstallTasksAPIView(SerializerAPIView):
    """节点安装任务列表入口。"""

    query_serializer_classes = {"get": NodeInstallTaskListQuerySerializer}
    response_serializer_classes = {"get": NodeInstallTaskListResponseSerializer}

    @extend_schema(parameters=[NodeInstallTaskListQuerySerializer], responses=NodeInstallTaskListResponseSerializer)
    def get(self, request, node_uuid):
        """列出指定节点的安装任务。"""
        return node_install.list_tasks(request, node_uuid=node_uuid)


class NodeInstallTaskDetailAPIView(SerializerAPIView):
    """节点安装任务详情入口。"""

    response_serializer_class = NodeInstallTaskResponseSerializer

    @extend_schema(responses=NodeInstallTaskResponseSerializer)
    def get(self, request, node_uuid, task_id):
        """获取单个安装任务的详情。"""
        return node_install.get_task(request, node_uuid=node_uuid, task_id=task_id)


class NodeInstallCredentialAPIView(SerializerAPIView):
    """节点安装凭据管理入口。"""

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
        """获取节点的安装凭据。"""
        return node_install.get_credential(request, node_uuid=node_uuid)

    @extend_schema(request=NodeInstallCredentialSaveSerializer, responses=NodeInstallCredentialResponseSerializer)
    def put(self, request, node_uuid):
        """保存节点的安装凭据。"""
        return node_install.save_credential(request, node_uuid=node_uuid)

    @extend_schema(request=NodeInstallCredentialDeleteSerializer, responses=NodeInstallMessageResponseSerializer)
    def delete(self, request, node_uuid):
        """删除节点的安装凭据。"""
        return node_install.delete_credential(request, node_uuid=node_uuid)


class NodeInstallCredentialTestAPIView(SerializerAPIView):
    """节点安装凭据测试入口。"""

    request_serializer_classes = {"post": NodeInstallCredentialTestSerializer}
    response_serializer_classes = {"post": NodeInstallMessageResponseSerializer}

    @extend_schema(request=NodeInstallCredentialTestSerializer, responses=NodeInstallMessageResponseSerializer)
    def post(self, request, node_uuid):
        """测试节点安装凭据是否可用。"""
        return node_install.test_credential(request, node_uuid=node_uuid)


class NodeEventDetailAPIView(SerializerAPIView):
    """节点事件详情入口。"""

    response_serializer_class = NodeEventDetailResponseSerializer

    @extend_schema(responses=NodeEventDetailResponseSerializer)
    def get(self, request, event_id):
        """获取单个节点事件的详情。"""
        return node_event.get_event_info(request, event_id=event_id)


class TerminalRecordNodesAPIView(SerializerAPIView):
    """终端记录节点列表入口。"""

    response_serializer_class = TerminalTreeResponseSerializer

    @extend_schema(responses=TerminalTreeResponseSerializer)
    def get(self, request):
        """加载终端记录可用的节点列表。"""
        return terminal_record.load_node_list(request)


class TerminalRecordUsersAPIView(SerializerAPIView):
    """终端记录用户列表入口。"""

    query_serializer_classes = {"get": TerminalNodeQuerySerializer}
    response_serializer_class = TerminalTreeResponseSerializer

    @extend_schema(parameters=[TerminalNodeQuerySerializer], responses=TerminalTreeResponseSerializer)
    def get(self, request):
        """加载终端用户列表。"""
        return terminal_record.load_terminal_user_list(request)


class TerminalRecordSessionsAPIView(SerializerAPIView):
    """终端记录会话列表入口。"""

    query_serializer_classes = {"get": TerminalSessionQuerySerializer}
    response_serializer_class = TerminalTreeResponseSerializer

    @extend_schema(parameters=[TerminalSessionQuerySerializer], responses=TerminalTreeResponseSerializer)
    def get(self, request):
        """加载终端会话列表。"""
        return terminal_record.load_terminal_session_list(request)


class TerminalRecordDownloadAPIView(SerializerAPIView):
    """终端会话记录下载入口。"""

    query_serializer_classes = {"get": TerminalRecordQuerySerializer}

    @extend_schema(parameters=[TerminalRecordQuerySerializer], responses=OpenApiTypes.BINARY)
    def get(self, request):
        """下载终端会话记录文件。"""
        return terminal_record.load_terminal_session_record(request)


# 单会话维度的终端回放与 AI 审计端点

class TerminalSessionCastAPIView(SerializerAPIView):
    """获取指定终端会话的回放投屏数据（``GET /terminal-records/<session_uuid>/cast``）。"""

    response_serializer_class = NodeMessageResponseSerializer

    def get(self, request, session_uuid):
        """获取会话回放投屏数据。"""
        return terminal_record.get_session_cast(request, session_uuid)


class TerminalSessionCommandsAPIView(SerializerAPIView):
    """获取指定终端会话的命令列表（``GET /terminal-records/<session_uuid>/commands``）。"""

    response_serializer_class = NodeMessageResponseSerializer

    def get(self, request, session_uuid):
        """获取会话的命令列表。"""
        return terminal_record.get_session_commands(request, session_uuid)


class TerminalSessionAnalysisAPIView(SerializerAPIView):
    """获取指定终端会话的 AI 分析结果（``GET /terminal-records/<session_uuid>/analysis``）。"""

    response_serializer_class = NodeMessageResponseSerializer

    def get(self, request, session_uuid):
        """获取会话的 AI 分析结果。"""
        return terminal_record.get_session_analysis(request, session_uuid)


class TerminalSessionAnalyzeAPIView(SerializerAPIView):
    """触发指定终端会话的 AI 分析（``POST /terminal-records/<session_uuid>/analyze``）。"""

    response_serializer_class = NodeMessageResponseSerializer

    def post(self, request, session_uuid):
        """触发会话的 AI 分析任务。"""
        return terminal_record.trigger_session_analyze(request, session_uuid)


class TerminalSessionAskAPIView(SerializerAPIView):
    """向指定终端会话的 AI 提问（``POST /terminal-records/<session_uuid>/ask``）。"""

    response_serializer_class = NodeMessageResponseSerializer

    def post(self, request, session_uuid):
        """就会话内容向 AI 提问。"""
        return terminal_record.ask_session_question(request, session_uuid)


class RemoteDesktopVerifyAPIView(SerializerAPIView):
    """远程桌面会话校验入口（网关认证，放行任意已认证会话请求）。"""

    authentication_classes = [RemoteDesktopGatewayAuthentication]
    permission_classes = [AllowAny]
    request_serializer_classes = {"post": RemoteDesktopVerifySerializer}
    response_serializer_classes = {"post": RemoteDesktopSessionResponseSerializer}

    @extend_schema(request=RemoteDesktopVerifySerializer, responses=RemoteDesktopSessionResponseSerializer)
    def post(self, request):
        """校验远程桌面会话凭据。"""
        return remote_desktop.verify_session(request)


class NodeDetailAPIView(SerializerAPIView):
    """节点详情、编辑与删除入口。"""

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
        """获取节点详情。"""
        return node_manager.get_node_info(request, node_uuid=node_uuid)

    @extend_schema(request=NodeUpdateSerializer, responses=NodeMessageResponseSerializer)
    def put(self, request, node_uuid):
        """编辑节点信息。"""
        return node_manager.edit_node(request, node_uuid=node_uuid)

    @extend_schema(request=NodeDeleteRequestSerializer, responses=NodeMessageResponseSerializer)
    def delete(self, request, node_uuid):
        """删除节点。"""
        return node_manager.del_node(request, node_uuid=node_uuid)


class NodeDeletePreflightAPIView(SerializerAPIView):
    """节点删除预检入口。"""

    response_serializer_class = NodeMessageResponseSerializer

    def get(self, request, node_uuid):
        """执行节点删除前的预检。"""
        return node_manager.delete_preflight(request, node_uuid=node_uuid)


class NodeBatchDeleteAPIView(SerializerAPIView):
    """节点批量删除入口。"""

    request_serializer_classes = {"post": NodeBatchDeleteRequestSerializer}
    response_serializer_classes = {"post": NodeMessageResponseSerializer}

    def post(self, request):
        """批量删除节点。"""
        return node_manager.batch_delete_nodes(request)


class NodeAgentReleasesAPIView(SerializerAPIView):
    """节点 Agent 版本列表入口。"""

    def get(self, request):
        """列出可用的 Agent 版本。"""
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.list_releases(request)


class NodeSmartAgentUpgradeAPIView(SerializerAPIView):
    """单节点 Agent 智能升级入口。"""

    request_serializer_classes = {"post": NodeSmartAgentUpgradeRequestSerializer}

    def post(self, request, node_uuid):
        """对指定节点执行 Agent 智能升级。"""
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.smart_upgrade(request, node_uuid=node_uuid)


class NodeBatchAgentUpgradeAPIView(SerializerAPIView):
    """节点 Agent 批量升级入口。"""

    request_serializer_classes = {"post": NodeBatchAgentUpgradeRequestSerializer}

    def post(self, request):
        """批量升级节点 Agent。"""
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.batch_upgrade(request)


class NodeResetTokenAPIView(SerializerAPIView):
    """节点凭证重置入口。"""

    request_serializer_classes = {"post": NodeCodeSerializer}
    response_serializer_classes = {"post": NodeResetTokenResponseSerializer}

    @extend_schema(request=NodeCodeSerializer, responses=NodeResetTokenResponseSerializer)
    def post(self, request, node_uuid):
        """重置指定节点的 token。"""
        return node_manager.reset_node_token(request, node_uuid=node_uuid)


class NodeSystemOperationAPIView(SerializerAPIView):
    """系统操作提交入口。"""

    request_serializer_classes = {"post": NodeSystemOperationRequestSerializer}
    response_serializer_classes = {"post": NodeSystemOperationResponseSerializer}

    @extend_schema(request=NodeSystemOperationRequestSerializer, responses=NodeSystemOperationResponseSerializer)
    def post(self, request, node_uuid):
        """提交节点系统操作（如重启、关机等）。"""
        return system_operations.submit_system_operation(request, node_uuid=node_uuid)


class NodeAgentUpgradeOperationsAPIView(SerializerAPIView):
    """Agent 升级操作入口。"""

    request_serializer_classes = {"post": NodeAgentUpgradeRequestSerializer}

    def get(self, request, node_uuid):
        """获取 Agent 升级操作信息。"""
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.operations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """提交 Agent 升级操作。"""
        from src.apps.node_manager.api import agent_upgrade
        return agent_upgrade.operations(request, node_uuid=node_uuid)


class NodeMaintenanceProfileAPIView(SerializerAPIView):
    """节点维护档案入口。"""

    def get(self, request, node_uuid):
        """获取节点维护档案。"""
        return system_maintenance.profile(request, node_uuid=node_uuid)


class NodeMaintenancePreflightAPIView(SerializerAPIView):
    """维护预检入口。"""

    request_serializer_classes = {"post": NodeMaintenanceRequestSerializer}

    def post(self, request, node_uuid):
        """执行节点维护预检。"""
        return system_maintenance.preflight(request, node_uuid=node_uuid)


class NodeMaintenanceOperationsAPIView(SerializerAPIView):
    """维护操作入口。"""

    request_serializer_classes = {"post": NodeMaintenanceRequestSerializer}

    def get(self, request, node_uuid):
        """获取维护操作信息。"""
        return system_maintenance.operations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """提交维护操作。"""
        return system_maintenance.operations(request, node_uuid=node_uuid)


class NodeMaintenanceOperationDetailAPIView(SerializerAPIView):
    """维护操作详情入口。"""

    def get(self, request, node_uuid, operation_id):
        """获取单个维护操作的详情。"""
        return system_maintenance.operation_detail(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeMaintenanceConfirmAPIView(SerializerAPIView):
    """维护操作确认入口。"""

    request_serializer_classes = {"post": NodeMaintenanceConfirmSerializer}

    def post(self, request, node_uuid, operation_id):
        """确认执行维护操作。"""
        return system_maintenance.confirm(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeMaintenanceCancelAPIView(SerializerAPIView):
    """维护操作取消入口。"""

    request_serializer_classes = {"post": NodeMaintenanceCancelSerializer}

    def post(self, request, node_uuid, operation_id):
        """取消维护操作。"""
        return system_maintenance.cancel(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeMaintenanceModeAPIView(SerializerAPIView):
    """维护模式入口。"""

    request_serializer_classes = {"post": NodeMaintenanceModeRequestSerializer}

    def get(self, request, node_uuid):
        """获取当前维护模式状态。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.current(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """使节点进入维护模式。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.enter(request, node_uuid=node_uuid)


class NodeMaintenanceModeExitAPIView(SerializerAPIView):
    """维护模式退出口。"""

    def post(self, request, node_uuid, window_id):
        """退出指定维护窗口。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.exit_mode(request, node_uuid=node_uuid, window_id=window_id)


class NodeMaintenanceModeExtendAPIView(SerializerAPIView):
    """维护模式延期入口。"""

    request_serializer_classes = {"post": NodeMaintenanceModeExtendRequestSerializer}

    def post(self, request, node_uuid, window_id):
        """延长维护窗口有效期。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.extend(request, node_uuid=node_uuid, window_id=window_id)


class NodeMaintenanceProtectionRulesAPIView(SerializerAPIView):
    """维护保护规则列表与创建入口。"""

    request_serializer_classes = {"post": MaintenanceProtectionRuleSerializer}

    def get(self, request, node_uuid):
        """列出节点的维护保护规则。"""
        from src.apps.node_manager.api import maintenance_protection_rules
        return maintenance_protection_rules.list_rules(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """创建节点的维护保护规则。"""
        from src.apps.node_manager.api import maintenance_protection_rules
        return maintenance_protection_rules.create_rule(request, node_uuid=node_uuid)


class NodeMaintenanceProtectionRuleDetailAPIView(SerializerAPIView):
    """维护保护规则详情入口。"""

    request_serializer_classes = {"put": MaintenanceProtectionRuleSerializer, "delete": MaintenanceProtectionRuleDeleteSerializer}

    def put(self, request, node_uuid, rule_id):
        """更新维护保护规则。"""
        from src.apps.node_manager.api import maintenance_protection_rules
        return maintenance_protection_rules.update_rule(request, node_uuid=node_uuid, rule_id=rule_id)

    def delete(self, request, node_uuid, rule_id):
        """删除维护保护规则。"""
        from src.apps.node_manager.api import maintenance_protection_rules
        return maintenance_protection_rules.delete_rule(request, node_uuid=node_uuid, rule_id=rule_id)


class NodeMaintenanceDockerPreviewAPIView(SerializerAPIView):
    """Docker 清理预览入口。"""

    request_serializer_classes = {"post": NodeMaintenancePreviewRequestSerializer}

    def post(self, request, node_uuid):
        """创建 Docker 清理预览。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.docker_preview(request, node_uuid=node_uuid)


class NodeMaintenanceDockerPreviewDetailAPIView(SerializerAPIView):
    """Docker 清理预览详情入口。"""

    def get(self, request, node_uuid, preview_id):
        """获取 Docker 清理预览的详情。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.docker_preview_detail(request, node_uuid=node_uuid, preview_id=preview_id)


class NodeMaintenanceDockerPreviewExecuteAPIView(SerializerAPIView):
    """Docker 清理预览执行入口。"""

    request_serializer_classes = {"post": NodeMaintenancePreviewExecuteSerializer}

    def post(self, request, node_uuid, preview_id):
        """执行已确认的 Docker 清理预览。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.docker_preview_execute(request, node_uuid=node_uuid, preview_id=preview_id)


class NodeMaintenancePackageCachePreviewAPIView(SerializerAPIView):
    """包缓存清理预览入口。"""

    request_serializer_classes = {"post": NodeMaintenancePreviewRequestSerializer}

    def post(self, request, node_uuid):
        """创建包缓存清理预览。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.package_cache_preview(request, node_uuid=node_uuid)


class NodeMaintenancePackageCachePreviewDetailAPIView(SerializerAPIView):
    """包缓存清理预览详情入口。"""

    def get(self, request, node_uuid, preview_id):
        """获取包缓存清理预览的详情。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.package_cache_preview_detail(request, node_uuid=node_uuid, preview_id=preview_id)


class NodeMaintenancePackageCachePreviewExecuteAPIView(SerializerAPIView):
    """包缓存清理预览执行入口。"""

    request_serializer_classes = {"post": NodeMaintenancePreviewExecuteSerializer}

    def post(self, request, node_uuid, preview_id):
        """执行已确认的包缓存清理预览。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.package_cache_preview_execute(request, node_uuid=node_uuid, preview_id=preview_id)


class NodeMaintenancePreviewCancelAPIView(SerializerAPIView):
    """维护预览取消入口。"""

    request_serializer_classes = {"post": NodeMaintenancePreviewCancelSerializer}

    def post(self, request, node_uuid, kind, preview_id):
        """取消指定类型的维护预览。"""
        from src.apps.node_manager.api import maintenance_mode
        return maintenance_mode.cancel_preview(request, node_uuid=node_uuid, kind=kind, preview_id=str(preview_id))


class NodeNetworkDiagnosticsAPIView(SerializerAPIView):
    """网络诊断入口。"""

    request_serializer_classes = {"post": NetworkDiagnosticRequestSerializer}
    response_serializer_classes = {"post": NetworkDiagnosticRunResponseSerializer}

    def get(self, request, node_uuid):
        """列出节点的网络诊断运行记录。"""
        from src.apps.node_manager.api import network_diagnostics
        return network_diagnostics.list_runs(request, node_uuid=node_uuid)

    @extend_schema(request=NetworkDiagnosticRequestSerializer, responses=NetworkDiagnosticRunResponseSerializer)
    def post(self, request, node_uuid):
        """创建网络诊断任务。"""
        from src.apps.node_manager.api import network_diagnostics
        return network_diagnostics.create(request, node_uuid=node_uuid)


class NodeNetworkDiagnosticDetailAPIView(SerializerAPIView):
    """网络诊断详情入口。"""

    response_serializer_classes = {"get": NetworkDiagnosticRunResponseSerializer}

    @extend_schema(responses=NetworkDiagnosticRunResponseSerializer)
    def get(self, request, node_uuid, run_id):
        """获取单次网络诊断的详情。"""
        from src.apps.node_manager.api import network_diagnostics
        return network_diagnostics.detail(request, node_uuid=node_uuid, run_id=run_id)


class NodeDiagnosticJobsAPIView(SerializerAPIView):
    """诊断任务入口。"""

    request_serializer_classes = {"post": NodeDiagnosticRequestSerializer}

    def get(self, request, node_uuid):
        """列出节点的诊断任务。"""
        from src.apps.node_manager.api import diagnostics
        return diagnostics.list_jobs(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """创建诊断任务。"""
        from src.apps.node_manager.api import diagnostics
        return diagnostics.create(request, node_uuid=node_uuid)


class NodeDiagnosticJobDetailAPIView(SerializerAPIView):
    """诊断任务详情入口。"""

    def get(self, request, node_uuid, job_id):
        """获取单个诊断任务的详情。"""
        from src.apps.node_manager.api import diagnostics
        return diagnostics.detail(request, node_uuid=node_uuid, job_id=job_id)


class NodeDiagnosticDownloadAPIView(SerializerAPIView):
    """诊断结果下载入口。"""

    def get(self, request, node_uuid, job_id):
        """下载诊断任务的结果文件。"""
        from src.apps.node_manager.api import diagnostics
        return diagnostics.download(request, node_uuid=node_uuid, job_id=job_id)


class NodeSystemLogQueriesAPIView(SerializerAPIView):
    """系统日志查询入口。"""

    request_serializer_classes = {"post": NodeSystemLogQuerySerializer}
    def post(self, request, node_uuid):
        """创建系统日志查询任务。"""
        from src.apps.node_manager.api import system_logs
        return system_logs.create(request, node_uuid=node_uuid)


class NodeSystemLogQueryDetailAPIView(SerializerAPIView):
    """系统日志查询详情入口。"""

    def get(self, request, node_uuid, export_id):
        """获取系统日志查询任务的详情。"""
        from src.apps.node_manager.api import system_logs
        return system_logs.detail(request, node_uuid=node_uuid, export_id=export_id)


class NodeSystemLogDownloadAPIView(SerializerAPIView):
    """系统日志下载入口。"""

    def get(self, request, node_uuid, export_id):
        """下载系统日志查询结果文件。"""
        from src.apps.node_manager.api import system_logs
        return system_logs.download(request, node_uuid=node_uuid, export_id=export_id)


class NodeSystemLogFollowAPIView(SerializerAPIView):
    """系统日志跟踪入口。"""

    request_serializer_classes = {"post": NodeSystemLogFollowSerializer}

    def post(self, request, node_uuid):
        """开始跟踪节点系统日志。"""
        from src.apps.node_manager.api import system_logs
        return system_logs.start_follow(request, node_uuid=node_uuid)


class NodeSystemLogFollowDetailAPIView(SerializerAPIView):
    """系统日志跟踪详情入口。"""

    def get(self, request, node_uuid, follow_id):
        """获取系统日志跟踪任务的详情。"""
        from src.apps.node_manager.api import system_logs
        return system_logs.follow_detail(request, node_uuid=node_uuid, follow_id=str(follow_id))


class NodeSystemLogFollowStopAPIView(SerializerAPIView):
    """系统日志跟踪停止入口。"""

    def post(self, request, node_uuid, follow_id):
        """停止系统日志跟踪任务。"""
        from src.apps.node_manager.api import system_logs
        return system_logs.stop_follow(request, node_uuid=node_uuid, follow_id=str(follow_id))

class NodeInventoryAPIView(SerializerAPIView):
    """节点清单入口。"""

    request_serializer_classes = {"post": NodeInventoryCollectSerializer}
    def get(self, request, node_uuid):
        """获取节点当前清单。"""
        from src.apps.node_manager.api import inventory
        return inventory.current(request, node_uuid=node_uuid)
    def post(self, request, node_uuid):
        """采集节点清单。"""
        from src.apps.node_manager.api import inventory
        return inventory.collect(request, node_uuid=node_uuid)


class NodeInventoryHistoryAPIView(SerializerAPIView):
    """节点清单历史入口。"""

    def get(self, request, node_uuid):
        """获取节点清单历史快照列表。"""
        from src.apps.node_manager.api import inventory
        return inventory.history(request, node_uuid=node_uuid)


class NodeInventoryHistoryDetailAPIView(SerializerAPIView):
    """节点清单历史详情入口。"""

    def get(self, request, node_uuid, snapshot_id):
        """获取清单历史快照的详情。"""
        from src.apps.node_manager.api import inventory
        return inventory.history_detail(request, node_uuid=node_uuid, snapshot_id=str(snapshot_id))


class NodeGpuHealthAPIView(SerializerAPIView):
    """GPU 健康入口。"""

    request_serializer_classes = {"post": NodeGpuHealthCollectSerializer}

    def get(self, request, node_uuid):
        """获取节点当前 GPU 健康状态。"""
        from src.apps.node_manager.api import gpu_health
        return gpu_health.current(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """采集节点 GPU 健康数据。"""
        from src.apps.node_manager.api import gpu_health
        return gpu_health.collect(request, node_uuid=node_uuid)


class NodeGpuHealthHistoryAPIView(SerializerAPIView):
    """GPU 健康历史入口。"""

    def get(self, request, node_uuid):
        """获取节点 GPU 健康历史。"""
        from src.apps.node_manager.api import gpu_health
        return gpu_health.history(request, node_uuid=node_uuid)


class NodePackageInventoryAPIView(SerializerAPIView):
    """软件包清单入口。"""

    request_serializer_classes = {"post": NodeInventoryCollectSerializer}

    def get(self, request, node_uuid):
        """获取节点当前软件包清单。"""
        from src.apps.node_manager.api import inventory
        return inventory.current_packages(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """采集节点软件包清单。"""
        from src.apps.node_manager.api import inventory
        return inventory.collect_packages(request, node_uuid=node_uuid)


class NodePackageInventoryHistoryAPIView(SerializerAPIView):
    """软件包清单历史入口。"""

    def get(self, request, node_uuid):
        """获取节点软件包清单历史。"""
        from src.apps.node_manager.api import inventory
        return inventory.package_history(request, node_uuid=node_uuid)


class NodePackageInventoryHistoryDetailAPIView(SerializerAPIView):
    """软件包清单历史详情入口。"""

    def get(self, request, node_uuid, snapshot_id):
        """获取软件包清单历史快照的详情。"""
        from src.apps.node_manager.api import inventory
        return inventory.package_history_detail(request, node_uuid=node_uuid, snapshot_id=str(snapshot_id))


class NodeSbomArtifactsAPIView(SerializerAPIView):
    """SBOM 制品入口。"""

    request_serializer_classes = {"post": NodeSbomCreateSerializer}

    def get(self, request, node_uuid):
        """列出节点当前的 SBOM 制品。"""
        from src.apps.node_manager.api import sbom
        return sbom.list_current(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """创建 SBOM 制品。"""
        from src.apps.node_manager.api import sbom
        return sbom.create(request, node_uuid=node_uuid)


class NodeSbomArtifactDownloadAPIView(SerializerAPIView):
    """SBOM 制品下载入口。"""

    def get(self, request, node_uuid, artifact_id):
        """下载指定的 SBOM 制品。"""
        from src.apps.node_manager.api import sbom
        return sbom.download(request, node_uuid=node_uuid, artifact_id=str(artifact_id))


class PatchBaselineAPIView(SerializerAPIView):
    """补丁基线入口。"""

    request_serializer_classes = {"post": PatchBaselineCreateSerializer}

    def get(self, request):
        """列出补丁基线。"""
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.baselines(request)

    def post(self, request):
        """创建补丁基线。"""
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.baselines(request)


class PatchPostureAPIView(SerializerAPIView):
    """补丁态势入口。"""

    def get(self, request):
        """获取补丁合规态势汇总。"""
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.posture(request)


class NodePatchAssessmentAPIView(SerializerAPIView):
    """节点补丁评估入口。"""

    request_serializer_classes = {"post": NodePatchAssessmentRequestSerializer}

    def get(self, request, node_uuid):
        """获取节点的补丁评估记录。"""
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.assessments(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """提交节点的补丁评估。"""
        from src.apps.node_manager.api import patch_assessment
        return patch_assessment.assessments(request, node_uuid=node_uuid)


class VulnerabilitySourcesAPIView(SerializerAPIView):
    """漏洞源入口。"""

    request_serializer_classes = {"post": VulnerabilitySourceSerializer}

    def get(self, request):
        """列出漏洞数据源。"""
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.sources(request)

    def post(self, request):
        """创建漏洞数据源。"""
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.sources(request)


class VulnerabilitySourceDetailAPIView(SerializerAPIView):
    """漏洞源详情入口。"""

    request_serializer_classes = {"put": VulnerabilitySourceSerializer}

    def put(self, request, source_id):
        """更新漏洞数据源。"""
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.source_detail(request, source_id=str(source_id))


class NodeVulnerabilityScansAPIView(SerializerAPIView):
    """漏洞扫描入口。"""

    request_serializer_classes = {"post": VulnerabilityScanRequestSerializer}

    def get(self, request, node_uuid):
        """列出节点的漏洞扫描记录。"""
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.scans(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """创建漏洞扫描任务。"""
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.scans(request, node_uuid=node_uuid)


class NodeVulnerabilityScanDetailAPIView(SerializerAPIView):
    """漏洞扫描详情入口。"""

    def get(self, request, node_uuid, scan_id):
        """获取单次漏洞扫描的详情。"""
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.scan_detail(request, node_uuid=node_uuid, scan_id=str(scan_id))


class NodeVulnerabilityFindingsAPIView(SerializerAPIView):
    """漏洞发现入口。"""

    query_serializer_classes = {"get": VulnerabilityFindingQuerySerializer}

    def get(self, request, node_uuid):
        """列出节点的漏洞发现结果。"""
        from src.apps.node_manager.api import vulnerabilities
        return vulnerabilities.findings(request, node_uuid=node_uuid)


class NodeSystemOperationDetailAPIView(SerializerAPIView):
    """系统操作详情入口。"""

    response_serializer_classes = {"get": NodeSystemOperationResponseSerializer}

    @extend_schema(responses=NodeSystemOperationResponseSerializer)
    def get(self, request, node_uuid, operation_id):
        """获取单个系统操作的详情。"""
        return system_operations.get_system_operation(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeSystemOperationSummaryAPIView(SerializerAPIView):
    """系统操作汇总入口。"""

    response_serializer_classes = {"get": NodeSystemOperationSummaryResponseSerializer}

    @extend_schema(responses=NodeSystemOperationSummaryResponseSerializer)
    def get(self, request, node_uuid):
        """获取节点系统操作的汇总信息。"""
        return system_operations.get_system_operation_summary(request, node_uuid=node_uuid)


class NodeStorageInventoryAPIView(SerializerAPIView):
    """存储清单入口。"""

    def get(self, request, node_uuid):
        """获取节点存储清单。"""
        return storage.inventory(request, node_uuid=node_uuid)


class NodeStorageCollectAPIView(SerializerAPIView):
    """存储清单采集入口。"""

    request_serializer_classes = {"post": NodeStorageCollectRequestSerializer}

    def post(self, request, node_uuid):
        """采集节点存储清单。"""
        return storage.collect_inventory(request, node_uuid=node_uuid)


class NodeStorageHealthAPIView(SerializerAPIView):
    """存储健康入口。"""

    def get(self, request, node_uuid):
        """获取节点存储健康状态。"""
        return storage.health(request, node_uuid=node_uuid)


class NodeStorageOverviewAPIView(SerializerAPIView):
    """存储总览入口。"""

    def get(self, request):
        """获取全局存储总览。"""
        return storage.overview(request)


class NodeStorageOperationsAPIView(SerializerAPIView):
    """存储操作入口。"""

    request_serializer_classes = {"post": NodeStorageOperationRequestSerializer}

    def get(self, request, node_uuid):
        """获取节点存储操作信息。"""
        return storage.operations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """提交存储操作。"""
        return storage.operations(request, node_uuid=node_uuid)


class NodeStorageOperationDetailAPIView(SerializerAPIView):
    """存储操作详情入口。"""

    def get(self, request, node_uuid, operation_id):
        """获取单个存储操作的详情。"""
        return storage.operation_detail(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeSystemUsersAPIView(SerializerAPIView):
    """节点系统用户查询入口（POST 提交筛选，返回操作句柄）。"""

    request_serializer_classes = {"post": NodeSystemUserQuerySerializer}

    def post(self, request, node_uuid):
        """按筛选条件查询节点系统用户。"""
        return system_users.list_users(request, node_uuid=node_uuid)


class NodeSystemUserOperationsAPIView(SerializerAPIView):
    """受管用户的创建 / 修改 / 删除 / 批量清理入口。"""

    request_serializer_classes = {
        "post": NodeSystemUserCreateSerializer,
        "patch": NodeSystemUserUpdateSerializer,
        "delete": NodeSystemUserDeleteSerializer,
    }

    def post(self, request, node_uuid):
        """创建受管系统用户。"""
        return system_users.create_user(request)

    def patch(self, request, node_uuid):
        """修改受管系统用户。"""
        return system_users.update_user(request)

    def delete(self, request, node_uuid):
        """删除受管系统用户。"""
        return system_users.delete_user(request)


class NodeSystemUserCleanupAPIView(SerializerAPIView):
    """批量清理受管用户。"""

    request_serializer_classes = {"post": NodeSystemUserCleanupSerializer}

    def post(self, request, node_uuid):
        """批量清理受管系统用户。"""
        return system_users.cleanup_users(request)


class NodeSystemUserOperationListAPIView(SerializerAPIView):
    """列出该节点最近的系统用户操作。"""

    def get(self, request, node_uuid):
        """列出该节点最近的系统用户操作。"""
        return system_users.list_operations(request, node_uuid=node_uuid)


class NodeSystemUserOperationDetailAPIView(SerializerAPIView):
    """读取单个操作的状态与结果。"""

    def get(self, request, node_uuid, operation_id):
        """读取单个系统用户操作的状态与结果。"""
        return system_users.get_operation(
            request, node_uuid=node_uuid, operation_id=operation_id,
        )


class NodeStorageOperationCancelAPIView(SerializerAPIView):
    """存储操作取消入口。"""

    def post(self, request, node_uuid, operation_id):
        """取消进行中的存储操作。"""
        return storage.cancel_operation(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeStorageConfigAPIView(SerializerAPIView):
    """存储配置入口。"""

    request_serializer_classes = {"post": NodeStorageConfigRequestSerializer, "put": NodeStorageConfigRequestSerializer}

    def get(self, request, node_uuid):
        """获取节点存储配置。"""
        return storage.storage_config(request, node_uuid=node_uuid)

    def put(self, request, node_uuid):
        """更新节点存储配置。"""
        return storage.storage_config(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """保存节点存储配置。"""
        return storage.storage_config(request, node_uuid=node_uuid)


class NodeStorageCredentialAPIView(SerializerAPIView):
    """存储凭据入口。"""

    request_serializer_classes = {"post": NodeStorageCredentialRequestSerializer}

    def post(self, request, node_uuid):
        """获取节点存储访问凭据。"""
        return storage.credentials(request, node_uuid=node_uuid)


class NodeStorageReservationsAPIView(SerializerAPIView):
    """存储预留入口。"""

    request_serializer_classes = {"post": NodeStorageReservationRequestSerializer}

    def get(self, request, node_uuid):
        """列出节点的存储预留。"""
        return storage.reservations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """创建存储预留。"""
        return storage.reservations(request, node_uuid=node_uuid)


class NodeStorageReservationReleaseAPIView(SerializerAPIView):
    """存储预留释放入口。"""

    def delete(self, request, node_uuid, reservation_id):
        """释放指定的存储预留。"""
        return storage.release_reservation(request, node_uuid=node_uuid, reservation_id=reservation_id)


class NodeSystemManagementCapabilitiesAPIView(SerializerAPIView):
    """系统管理能力入口。"""

    def get(self, request, node_uuid):
        """获取节点系统管理能力清单。"""
        return system_management.capabilities(request, node_uuid=node_uuid)


class NodeSystemManagementRefreshAPIView(SerializerAPIView):
    """系统管理能力刷新入口。"""

    def post(self, request, node_uuid):
        """刷新节点系统管理能力。"""
        return system_management.refresh(request, node_uuid=node_uuid)


class NodeSystemManagementOperationsAPIView(SerializerAPIView):
    """系统管理操作入口。"""

    request_serializer_classes = {"post": NodeSystemManagementRequestSerializer}

    def get(self, request, node_uuid):
        """获取系统管理操作信息。"""
        return system_management.operations(request, node_uuid=node_uuid)

    def post(self, request, node_uuid):
        """提交系统管理操作。"""
        return system_management.operations(request, node_uuid=node_uuid)


class NodeSystemManagementOperationDetailAPIView(SerializerAPIView):
    """系统管理操作详情入口。"""

    def get(self, request, node_uuid, operation_id):
        """获取单个系统管理操作的详情。"""
        return system_management.operation_detail(request, node_uuid=node_uuid, operation_id=operation_id)


class NodeSystemManagementRollbackConfirmAPIView(SerializerAPIView):
    """系统管理回滚确认入口。"""

    request_serializer_classes = {"post": NodeSystemManagementConfirmSerializer}

    def post(self, request, node_uuid, operation_id):
        """确认执行系统管理回滚。"""
        return system_management.confirm_rollback(request, node_uuid=node_uuid, operation_id=operation_id)


class RemoteDesktopSessionAPIView(SerializerAPIView):
    """远程桌面会话创建入口。"""

    request_serializer_classes = {"post": RemoteDesktopSessionSerializer}
    response_serializer_classes = {"post": RemoteDesktopSessionResponseSerializer}

    @extend_schema(request=RemoteDesktopSessionSerializer, responses=RemoteDesktopSessionResponseSerializer)
    def post(self, request, node_uuid):
        """创建远程桌面会话。"""
        return remote_desktop.create_session(request, node_uuid=node_uuid)


class RemoteDesktopConnectAPIView(SerializerAPIView):
    """远程桌面连接票据入口。"""

    request_serializer_classes = {"post": RemoteDesktopConnectSerializer}
    response_serializer_classes = {"post": RemoteDesktopConnectResponseSerializer}

    @extend_schema(request=RemoteDesktopConnectSerializer, responses=RemoteDesktopConnectResponseSerializer)
    def post(self, request, node_uuid, session_id):
        """创建远程桌面连接票据。"""
        return remote_desktop.create_connect_ticket(request, node_uuid=node_uuid, session_id=session_id)


class RemoteDesktopCloseAPIView(SerializerAPIView):
    """远程桌面会话关闭入口。"""

    response_serializer_class = NodeMessageResponseSerializer

    @extend_schema(request=None, responses=NodeMessageResponseSerializer)
    def post(self, request, node_uuid, session_id):
        """关闭远程桌面会话。"""
        return remote_desktop.close_session(request, node_uuid=node_uuid, session_id=session_id)


class NodeDockerActionAPIView(SerializerAPIView):
    """节点 Docker 资源操作入口。"""

    query_serializer_classes = {"get": DockerActionQuerySerializer}
    request_serializer_classes = {
        "post": DockerActionSerializer,
        "put": DockerActionSerializer,
        "delete": DockerActionSerializer,
    }
    response_serializer_class = DockerActionResponseSerializer

    @extend_schema(parameters=[DockerActionQuerySerializer], responses=DockerActionResponseSerializer)
    def get(self, request, node_uuid, resource, operation):
        """查询 Docker 资源状态。"""
        return docker_manager.docker_action(request, node_uuid=node_uuid, resource=resource, operation=operation)

    @extend_schema(request=DockerActionSerializer, responses=DockerActionResponseSerializer)
    def post(self, request, node_uuid, resource, operation):
        """对 Docker 资源执行创建/启动类操作。"""
        return docker_manager.docker_action(request, node_uuid=node_uuid, resource=resource, operation=operation)

    @extend_schema(request=DockerActionSerializer, responses=DockerActionResponseSerializer)
    def put(self, request, node_uuid, resource, operation):
        """对 Docker 资源执行更新类操作。"""
        return docker_manager.docker_action(request, node_uuid=node_uuid, resource=resource, operation=operation)

    @extend_schema(request=DockerActionSerializer, responses=DockerActionResponseSerializer)
    def delete(self, request, node_uuid, resource, operation):
        """对 Docker 资源执行删除/停止类操作。"""
        return docker_manager.docker_action(request, node_uuid=node_uuid, resource=resource, operation=operation)


class NodeDisksAPIView(SerializerAPIView):
    """节点磁盘分区入口。"""

    response_serializer_class = DiskPartitionResponseSerializer

    @extend_schema(responses=DiskPartitionResponseSerializer)
    def get(self, request, node_uuid):
        """获取节点磁盘分区列表。"""
        return node_info.get_disk_partition_list(request, node_uuid=node_uuid)


class NodeAlarmAPIView(SerializerAPIView):
    """节点告警设置入口。"""

    request_serializer_classes = {"put": NodeAlarmSettingSerializer}
    response_serializer_classes = {
        "get": NodeAlarmResponseSerializer,
        "put": NodeMessageResponseSerializer,
    }

    @extend_schema(responses=NodeAlarmResponseSerializer)
    def get(self, request, node_uuid):
        """获取节点告警设置。"""
        return node_info.get_alarm_setting(request, node_uuid=node_uuid)

    @extend_schema(request=NodeAlarmSettingSerializer, responses=NodeMessageResponseSerializer)
    def put(self, request, node_uuid):
        """保存节点告警设置。"""
        return node_info.save_alarm_setting(request, node_uuid=node_uuid)


class NodeEventsAPIView(SerializerAPIView):
    """节点事件列表入口。"""

    query_serializer_classes = {"get": NodeEventsQuerySerializer}
    response_serializer_class = NodeEventsResponseSerializer

    @extend_schema(parameters=[NodeEventsQuerySerializer], responses=NodeEventsResponseSerializer)
    def get(self, request, node_uuid):
        """获取节点事件列表。"""
        return node_event.get_node_events(request, node_uuid=node_uuid)


class NodeFileUploadPresignAPIView(SerializerAPIView):
    """文件上传预签名入口。"""

    request_serializer_classes = {"post": NodeFileUploadSerializer}
    response_serializer_classes = {"post": NodeFilePresignResponseSerializer}

    @extend_schema(request=NodeFileUploadSerializer, responses=NodeFilePresignResponseSerializer)
    def post(self, request, node_uuid):
        """为文件上传签发预签名 URL。"""
        return file_manager.presign_upload(request, node_uuid=node_uuid)


class NodeFileUploadCompleteAPIView(SerializerAPIView):
    """文件上传完成入口。"""

    request_serializer_classes = {"post": NodeFileUploadSerializer}
    response_serializer_classes = {"post": NodeFileCompleteResponseSerializer}

    @extend_schema(request=NodeFileUploadSerializer, responses=NodeFileCompleteResponseSerializer)
    def post(self, request, node_uuid):
        """确认文件上传完成并合并分块。"""
        return file_manager.complete_upload(request, node_uuid=node_uuid)


class NodeFileDownloadAPIView(SerializerAPIView):
    """节点文件下载入口。"""

    response_serializer_class = NodeFileDownloadResponseSerializer

    @extend_schema(responses=NodeFileDownloadResponseSerializer)
    def get(self, request, node_uuid, file_hash):
        """下载节点上的指定文件。"""
        return file_manager.node_download_file(request, node_uuid=node_uuid, file_hash=file_hash)


class NodeBootstrapTokenAPIView(SerializerAPIView):
    """节点引导令牌入口。"""

    request_serializer_classes = {"post": NodeBootstrapTokenCreateSerializer}

    @extend_schema(request=NodeBootstrapTokenCreateSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request, node_uuid):
        """创建节点双向 TLS 引导令牌。"""
        from src.apps.node_manager.api import pki
        return pki.create_bootstrap_token(request, node_uuid=node_uuid)


class NodeWsTicketAPIView(SerializerAPIView):
    """浏览器 WebSocket 票据入口。"""

    request_serializer_classes = {"post": NodeWsTicketCreateSerializer}

    @extend_schema(request=NodeWsTicketCreateSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request, node_uuid):
        """签发浏览器 WebSocket 连接票据。"""
        from src.apps.node_manager.api import ws_ticket
        return ws_ticket.issue_browser_ws_ticket(request, node_uuid=node_uuid)


class NodeOverviewAPIView(SerializerAPIView):
    """节点总览入口。"""

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request, node_uuid):
        """获取节点总览信息。"""
        return overview.get_node_overview(request, node_uuid=node_uuid)


class NodeFileActionAPIView(SerializerAPIView):
    """节点文件操作入口。"""

    request_serializer_classes = {"post": NodeFileActionSerializer}

    @extend_schema(request=NodeFileActionSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request, node_uuid, action):
        """执行指定的文件操作（如移动、复制、重命名等）。"""
        return file_actions.execute_file_action(request, node_uuid=node_uuid, action=action)


class NodeProcessListAPIView(SerializerAPIView):
    """节点进程列表入口。"""

    query_serializer_classes = {"get": NodeProcessListQuerySerializer}

    @extend_schema(parameters=[NodeProcessListQuerySerializer], responses=OpenApiTypes.OBJECT)
    def get(self, request, node_uuid):
        """列出节点进程。"""
        return process_manager.list_processes(request, node_uuid=node_uuid)


class NodeProcessKillAPIView(SerializerAPIView):
    """节点进程终止入口。"""

    request_serializer_classes = {"post": NodeProcessKillSerializer}

    @extend_schema(request=NodeProcessKillSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request, node_uuid):
        """终止节点上的指定进程。"""
        return process_manager.kill_process(request, node_uuid=node_uuid)


class NodePerformanceRecordsAPIView(SerializerAPIView):
    """节点性能记录入口。"""

    query_serializer_classes = {"get": NodePerformanceQuerySerializer}

    @extend_schema(parameters=[NodePerformanceQuerySerializer], responses=OpenApiTypes.OBJECT)
    def get(self, request, node_uuid):
        """获取节点性能遥测记录。"""
        return node_performance.get_performance_records(request, node_uuid=node_uuid)
