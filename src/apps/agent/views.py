"""Agent 的 DRF 视图类。

视图类只负责：入参校验（`SerializerAPIView` 的 serializer 钩子）、调用
`apps.agent.api.*` 里的业务函数、返回统一响应。业务分支不写在这里。

为什么用 `SerializerAPIView` 而不是纯 Django `View`：每个入参都要经过
类型化 validator，未知字段默认拒绝（项目硬规定）。用 DRF 就自动拿到了
`validated_data`，不必在每个 handler 里手写一遍字段校验。
"""
from __future__ import annotations

from drf_spectacular.utils import extend_schema
from src.util.drf_views import SerializerAPIView
from src.apps.auth.permissions import HasCapability,HasAnyCapability,IsUserToken

from src.apps.agent.api import artifacts as artifacts_api
from src.apps.agent.api import catalog as catalog_api
from src.apps.agent.api import extension_installs as installs_api
from src.apps.agent.api import providers as providers_api
from src.apps.agent.api import sessions as sessions_api
from src.apps.agent.api import model_grants as model_grants_api
from src.apps.agent.api import tools as tools_api
from src.apps.agent.api import usage as usage_api
from src.apps.agent.api import configuration as configuration_api
from src.apps.agent.api import session_lifecycle as session_lifecycle_api
from src.apps.agent.api import user_preferences as user_preferences_api
from src.apps.agent.services.session_lifecycle import SessionActionSerializer,ShareCreateSerializer,ShareReadSerializer,SessionListQuerySerializer
from src.apps.agent.services.configuration import ProfileCreateSerializer,ProfileUpdateSerializer,ConfigVersionSerializer,InstructionSerializer,ConfigQuerySerializer
from src.apps.agent.services.user_preferences import AgentPreferenceSerializer
from src.apps.agent.serializers import (
    AgentCatalogQuerySerializer,
    AgentWorkflowQuerySerializer,
    AgentSteerSerializer,
    AgentExtensionInstallSerializer,
    AgentExtensionInstallCancelSerializer,
    AgentToolCatalogQuerySerializer,
    AgentActivityDetailQuerySerializer,
    AgentActivityQuerySerializer,
    ModelGrantCreateSerializer,
    AgentArtifactCreateSerializer,
    AgentArtifactVersionSerializer,
    AgentAuditQuerySerializer,
    AgentAuditBodyQuerySerializer,
    AgentMcpCreateSerializer,
    McpDiscoveryQuery,
    McpDiscoveryRequest,
    AgentMcpUpdateSerializer,
    AgentMessageListResponseSerializer,
    AgentMessagesQuerySerializer,
    AgentModelListResponseSerializer,
    AgentOperationResponseSerializer,
    AgentProviderCreateSerializer,
    AgentProviderDeleteSerializer,
    AgentProviderTestConfigSerializer,
    AgentProviderUpdateSerializer,
    AgentSearchQuerySerializer,
    AgentSessionCreateSerializer,
    AgentSessionDeleteSerializer,
    AgentSessionListResponseSerializer,
    AgentSessionResponseSerializer,
    AgentSessionUpdateSerializer,
    AgentSkillCreateSerializer,
    AgentSkillUpdateSerializer,
    AgentToolActionSerializer,
    AgentUsageQuerySerializer,
)


class AgentSessionActionAPIView(SerializerAPIView):
    """带版本的会话菜单动作。"""
    permission_classes=[HasCapability("agent.use")]
    request_serializer_classes={"post":SessionActionSerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def post(self,request,session_id:int):
        """执行本人会话动作。"""
        return session_lifecycle_api.action(request,session_id)


class AgentSessionSharesAPIView(SerializerAPIView):
    """本人会话分享管理。"""
    permission_classes=[HasCapability("agent.use")]
    query_serializer_classes={"get":ConfigQuerySerializer}
    request_serializer_classes={"post":ShareCreateSerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def get(self,request,session_id:int):
        """读取本人分享列表。"""
        return session_lifecycle_api.shares(request,session_id)

    def post(self,request,session_id:int):
        """创建分享快照。"""
        return session_lifecycle_api.shares(request,session_id)


class AgentShareRevokeAPIView(SerializerAPIView):
    """撤销本人分享。"""
    permission_classes=[HasCapability("agent.use")]
    request_serializer_classes={"post":ConfigQuerySerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def post(self,request,share_id):
        """原子撤销分享凭证。"""
        return session_lifecycle_api.revoke(request,share_id)


class AgentShareReadAPIView(SerializerAPIView):
    """无写操作的登录分享阅读入口。"""
    permission_classes=[IsUserToken]
    query_serializer_classes={"get":ShareReadSerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def get(self,request,share_id):
        """读取经过签名与期限校验的静态消息。"""
        return session_lifecycle_api.read(request,share_id)


class AgentSubagentProfilesAPIView(SerializerAPIView):
    """系统共享和当前用户私有的子智能体配置。"""

    permission_classes=[HasCapability("agent.use")]
    query_serializer_classes={"get":ConfigQuerySerializer}
    request_serializer_classes={"post":ProfileCreateSerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def get(self,request):
        """列出可见配置。"""
        return configuration_api.profiles(request)

    def post(self,request):
        """按真实用户创建配置。"""
        return configuration_api.profiles(request)


class AgentSubagentProfileDetailAPIView(SerializerAPIView):
    """带版本的子智能体配置详情。"""

    permission_classes=[HasCapability("agent.use")]
    query_serializer_classes={"get":ConfigQuerySerializer}
    request_serializer_classes={"put":ProfileUpdateSerializer,"delete":ConfigVersionSerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def get(self,request,profile_id:str):
        """读取单个可见配置。"""
        return configuration_api.profile_detail(request,profile_id)

    def put(self,request,profile_id:str):
        """更新配置。"""
        return configuration_api.profile_detail(request,profile_id)

    def delete(self,request,profile_id:str):
        """软删除自定义配置。"""
        return configuration_api.profile_detail(request,profile_id)


class AgentInstructionDocumentAPIView(SerializerAPIView):
    """系统级或用户级 AGENTS.md。"""

    permission_classes=[HasCapability("agent.use")]
    query_serializer_classes={"get":ConfigQuerySerializer}
    request_serializer_classes={"put":InstructionSerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def get(self,request,scope:str):
        """读取指定作用域文档。"""
        return configuration_api.instructions(request,scope)

    def put(self,request,scope:str):
        """保存当前用户有权维护的文档。"""
        return configuration_api.instructions(request,scope)


class AgentUserPreferenceAPIView(SerializerAPIView):
    """当前用户的 Agent 个性化设置。

    路径不带任何用户标识：服务端只以请求身份读写本人的偏好行，
    天然排除跨用户读写（IDOR）。
    """

    permission_classes=[HasCapability("agent.use")]
    query_serializer_classes={"get":ConfigQuerySerializer}
    request_serializer_classes={"put":AgentPreferenceSerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def get(self,request):
        """读取本人个性化设置。"""
        return user_preferences_api.preferences(request)

    def put(self,request):
        """全量保存本人个性化设置。"""
        return user_preferences_api.preferences(request)


class AgentSubagentProfileOptionsAPIView(SerializerAPIView):
    """子智能体配置可选项。"""

    permission_classes=[HasCapability("agent.use")]
    query_serializer_classes={"get":ConfigQuerySerializer}
    response_serializer_class=AgentOperationResponseSerializer

    def get(self,request):
        """读取已有模型与授权工具。"""
        return configuration_api.profile_options(request)


class AgentSessionListCreateAPIView(SerializerAPIView):
    """会话列表与创建。"""

    permission_classes = [HasCapability("agent.use")]

    request_serializer_classes = {"post": AgentSessionCreateSerializer}
    query_serializer_classes = {"get":SessionListQuerySerializer}
    response_serializer_classes = {
        "get": AgentSessionListResponseSerializer,
        "post": AgentSessionResponseSerializer,
    }

    @extend_schema(request=None, responses=AgentSessionListResponseSerializer)
    def get(self, request):
        """列出当前用户的会话。"""
        return sessions_api.sessions(request)

    @extend_schema(request=AgentSessionCreateSerializer, responses=AgentSessionResponseSerializer)
    def post(self, request):
        """创建会话。"""
        return sessions_api.sessions(request)


class AgentSessionDetailAPIView(SerializerAPIView):
    """会话详情、更新与软删除。"""

    request_serializer_classes = {
        "patch": AgentSessionUpdateSerializer,
        "delete": AgentSessionDeleteSerializer,
    }
    response_serializer_classes = {
        "get": AgentSessionResponseSerializer,
        "patch": AgentSessionResponseSerializer,
        "delete": AgentSessionResponseSerializer,
    }
    permission_classes = [HasCapability("agent.use")]

    @extend_schema(responses=AgentSessionResponseSerializer)
    def get(self, request, session_id: str):
        """读取会话。"""
        return sessions_api.session_detail(request, session_id)

    @extend_schema(request=AgentSessionUpdateSerializer, responses=AgentSessionResponseSerializer)
    def patch(self, request, session_id: str):
        """更新会话标题或模型选择。"""
        return sessions_api.session_detail(request, session_id)

    @extend_schema(request=AgentSessionDeleteSerializer, responses=AgentSessionResponseSerializer)
    def delete(self, request, session_id: str):
        """软删除会话。"""
        return sessions_api.session_detail(request, session_id)


class AgentSessionMessagesAPIView(SerializerAPIView):
    """会话消息分页。"""

    permission_classes = [HasCapability("agent.use")]

    query_serializer_classes = {"get": AgentMessagesQuerySerializer}
    response_serializer_class = AgentMessageListResponseSerializer

    @extend_schema(parameters=[AgentMessagesQuerySerializer], responses=AgentMessageListResponseSerializer)
    def get(self, request, session_id: str):
        """读取消息（支持加载更早）。"""
        return sessions_api.session_messages(request, session_id)


class AgentSessionAuditsAPIView(SerializerAPIView):
    """会话审计摘要。"""

    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request, session_id: str):
        """读取该会话的审计行。"""
        return usage_api.session_audits(request, session_id)


class AgentSessionWorkflowAPIView(SerializerAPIView):
    """会话的计划、目标、任务和上下文。"""

    permission_classes=[HasCapability("agent.use")]
    query_serializer_classes={"get":AgentWorkflowQuerySerializer}
    request_serializer_classes={"post": AgentSteerSerializer}

    @extend_schema(request=AgentSteerSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request, session_id: int):
        return sessions_api.steer_run(request, session_id)
    response_serializer_class=AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self,request,session_id:int):
        """返回本用户会话的真实工作流状态。"""
        return sessions_api.session_workflow(request,session_id)


class AgentSessionWorkspaceAPIView(SerializerAPIView):
    """会话临时工作区。"""

    permission_classes = [HasCapability("agent.use")]
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request, session_id: str):
        """列出会话的产物。"""
        return artifacts_api.session_workspace(request, session_id)

    @extend_schema(request=None, responses=AgentOperationResponseSerializer)
    def delete(self, request, session_id: str):
        """清空会话的产物。"""
        return artifacts_api.session_workspace(request, session_id)


class AgentSearchAPIView(SerializerAPIView):
    """跨会话搜索。"""

    permission_classes = [HasCapability("agent.use")]
    query_serializer_classes = {"get": AgentSearchQuerySerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(parameters=[AgentSearchQuerySerializer], responses=AgentOperationResponseSerializer)
    def get(self, request):
        """按标题或消息内容搜索。"""
        return sessions_api.session_search(request)


class AgentModelsAPIView(SerializerAPIView):
    """可选模型列表。"""

    response_serializer_class = AgentModelListResponseSerializer
    permission_classes = [HasCapability("agent.use")]

    @extend_schema(responses=AgentModelListResponseSerializer)
    def get(self, request):
        """列出网关里可用的模型。"""
        return sessions_api.models(request)


class AgentToolActionsAPIView(SerializerAPIView):
    """工具卡动作。"""

    request_serializer_classes = {"post": AgentToolActionSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(request=AgentToolActionSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request):
        """执行工具卡动作。"""
        return tools_api.tool_actions(request)


class AgentArtifactListCreateAPIView(SerializerAPIView):
    """产物列表与发起上传。"""

    permission_classes = [HasCapability("agent.use")]
    request_serializer_classes = {"post": AgentArtifactCreateSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出当前用户的产物。"""
        return artifacts_api.artifacts(request)

    @extend_schema(request=AgentArtifactCreateSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request):
        """发起上传并拿到预签名授权。"""
        return artifacts_api.artifacts(request)


class AgentArtifactDetailAPIView(SerializerAPIView):
    """产物详情（含下载授权）与删除。"""

    permission_classes = [HasCapability("agent.use")]
    request_serializer_classes = {"delete": AgentArtifactVersionSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request, artifact_uuid: str):
        """读取产物并签发下载授权。"""
        return artifacts_api.artifact_detail(request, artifact_uuid)

    @extend_schema(request=AgentArtifactVersionSerializer, responses=AgentOperationResponseSerializer)
    def delete(self, request, artifact_uuid: str):
        """删除产物。"""
        return artifacts_api.artifact_detail(request, artifact_uuid)


class AgentArtifactCompleteAPIView(SerializerAPIView):
    """完成上传校验。"""

    permission_classes = [HasCapability("agent.use")]
    request_serializer_classes = {"post": AgentArtifactVersionSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(request=AgentArtifactVersionSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request, artifact_uuid: str):
        """校验对象后标记可用。"""
        return artifacts_api.artifact_complete(request, artifact_uuid)


class AgentSkillsAPIView(SerializerAPIView):
    """可用技能列表。"""

    query_serializer_classes = {"get": ConfigQuerySerializer}

    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出已启用技能。"""
        return catalog_api.skills(request)


class AgentSkillsManageAPIView(SerializerAPIView):
    """技能管理列表与创建。"""

    query_serializer_classes = {"get": AgentCatalogQuerySerializer}

    request_serializer_classes = {"post": AgentSkillCreateSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出全部技能（含停用）。"""
        return catalog_api.skills_manage(request)

    @extend_schema(request=AgentSkillCreateSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request):
        """创建技能。"""
        return catalog_api.skills_manage(request)


class AgentSkillDetailAPIView(SerializerAPIView):
    """技能详情、更新与删除。"""

    query_serializer_classes = {"get": ConfigQuerySerializer}

    request_serializer_classes = {
        "put": AgentSkillUpdateSerializer,
        "patch": AgentSkillUpdateSerializer,
        "delete": AgentSkillUpdateSerializer,
    }
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request, skill_id: str):
        """读取技能。"""
        return catalog_api.skill_manage_detail(request, skill_id)

    @extend_schema(request=AgentSkillUpdateSerializer, responses=AgentOperationResponseSerializer)
    def put(self, request, skill_id: str):
        """更新技能。"""
        return catalog_api.skill_manage_detail(request, skill_id)

    @extend_schema(request=AgentSkillUpdateSerializer, responses=AgentOperationResponseSerializer)
    def patch(self, request, skill_id: str):
        """部分更新技能。"""
        return catalog_api.skill_manage_detail(request, skill_id)

    @extend_schema(request=AgentSkillUpdateSerializer, responses=AgentOperationResponseSerializer)
    def delete(self, request, skill_id: str):
        """删除技能。"""
        return catalog_api.skill_manage_detail(request, skill_id)


class AgentExtensionInstallsAPIView(SerializerAPIView):
    """个人扩展安装任务列表与提交。"""

    query_serializer_classes = {"get": ConfigQuerySerializer}

    request_serializer_classes = {"post": AgentExtensionInstallSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出本人安装任务。"""
        return installs_api.installs(request)

    @extend_schema(request=AgentExtensionInstallSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request):
        """提交安装任务（入 worker 队列执行）。"""
        return installs_api.installs(request)


class AgentExtensionInstallDetailAPIView(SerializerAPIView):
    """安装任务详情与取消。"""

    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request, job_id: str):
        """查询安装任务状态。"""
        return installs_api.install_detail(request, job_id)

    @extend_schema(request=AgentExtensionInstallCancelSerializer, responses=AgentOperationResponseSerializer)
    def delete(self, request, job_id: str):
        """取消未结束的安装任务。"""
        return installs_api.install_detail(request, job_id)


class AgentMcpServersAPIView(SerializerAPIView):
    """MCP 连接列表与创建。"""

    query_serializer_classes = {"get": AgentCatalogQuerySerializer}

    request_serializer_classes = {"post": AgentMcpCreateSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出 MCP 连接。"""
        return catalog_api.mcp_servers(request)

    @extend_schema(request=AgentMcpCreateSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request):
        """创建 MCP 连接。"""
        return catalog_api.mcp_servers(request)


class AgentMcpServerDetailAPIView(SerializerAPIView):
    """MCP 连接详情、更新与删除。"""

    query_serializer_classes = {"get": ConfigQuerySerializer}

    request_serializer_classes = {
        "put": AgentMcpUpdateSerializer,
        "patch": AgentMcpUpdateSerializer,
        "delete": AgentMcpUpdateSerializer,
    }
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request, server_id: str):
        """读取 MCP 连接。"""
        return catalog_api.mcp_server_detail(request, server_id)

    @extend_schema(request=AgentMcpUpdateSerializer, responses=AgentOperationResponseSerializer)
    def put(self, request, server_id: str):
        """更新 MCP 连接。"""
        return catalog_api.mcp_server_detail(request, server_id)

    @extend_schema(request=AgentMcpUpdateSerializer, responses=AgentOperationResponseSerializer)
    def patch(self, request, server_id: str):
        """部分更新 MCP 连接。"""
        return catalog_api.mcp_server_detail(request, server_id)

    @extend_schema(request=AgentMcpUpdateSerializer, responses=AgentOperationResponseSerializer)
    def delete(self, request, server_id: str):
        """删除 MCP 连接。"""
        return catalog_api.mcp_server_detail(request, server_id)


class AgentMcpDiscoveryAPIView(SerializerAPIView):
    query_serializer_classes = {"get": McpDiscoveryQuery}
    request_serializer_classes = {"post": McpDiscoveryRequest}
    response_serializer_class = AgentOperationResponseSerializer

    def post(self, request, server_id: str):
        return catalog_api.mcp_discovery(request, server_id)

    def get(self, request, server_id: str):
        return catalog_api.mcp_discovery(request, server_id)


class AgentMcpToolsAPIView(SerializerAPIView):
    """已声明的 MCP 工具清单。"""

    query_serializer_classes = {"get": ConfigQuerySerializer}

    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出工具（只读本地声明）。"""
        return catalog_api.mcp_tools(request)


class AgentQueueStatusAPIView(SerializerAPIView):
    """任务队列状态。"""

    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """按状态统计任务数。"""
        return tools_api.queue_status(request)


class AgentAuditsAPIView(SerializerAPIView):
    """工具调用级审计。"""

    query_serializer_classes = {"get": AgentAuditQuerySerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(parameters=[AgentAuditQuerySerializer], responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出当前用户的审计行。"""
        return usage_api.audits(request)


class AgentActivitiesAPIView(SerializerAPIView):
    """用量明细。"""

    permission_classes = [HasAnyCapability("agent.use", "agent.manage")]
    query_serializer_classes = {"get": AgentActivityQuerySerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(parameters=[AgentActivityQuerySerializer], responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出当前用户的请求用量。"""
        return usage_api.activities(request)


class AgentActivityDetailAPIView(SerializerAPIView):
    """单次 LLM 请求的完整审计详情（元数据 + 正文 + 工具事件）。"""

    permission_classes = [HasAnyCapability("agent.use", "agent.manage")]
    query_serializer_classes = {"get": AgentActivityDetailQuerySerializer}
    response_serializer_class = AgentOperationResponseSerializer

    # 该端点没有查询参数；空 Serializer 无法被 drf-spectacular 展开成
    # parameters（映射结果没有 properties），因此这里不声明 parameters，
    # 只保留运行时校验（query_serializer_classes）与响应契约。
    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request, activity_id):
        """读取单次 LLM 请求的审计详情。"""
        return usage_api.activity_detail(request, activity_id)


class AgentAuditBodyAPIView(SerializerAPIView):
    """LLM 请求的审计正文（按需读取）。"""

    permission_classes = [HasAnyCapability("agent.use", "agent.manage")]
    query_serializer_classes = {"get": AgentAuditBodyQuerySerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(parameters=[AgentAuditBodyQuerySerializer], responses=AgentOperationResponseSerializer)
    def get(self, request, activity_id):
        """读取某次请求的请求/响应正文。"""
        return usage_api.audit_body(request, activity_id)


class AgentUsageSummaryAPIView(SerializerAPIView):
    """用量汇总。"""

    query_serializer_classes = {"get": AgentUsageQuerySerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(parameters=[AgentUsageQuerySerializer], responses=AgentOperationResponseSerializer)
    def get(self, request):
        """按天聚合用量。"""
        return usage_api.usage_summary(request)


class AgentToolCatalogAPIView(SerializerAPIView):
    """当前用户的可用模型工具目录。"""

    permission_classes=[HasAnyCapability("agent.use","agent.manage","agent.skill.manage")]
    query_serializer_classes={"get":AgentToolCatalogQuerySerializer}
    response_serializer_class=AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self,request):
        """按当前会话和权限筛选工具。"""
        return sessions_api.tool_catalog(request)


class AgentToolCardsAPIView(SerializerAPIView):
    """工具卡元数据。

    只下发元数据（工具名 → 卡片标识），**不含文件路径**：卡片是宿主编译
    期资源，路径必须由前端的 glob 注册表决定，不能让后端指定任意路径。
    """

    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出已注册的工具卡映射。"""
        from src.apps.agent.tool_card_registry import describe_tool_cards
        from src.util.response_serializers import api_success

        return api_success({"list": describe_tool_cards()})


class AgentProvidersAPIView(SerializerAPIView):
    """供应商列表与创建。

    供应商是宿主级共享配置（一份配置被 Agent、行内补全、终端审计共用），
    所以读写都要求 `manageAgent`。
    """

    request_serializer_classes = {"post": AgentProviderCreateSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出全部供应商（不含凭据）。"""
        return providers_api.providers(request)

    @extend_schema(request=AgentProviderCreateSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request):
        """新建供应商。"""
        return providers_api.providers(request)


class AgentModelGrantsAPIView(SerializerAPIView):
    """供应商/模型使用授权：清单与创建。

    授权是宿主级配置，与供应商管理同权限（`manageAgent`）。
    """

    request_serializer_classes = {"post": ModelGrantCreateSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request):
        """列出授权记录与可选角色/供应商。"""
        return model_grants_api.grants(request)

    @extend_schema(request=ModelGrantCreateSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request):
        """创建授权（同归属组合幂等）。"""
        return model_grants_api.grants(request)


class AgentModelGrantDetailAPIView(SerializerAPIView):
    """删除一条授权记录。"""

    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def delete(self, request, grant_id: str):
        """删除授权。"""
        return model_grants_api.grant_detail(request, grant_id)


class AgentProviderDetailAPIView(SerializerAPIView):
    """供应商详情、更新与删除。"""
    request_serializer_classes = {
        "put": AgentProviderUpdateSerializer,
        "patch": AgentProviderUpdateSerializer,
        "delete": AgentProviderDeleteSerializer,
    }
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def get(self, request, provider_id: str):
        """读取供应商。"""
        return providers_api.provider_detail(request, provider_id)

    @extend_schema(request=AgentProviderUpdateSerializer, responses=AgentOperationResponseSerializer)
    def put(self, request, provider_id: str):
        """更新供应商（可轮换密钥）。"""
        return providers_api.provider_detail(request, provider_id)

    @extend_schema(request=AgentProviderUpdateSerializer, responses=AgentOperationResponseSerializer)
    def patch(self, request, provider_id: str):
        """部分更新供应商。"""
        return providers_api.provider_detail(request, provider_id)

    @extend_schema(request=AgentProviderDeleteSerializer, responses=AgentOperationResponseSerializer)
    def delete(self, request, provider_id: str):
        """删除供应商及其凭据。"""
        return providers_api.provider_detail(request, provider_id)


class AgentProviderTestAPIView(SerializerAPIView):
    """供应商连通性测试（已保存供应商）。

    做一次真实上游探测（拉取 ``/models``）：凭据可解密、端点可达、鉴权
    有效。超时由适配器内置，且只由管理页的测试按钮显式触发。
    """

    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(responses=AgentOperationResponseSerializer)
    def post(self, request, provider_id: str):
        """对已保存供应商做真实连通性探测。"""
        return providers_api.provider_test(request, provider_id)


class AgentProviderTestConfigAPIView(SerializerAPIView):
    """用表单当前值探测上游并带回模型清单。

    服务编辑弹窗里的「测试连接」（未保存也能测）与「获取模型列表」：
    ``api_key`` 留空时回退到 ``provider_key`` 对应的已保存凭据。
    """

    request_serializer_classes = {"post": AgentProviderTestConfigSerializer}
    response_serializer_class = AgentOperationResponseSerializer

    @extend_schema(request=AgentProviderTestConfigSerializer, responses=AgentOperationResponseSerializer)
    def post(self, request):
        """按表单当前值探测并返回上游模型清单。"""
        return providers_api.provider_test_config(request)
