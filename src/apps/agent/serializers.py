"""Agent API 的请求与响应序列化器。

请求侧一律用 `RejectUnknownFieldsMixin`：未知字段直接拒绝，避免前端多传
一个键导致后端静默忽略、用户在页面上看到"保存成功"但值没改。
"""
from __future__ import annotations

from rest_framework import serializers

from src.apps.agent.contracts import MAX_CONTENT_LENGTH

from src.util.drf_serializers import RejectUnknownFieldsMixin
from src.util.drf_serializers import PaginationQuerySerializer
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class AgentSessionCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建会话的请求体。"""

    title = serializers.CharField(
        required=False, allow_blank=True, max_length=200, default="", help_text="会话标题",
    )
    mode = serializers.ChoiceField(
        choices=("build", "plan"), required=False, default="build", help_text="会话模式",
    )
    idempotency_key = serializers.CharField(
        required=False, allow_blank=True, max_length=128, default="", help_text="幂等键",
    )


class AgentSessionUpdateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """更新会话的请求体。

    模型选择接受两种形态：``provider_key`` 单独给，或 ``provider_key``
    里直接放复合键 ``provider::model``。前者是前端选择器当前的口径，
    后者兼容历史数据。
    """

    title = serializers.CharField(
        required=False, allow_blank=False, max_length=200, help_text="会话标题",
    )
    provider_key = serializers.CharField(
        required=False, allow_blank=True, max_length=300,
        help_text="供应商标识，或复合键 provider::model（空串表示清除选择）",
    )
    model_name = serializers.CharField(
        required=False, allow_blank=True, max_length=200, help_text="供应商目录里的模型名",
    )
    permission_mode = serializers.ChoiceField(choices=("read_only", "plan", "accept_edits", "full_access"), required=False, help_text="当前会话访问策略")
    expected_version = serializers.IntegerField(
        required=False, min_value=1, help_text="客户端持有的版本号",
    )

    def validate(self, attrs: dict[str, object]) -> dict[str, object]:
        """访问策略独立更新，且必须携带乐观版本。"""
        if "permission_mode" in attrs:
            if "expected_version" not in attrs:
                raise serializers.ValidationError({"expected_version": "访问策略更新需要版本号"})
            if set(attrs) - {"permission_mode", "expected_version"}:
                raise serializers.ValidationError("访问策略必须独立更新")
        return attrs


class AgentSessionDeleteSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """删除会话的请求体。"""

    expected_version = serializers.IntegerField(required=True, min_value=1, help_text="客户端持有的版本号")
    idempotency_key = serializers.CharField(
        required=False, allow_blank=True, max_length=128, default="", help_text="幂等键",
    )


class AgentResumeSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    type = serializers.ChoiceField(choices=["chat.resume"])
    run_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1)


class AgentSteerSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    run_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1, required=False)
    subagent_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1, required=False)
    request_id = serializers.RegexField(r"^[A-Za-z0-9_:.\-]+$", max_length=128)
    content = serializers.CharField(max_length=MAX_CONTENT_LENGTH)

    def to_internal_value(self, data):
        if isinstance(data, dict) and not all(isinstance(data.get(key), str) for key in ("content", "request_id")):
            raise serializers.ValidationError({"non_field_errors": ["指令和请求编号必须为字符串"]})
        return super().to_internal_value(data)


    def validate(self, attrs):
        if ("run_id" in attrs) == ("subagent_id" in attrs):
            raise serializers.ValidationError("请选择一个运行任务或子代理")
        return attrs


class AgentWorkflowQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """工作流状态不接受客户端身份或资源范围参数。"""


class AgentToolCatalogQuerySerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """可选会话用于确定工具档位，不接受客户端身份。"""

    session_id=serializers.IntegerField(required=False,min_value=1)
    purpose=serializers.ChoiceField(choices=("configuration",),required=False)


class AgentMessagesQuerySerializer(serializers.Serializer):
    """消息分页查询。"""

    limit = serializers.IntegerField(
        required=False, default=100, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE,
        help_text="返回条数",
    )
    before_seq = serializers.IntegerField(
        required=False, min_value=0, help_text="仅返回序号小于该值的消息（加载更早）",
    )


class AgentSearchQuerySerializer(serializers.Serializer):
    """跨会话搜索查询。"""

    q = serializers.CharField(required=True, allow_blank=False, max_length=100, help_text="搜索词")
    limit = serializers.IntegerField(required=False, default=20, min_value=1, max_value=50, help_text="返回条数")


class AgentListQuerySerializer(PaginationQuerySerializer):
    """带通用分页的列表查询。"""


class AgentToolActionSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """工具卡动作请求。"""

    session_id = serializers.CharField(required=True, allow_blank=False, max_length=32, help_text="会话主键")
    action = serializers.ChoiceField(
        choices=("retry", "query-node-result", "stop-task", "inspect-task", "remove-task"),
        required=True,
        help_text="动作类型",
    )
    tool_name = serializers.CharField(required=False, allow_blank=True, max_length=200, default="", help_text="工具名")
    args = serializers.DictField(required=False, help_text="动作参数")
    request_id = serializers.CharField(required=False, allow_blank=True, max_length=64, default="", help_text="请求标识")
    task_id = serializers.CharField(required=False, allow_blank=True, max_length=64, default="", help_text="任务标识")


class AgentArtifactCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """发起产物上传。"""

    file_name = serializers.CharField(required=True, allow_blank=False, max_length=255, help_text="文件名")
    content_type = serializers.CharField(
        required=False, allow_blank=True, max_length=120, default="application/octet-stream",
        help_text="内容类型",
    )
    size_bytes = serializers.IntegerField(required=True, min_value=1, help_text="文件字节数")
    session_id = serializers.CharField(
        required=False, allow_blank=True, max_length=32, default="", help_text="关联会话",
    )
    idempotency_key = serializers.CharField(
        required=False, allow_blank=True, max_length=128, default="", help_text="幂等键",
    )


class AgentArtifactVersionSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """需要版本校验的产物操作。"""

    expected_version = serializers.IntegerField(required=True, min_value=1, help_text="客户端持有的版本号")


class AgentCatalogQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """管理目录只接受明确的作用域参数。"""

    scope = serializers.ChoiceField(choices=("user", "global"), default="user")


class AgentSkillCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建技能。"""

    scope = serializers.ChoiceField(choices=("user", "global"), default="user")

    skill_key = serializers.RegexField(
        r"^[a-z][a-z0-9_-]{0,99}$", required=True, help_text="技能标识（小写字母开头）",
    )
    display_name = serializers.CharField(required=True, allow_blank=False, max_length=200, help_text="显示名称")
    description = serializers.CharField(
        required=False, allow_blank=True, max_length=4000, default="", help_text="描述",
    )
    prompt_template = serializers.CharField(
        required=False, allow_blank=True, max_length=32000, default="", help_text="提示词模板",
    )
    allowed_tools = serializers.ListField(
        child=serializers.CharField(max_length=200), required=False, default=list, max_length=100,
        help_text="允许使用的工具名",
    )
    enabled = serializers.BooleanField(required=False, default=True, help_text="是否启用")
    idempotency_key = serializers.CharField(
        required=False, allow_blank=True, max_length=128, default="", help_text="幂等键",
    )


class AgentExtensionInstallSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """提交个人扩展安装任务。

    来源形态限于声明文件直链或 zip/tar.gz 压缩包；策略校验
    （公网 https、禁凭据、禁仓库根地址）在服务层
    `extension_install.validate_install_request` 复核，serializer 只做
    形状约束。
    """

    kind = serializers.ChoiceField(choices=("skill", "mcp"), required=True, help_text="扩展类型")
    source_url = serializers.URLField(required=True, max_length=500, help_text="安装来源（https 声明直链或压缩包）")
    key = serializers.RegexField(r"^[a-z][a-z0-9_-]{0,99}$", required=True, help_text="安装标识（个人作用域唯一）")
    display_name = serializers.CharField(required=True, allow_blank=False, max_length=200, help_text="显示名称")
    idempotency_key = serializers.CharField(required=True, allow_blank=False, max_length=128, help_text="幂等键")


class AgentExtensionInstallCancelSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """取消安装任务（乐观版本）。"""

    expected_version = serializers.IntegerField(required=True, min_value=1, help_text="任务当前版本")


class AgentSkillUpdateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """更新技能。"""

    scope = serializers.ChoiceField(choices=("user", "global"), required=False)

    display_name = serializers.CharField(required=False, allow_blank=False, max_length=200, help_text="显示名称")
    description = serializers.CharField(required=False, allow_blank=True, max_length=4000, help_text="描述")
    prompt_template = serializers.CharField(
        required=False, allow_blank=True, max_length=32000, help_text="提示词模板",
    )
    allowed_tools = serializers.ListField(
        child=serializers.CharField(max_length=200), required=False, max_length=100,
        help_text="允许使用的工具名",
    )
    enabled = serializers.BooleanField(required=False, help_text="是否启用")
    expected_version = serializers.IntegerField(required=True, min_value=1, help_text="客户端持有的版本号")


class AgentMcpToolSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """MCP 工具定义。"""

    name = serializers.CharField(required=True, allow_blank=False, max_length=200, help_text="工具名")
    description = serializers.CharField(
        required=False, allow_blank=True, max_length=2000, default="", help_text="工具说明",
    )
    input_schema = serializers.DictField(required=False, default=dict, help_text="入参 JSON Schema")

    def validate_input_schema(self, value: dict[str, object]) -> dict[str, object]:
        """拒绝无法安全执行的工具参数声明。"""
        from src.apps.agent.services.mcp_schema import validate_mcp_schema

        try:
            return validate_mcp_schema(value)
        except ValueError as error:
            raise serializers.ValidationError(str(error)) from error


class ModelGrantCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建供应商/模型授权。

    `model_name` 留空表示授权整个供应商；`idempotency_key` 仅承载客户端
    重试语义，同一归属组合重复提交直接返回既有记录。
    """

    role_id = serializers.CharField(required=True, max_length=64, help_text="角色主键")
    provider_key = serializers.RegexField(
        r"^[a-z][a-z0-9_-]{0,99}$", required=True, help_text="供应商标识",
    )
    model_name = serializers.CharField(required=False, allow_blank=True, max_length=200, default="", help_text="模型名（空表示整个供应商）")
    idempotency_key = serializers.CharField(
        required=False, allow_blank=True, max_length=128, default="", help_text="幂等键",
    )


class AgentMcpMetadataSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """MCP 连接的元数据。

    工具清单可手动录入或从发现结果导入。stdio 命令按参数数组保存。
    """

    tools = AgentMcpToolSerializer(many=True, required=False, default=list, help_text="工具清单")
    node_uuid = serializers.UUIDField(required=False)

    def validate_node_uuid(self, value):
        return str(value)

    command = serializers.ListField(
        child=serializers.CharField(max_length=4096, allow_blank=False, trim_whitespace=False),
        required=False,
        max_length=32,
        help_text="stdio 连接在沙箱内的启动命令",
    )

    def validate_tools(self, value: list[dict[str, object]]) -> list[dict[str, object]]:
        """同一连接内工具名称不得重复。"""
        if len({item["name"] for item in value}) != len(value):
            raise serializers.ValidationError("工具名称不能重复")
        return value

    def validate_command(self, value: list[str]) -> list[str]:
        """stdio 启动命令必须是非空数组且不含空段。"""
        if not value:
            raise serializers.ValidationError("stdio 启动命令不能为空数组")
        return value


class AgentMcpCredentialSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """MCP 连接凭据（只写不读；响应只回 `has_credential`）。

    头名与前缀的白名单在服务层复核（`mcp_credentials.store_credential`），
    这里只做形状约束——两层校验同一份白名单比只做一层更耐回归。
    """

    value = serializers.CharField(required=True, allow_blank=False, max_length=4096, help_text="凭据明文")
    header_name = serializers.CharField(required=False, allow_blank=False, max_length=100, default="Authorization", help_text="注入的请求头名")
    header_prefix = serializers.CharField(required=False, allow_blank=True, max_length=32, default="Bearer", help_text="请求头值前缀")


class McpEndpointField(serializers.CharField):
    def to_internal_value(self, data):
        from src.apps.agent.services.mcp_endpoint import validate_endpoint

        try:
            return validate_endpoint(super().to_internal_value(data))
        except ValueError as error:
            raise serializers.ValidationError(str(error)) from error


class McpDiscoveryRequest(RejectUnknownFieldsMixin, serializers.Serializer):
    expected_version = serializers.IntegerField(min_value=1)
    request_id = serializers.UUIDField()


class McpDiscoveryQuery(RejectUnknownFieldsMixin, serializers.Serializer):
    job_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1)


class AgentMcpCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建 MCP 连接。"""

    scope = serializers.ChoiceField(choices=("user", "global"), default="user")

    server_key = serializers.RegexField(
        r"^[a-z][a-z0-9_-]{0,99}$", required=True, help_text="连接标识（小写字母开头）",
    )
    display_name = serializers.CharField(required=True, allow_blank=False, max_length=200, help_text="显示名称")
    transport_type = serializers.ChoiceField(choices=("http", "stdio"), required=True, help_text="传输方式")
    endpoint_url = McpEndpointField(required=False, max_length=500, help_text="HTTP(S) 服务地址")
    enabled = serializers.BooleanField(required=False, default=True, help_text="是否启用")
    metadata = AgentMcpMetadataSerializer(required=False, help_text="附加信息")
    credential = AgentMcpCredentialSerializer(required=False, help_text="访问凭据（可留空）")
    idempotency_key = serializers.CharField(
        required=False, allow_blank=True, max_length=128, default="", help_text="幂等键",
    )

    def validate(self, attrs: dict[str, object]) -> dict[str, object]:
        """http 必须有端点；stdio 必须有启动命令且不接受凭据。

        stdio 在独立沙箱容器内执行，凭据注入路径（HTTP 请求头）不适用；
        允许保存却永不使用会造成「配了却不生效」的假象，直接拒绝。
        """
        transport = attrs.get("transport_type")
        metadata = attrs.get("metadata") if isinstance(attrs.get("metadata"), dict) else {}
        if transport == "http" and "node_uuid" in metadata:
            raise serializers.ValidationError({"metadata": "仅 stdio 连接可选择执行节点"})
        if transport == "http" and not attrs.get("endpoint_url"):
            raise serializers.ValidationError({"endpoint_url": "HTTP 连接必须提供服务地址"})
        if transport == "http" and attrs.get("credential") and not attrs["endpoint_url"].lower().startswith("https://"):
            raise serializers.ValidationError({"credential": "访问凭据需要 HTTPS 连接"})
        if transport == "stdio":
            if not metadata.get("command"):
                raise serializers.ValidationError({"metadata": "stdio 连接必须提供沙箱启动命令"})
            if attrs.get("credential"):
                raise serializers.ValidationError({"credential": "stdio 连接在沙箱内执行，不支持访问凭据"})
        return attrs


class AgentMcpUpdateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """更新 MCP 连接。"""

    scope = serializers.ChoiceField(choices=("user", "global"), required=False)

    display_name = serializers.CharField(required=False, allow_blank=False, max_length=200, help_text="显示名称")
    transport_type = serializers.ChoiceField(choices=("http", "stdio"), required=False, help_text="传输方式")
    endpoint_url = McpEndpointField(required=False, max_length=500, help_text="HTTP(S) 服务地址")
    enabled = serializers.BooleanField(required=False, help_text="是否启用")
    metadata = AgentMcpMetadataSerializer(required=False, help_text="附加信息")
    credential = AgentMcpCredentialSerializer(required=False, help_text="新凭据（不传表示保留原凭据）")
    clear_credential = serializers.BooleanField(required=False, default=False, help_text="清除已有凭据")
    expected_version = serializers.IntegerField(required=True, min_value=1, help_text="客户端持有的版本号")


class AgentProviderModelSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """供应商模型目录条目。

    字段与 `apps.core.llm.providers.validate_models` 认识的集合一致——
    多一个键会被下游拒绝，所以这里也做白名单。
    """

    id = serializers.CharField(required=False, allow_blank=True, max_length=200, default="", help_text="条目标识")
    name = serializers.CharField(required=True, allow_blank=False, max_length=200, help_text="模型标识")
    display_name = serializers.CharField(
        required=False, allow_blank=True, max_length=200, default="", help_text="显示名称",
    )
    context_window = serializers.IntegerField(required=False, default=0, min_value=0, help_text="上下文窗口")
    max_output_tokens = serializers.IntegerField(required=False, default=0, min_value=0, help_text="输出上限")
    input_types = serializers.ListField(
        child=serializers.ChoiceField(choices=("text", "image")),
        required=False, default=list, max_length=4, help_text="输入类型",
    )
    supports_tools = serializers.BooleanField(required=False, default=True, help_text="是否支持工具调用")
    enabled = serializers.BooleanField(required=False, default=True, help_text="是否启用")
    supports_reasoning = serializers.BooleanField(required=False, default=False, help_text="是否支持思考（reasoning）")
    reasoning_levels = serializers.ListField(
        child=serializers.ChoiceField(choices=("off", "low", "medium", "high", "max", "xhigh")),
        required=False, default=list, max_length=6, help_text="声明支持的思考档位",
    )


class AgentProviderCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建供应商。

    `api_key` 是**唯一**接受明文的入口；响应永不回显它。
    """

    provider_key = serializers.RegexField(
        r"^[a-z][a-z0-9_-]{0,99}$", required=True, help_text="供应商标识（小写字母开头）",
    )
    display_name = serializers.CharField(
        required=False, allow_blank=True, max_length=200, default="", help_text="显示名称",
    )
    endpoint_type = serializers.ChoiceField(
        choices=("openai", "openai-compatible", "openai-responses", "anthropic", "anthropic-compatible"),
        required=False, default="openai", help_text="协议类型",
    )
    base_url = serializers.CharField(required=True, allow_blank=False, max_length=500, help_text="API 地址")
    api_key = serializers.CharField(
        required=True, allow_blank=False, max_length=8192, trim_whitespace=True, help_text="API 密钥",
    )
    models = AgentProviderModelSerializer(required=False, many=True, help_text="模型目录")
    is_default = serializers.BooleanField(required=False, default=False, help_text="设为默认")
    enabled = serializers.BooleanField(required=False, default=True, help_text="是否启用")
    idempotency_key = serializers.CharField(
        required=False, allow_blank=True, max_length=128, default="", help_text="幂等键",
    )


class AgentProviderUpdateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """更新供应商。

    `api_key` 留空表示沿用已保存的密钥；填了就走轮换。
    """

    display_name = serializers.CharField(
        required=False, allow_blank=True, max_length=200, help_text="显示名称",
    )
    endpoint_type = serializers.ChoiceField(
        choices=("openai", "openai-compatible", "openai-responses", "anthropic", "anthropic-compatible"),
        required=False, help_text="协议类型",
    )
    base_url = serializers.CharField(
        required=False, allow_blank=True, max_length=500, help_text="API 地址",
    )
    api_key = serializers.CharField(
        required=False, allow_blank=True, max_length=8192, help_text="API 密钥（空串表示不修改）",
    )
    models = AgentProviderModelSerializer(required=False, many=True, help_text="模型目录")
    is_default = serializers.BooleanField(required=False, help_text="设为默认")
    enabled = serializers.BooleanField(required=False, help_text="是否启用")
    expected_version = serializers.IntegerField(required=True, min_value=1, help_text="客户端持有的版本号")


class AgentProviderDeleteSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """删除供应商（需带乐观锁版本）。"""

    expected_version = serializers.IntegerField(required=True, min_value=1, help_text="客户端持有的版本号")


class AgentProviderTestConfigSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """用表单当前值探测上游并带回模型清单。

    `api_key` 留空时回退到 `provider_key` 对应的已保存凭据（编辑已保存
    供应商时不必重复输入密钥）；两者都为空则拒绝。
    """

    base_url = serializers.CharField(required=True, allow_blank=False, max_length=500, help_text="API 地址")
    endpoint_type = serializers.ChoiceField(
        choices=("openai", "openai-compatible", "openai-responses", "anthropic", "anthropic-compatible"),
        required=False, allow_blank=True, help_text="协议类型（空串按 openai 处理）",
    )
    api_key = serializers.CharField(
        required=False, allow_blank=True, max_length=8192, trim_whitespace=True,
        help_text="API 密钥（空串表示沿用已保存凭据）",
    )
    provider_key = serializers.RegexField(
        r"^[a-z][a-z0-9_-]{0,99}$", required=False, allow_blank=True,
        help_text="供应商标识（api_key 留空时用于回退到已保存凭据）",
    )


class AgentActivityQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """用量与 LLM 请求审计明细查询。"""

    purpose = serializers.CharField(required=False, allow_blank=True, default="", max_length=32, help_text="用途过滤")
    provider_key = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=100, help_text="供应商过滤",
    )
    #: 按会话过滤：审计页列出某次对话发出的全部请求，再逐个查看正文。
    session_id = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=32, help_text="会话过滤",
    )
    status = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=32, help_text="状态过滤",
    )
    model_name = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=120, help_text="模型名过滤",
    )
    search = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=120, help_text="关键词搜索",
    )
    audit_only = serializers.BooleanField(
        required=False, default=False, help_text="仅显示包含请求/响应正文的记录",
    )
    currentPage = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(
        required=False, default=50, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页条数",
    )


class AgentActivityDetailQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """单条 LLM 请求审计详情查询。

    该端点不接受任何查询参数，但校验器仍保留：未知参数必须被拒绝，而不是
    被静默忽略。注意空的 DRF Serializer 在 drf-spectacular 里映射不出
    ``properties``，因此视图不能把它注册进 ``extend_schema(parameters=...)``，
    否则整个 schema 生成会 KeyError。
    """


class AgentAuditBodyQuerySerializer(serializers.Serializer):
    """审计正文查询。

    只接受 request / response 两个侧别：正文按侧分开落块，不同侧对应
    不同的块清单，前端要明确指定读哪一侧（默认请求侧，那是最常看的）。
    """

    side = serializers.ChoiceField(
        choices=("request", "response"), required=False, default="request",
        help_text="读请求正文还是响应正文",
    )


class AgentUsageQuerySerializer(serializers.Serializer):
    """用量汇总查询。"""

    days = serializers.IntegerField(required=False, default=7, min_value=1, max_value=365, help_text="统计天数")


class AgentAuditQuerySerializer(serializers.Serializer):
    """审计查询。"""

    action = serializers.CharField(required=False, allow_blank=True, default="", max_length=64, help_text="动作过滤")
    risk_level = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=20, help_text="风险等级过滤",
    )
    currentPage = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(
        required=False, default=50, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页条数",
    )


class AgentSessionDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """会话投影。"""

    permission_mode = serializers.ChoiceField(choices=("read_only", "plan", "accept_edits", "full_access"), help_text="实际访问策略")

    id = serializers.CharField(help_text="会话主键")
    title = serializers.CharField(help_text="标题")
    state = serializers.CharField(help_text="状态")
    mode = serializers.CharField(help_text="模式")
    provider_key = serializers.CharField(help_text="供应商")
    model_name = serializers.CharField(help_text="模型")
    version = serializers.IntegerField(help_text="乐观锁版本")
    pinned = serializers.BooleanField(help_text="是否置顶")
    fork_source_id = serializers.CharField(allow_blank=True,help_text="分叉来源会话")
    created_at = serializers.CharField(help_text="创建时间")
    updated_at = serializers.CharField(help_text="更新时间")


class AgentSessionListSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """会话列表。"""

    list = AgentSessionDataSerializer(many=True, help_text="会话列表")
    maxPage = serializers.IntegerField(help_text="最大页数")
    currentPage = serializers.IntegerField(help_text="当前页码")


AgentSessionResponseSerializer = response_serializer(
    "AgentSessionResponseSerializer", AgentSessionDataSerializer,
    data_help_text="会话详情", module=__name__,
)
AgentSessionListResponseSerializer = response_serializer(
    "AgentSessionListResponseSerializer", AgentSessionListSerializer,
    data_help_text="会话分页列表", module=__name__,
)


class AgentMessageDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """消息投影。"""

    id = serializers.CharField(help_text="消息主键")
    role = serializers.CharField(help_text="角色")
    content = serializers.CharField(help_text="脱敏内容")
    tool_calls = serializers.JSONField(allow_null=True, help_text="工具调用")
    tool_call_id = serializers.CharField(help_text="工具调用标识")
    seq = serializers.IntegerField(help_text="会话内序号")
    created_at = serializers.CharField(help_text="创建时间")


class AgentContextUsageDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """模型实际返回的上下文用量。"""

    current_tokens = serializers.IntegerField(min_value=0)
    window_tokens = serializers.IntegerField(min_value=1)
    usage_ratio = serializers.FloatField(min_value=0)
    cache_hit_ratio = serializers.FloatField(min_value=0, max_value=1, required=False)
    model_name = serializers.CharField()


class AgentMessageListSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """消息分页。"""

    list = AgentMessageDataSerializer(many=True, help_text="消息列表")
    has_more = serializers.BooleanField(help_text="是否还有更早消息")
    before_seq = serializers.IntegerField(allow_null=True, help_text="本页最早的序号")
    latest_event_sequence = serializers.IntegerField(help_text="已结算消息水位（重连重放用）")
    context = AgentContextUsageDataSerializer(required=False, allow_null=True)


AgentMessageListResponseSerializer = response_serializer(
    "AgentMessageListResponseSerializer", AgentMessageListSerializer,
    data_help_text="会话消息分页", module=__name__,
)


class AgentModelEntrySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """可选模型条目。"""

    provider_key = serializers.CharField(help_text="供应商标识")
    provider_display_name = serializers.CharField(help_text="供应商名称")
    model_name = serializers.CharField(help_text="模型名")
    selection_key = serializers.CharField(help_text="复合选择键")
    display_name = serializers.CharField(help_text="展示名称")
    context_window = serializers.IntegerField(help_text="上下文窗口")
    supports_tools = serializers.BooleanField(help_text="是否支持工具调用")
    input_types = serializers.ListField(child=serializers.CharField(), help_text="支持的输入类型")
    is_default = serializers.BooleanField(help_text="是否默认供应商")


class AgentModelListSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """模型选择器数据。"""

    models = AgentModelEntrySerializer(many=True, help_text="可选模型")
    default_selection = serializers.CharField(help_text="默认选择键")


AgentModelListResponseSerializer = response_serializer(
    "AgentModelListResponseSerializer", AgentModelListSerializer,
    data_help_text="可选模型列表", module=__name__,
)


AgentOperationResponseSerializer = response_serializer(
    "AgentOperationResponseSerializer", data_help_text="操作结果无额外数据", module=__name__,
)


__all__ = [
    "AgentActivityQuerySerializer",
    "AgentArtifactCreateSerializer",
    "AgentArtifactVersionSerializer",
    "AgentAuditQuerySerializer",
    "AgentListQuerySerializer",
    "AgentMcpCreateSerializer",
    "AgentMcpUpdateSerializer",
    "AgentMessageListResponseSerializer",
    "AgentMessagesQuerySerializer",
    "AgentModelListResponseSerializer",
    "AgentOperationResponseSerializer",
    "AgentSearchQuerySerializer",
    "AgentSessionCreateSerializer",
    "AgentSessionDeleteSerializer",
    "AgentSessionListResponseSerializer",
    "AgentSessionResponseSerializer",
    "AgentSessionUpdateSerializer",
    "AgentSkillCreateSerializer",
    "AgentSkillUpdateSerializer",
    "AgentToolActionSerializer",
    "AgentUsageQuerySerializer",
]
