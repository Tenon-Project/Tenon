"""Agent 运行时的业务与可观测数据模型。

从 `plugins/agent-core` 的声明式模型重写为标准 Django ORM。迁移时补回了
原来只由插件 SDK 在应用层维持、数据库层**完全没有**的约束：

- **真外键**：原实现里 `session_id` 是 `str` 指向 `Session.id`（int），
  14 张表 `foreign_keys` 全为空，归属校验全靠仓储里"先查会话再查子表"。
  这里改为真正的 `ForeignKey`，孤儿行由数据库兜底。
- **唯一约束**：`(session_id, seq)` 保证消息/事件序号不重复。
- **索引**：按原清单补齐，避免长表查询退化。
- **user scope**：SDK 曾用 `scope.kind=user` 自动加 `WHERE user_id=...`；
  ORM 不会自动做，因此所有读路径必须显式过滤，见各仓储的 docstring。

表名前缀 `agent_`，与宿主 app 命名习惯一致。
"""
from __future__ import annotations

import uuid as _uuid

from django.db import models


class SessionState:
    """会话状态。"""

    OPEN = "open"
    ARCHIVED = "archived"
    DELETED = "deleted"

    ALL = frozenset({OPEN, ARCHIVED, DELETED})


class SessionMode:
    """会话模式。"""

    BUILD = "build"
    PLAN = "plan"

    ALL = frozenset({BUILD, PLAN})


class RunStatus:
    """运行状态机。

    转换关系：
    queued → running → completed / failed / cancelled
    running → waiting_approval → running / failed / cancelled
    """

    QUEUED = "queued"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    ALL = frozenset({QUEUED, RUNNING, WAITING_APPROVAL, COMPLETED, FAILED, CANCELLED})
    TERMINAL = frozenset({COMPLETED, FAILED, CANCELLED})


class ToolCallStatus:
    """工具调用状态机。

    终态判定用于审计聚合与"是否需要推进"的幂等守卫：`denied` 覆盖权限
    拒绝、档位拒绝与审批被拒三类；`timeout` / `cancelled` 与 `failed`
    分开，因为「结果未知、不可自动重试」与「确定失败」的处置方式不同。
    """

    PLANNED = "planned"
    WAITING_APPROVAL = "waiting_approval"
    APPROVED = "approved"
    DENIED = "denied"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"

    ALL = frozenset({
        PLANNED, WAITING_APPROVAL, APPROVED, DENIED, EXECUTING, COMPLETED,
        FAILED, TIMEOUT, CANCELLED,
    })
    TERMINAL = frozenset({COMPLETED, FAILED, DENIED, TIMEOUT, CANCELLED})


class ApprovalStatus:
    """审批状态机。

    挂起审批无限等待人工决策（产品裁决 2026-11-16），无过期终态：
    终态只有批准 / 拒绝 / 取消。
    """

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"

    ALL = frozenset({PENDING, APPROVED, REJECTED, CANCELLED})
    TERMINAL = frozenset({APPROVED, REJECTED, CANCELLED})


class Role:
    """消息角色。"""

    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"

    ALL = frozenset({SYSTEM, USER, ASSISTANT, TOOL})


class ActivityStatus:
    """一次 LLM 请求的结果。"""

    SUCCESS = "success"
    FAILED = "failed"
    RATE_LIMITED = "rate_limited"
    CANCELLED = "cancelled"

    ALL = frozenset({SUCCESS, FAILED, RATE_LIMITED, CANCELLED})


class ActivityPurpose:
    """LLM 请求用途；决定用量统计维度。"""

    CHAT = "chat"
    COMPACT = "compact"
    SUBAGENT = "subagent"
    EDITOR_ASSIST = "editor_assist"
    TERMINAL_AUDIT = "terminal_audit"
    WORKSPACE_AI = "workspace_ai"

    ALL = frozenset({CHAT, COMPACT, SUBAGENT, EDITOR_ASSIST, TERMINAL_AUDIT, WORKSPACE_AI})


class AgentSession(models.Model):
    """一次对话会话。

    归属字段是 `user_id`：**所有读路径都必须显式过滤**，否则会出现跨用户
    读取（SDK 时代靠 `scope.kind=user` 自动加条件，ORM 没有这层保护）。
    """

    id = models.BigAutoField(primary_key=True)
    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="agent_sessions",
        db_column="user_id",
    )
    title = models.CharField("标题", max_length=200, default="")
    state = models.CharField("状态", max_length=20, default=SessionState.OPEN, db_index=True)
    mode = models.CharField("模式", max_length=20, default=SessionMode.BUILD)
    provider_key = models.CharField("供应商", max_length=100, default="", blank=True)
    model_name = models.CharField("模型", max_length=200, default="", blank=True)
    skill_key = models.CharField("技能", max_length=100, default="", blank=True)
    pinned_at = models.DateTimeField("置顶时间", null=True, blank=True, db_index=True)
    fork_source = models.ForeignKey("self",on_delete=models.SET_NULL,null=True,blank=True,related_name="forks")
    fork_source_seq = models.PositiveIntegerField("分叉消息边界",default=0)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    #: 乐观并发版本：每次写入递增，调用方必须带上期望版本。
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_session"
        db_table_comment = "Agent 会话"
        ordering = ["-created_at", "-id"]
        constraints=[models.UniqueConstraint(fields=["user","idempotency_key"],name="uniq_agent_session_user_request")]
        indexes = [
            models.Index(fields=["user", "state", "-created_at"], name="agent_session_user_state_idx"),
            models.Index(fields=["user", "-created_at"], name="agent_session_user_time_idx"),
        ]

    def __str__(self) -> str:
        """会话的显示名。"""
        return f"session:{self.pk}:{self.title[:30]}"


class AgentSessionShare(models.Model):
    """登录后可读、可过期和撤销的会话快照。"""

    id = models.UUIDField(primary_key=True,default=_uuid.uuid4,editable=False)
    session = models.ForeignKey(AgentSession,on_delete=models.CASCADE,related_name="shares")
    owner = models.ForeignKey("user_manager.User",on_delete=models.CASCADE)
    title = models.CharField(max_length=200,default="")
    through_seq = models.PositiveIntegerField(default=0)
    expires_at = models.DateTimeField(db_index=True)
    revoked_at = models.DateTimeField(null=True,blank=True)
    idempotency_key = models.CharField(max_length=128,unique=True)
    creation_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table="agent_session_share"


class AgentSharedMessage(models.Model):
    """只读分享的消息正文，不携带工具动作或审批凭证。"""

    share = models.ForeignKey(AgentSessionShare,on_delete=models.CASCADE,related_name="messages")
    seq = models.PositiveIntegerField()
    role = models.CharField(max_length=20)
    content = models.TextField(default="")

    class Meta:
        db_table="agent_shared_message"
        ordering=["seq","id"]
        constraints=[models.UniqueConstraint(fields=["share","seq"],name="uniq_agent_share_message_seq")]


class AgentRun(models.Model):
    """一次运行：用户发一条消息到收到完整回答的过程。

    用 `seq` 之外还带 `status`，因为流式回答期间会话可能有多轮（工具调用）。

    回答正文只在 `AgentMessage` 里存一份：本表曾同时保存
    `response_redacted`，但没有任何读取方（历史投影、搜索、导出全部走消息
    表），只是每次运行把同一段正文再写一遍。回答内容一律从消息表读。
    """

    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        related_name="runs",
        db_column="session_id",
    )
    request_id = models.CharField("请求标识", max_length=64, default="", blank=True)
    status = models.CharField("状态", max_length=20, default=RunStatus.QUEUED, db_index=True)
    user_message = models.TextField("用户消息", default="", blank=True)
    error_message = models.TextField("错误信息", default="", blank=True)
    token_usage = models.JSONField("token 用量", default=dict, blank=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    started_at = models.DateTimeField("开始时间", null=True, blank=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_run"
        constraints=[models.UniqueConstraint(fields=["session","idempotency_key"],name="uniq_agent_run_session_request")]
        db_table_comment = "Agent 运行"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["session", "status", "-created_at"], name="agent_run_session_status_idx"),
            models.Index(fields=["status", "-created_at"], name="agent_run_status_idx"),
        ]

    def __str__(self) -> str:
        """运行的显示名。"""
        return f"run:{self.pk}:{self.status}"


class AgentMessage(models.Model):
    """会话中的一条消息，也是时间线的唯一权威。

    存储形态对齐主流 agent CLI（OpenCode / ZCode 的 message + part）：
    助手消息的**工具调用与结果内联在 `tool_calls` JSON 里**，不单独建行。
    好处是打开一个会话只查一张表就能渲染完整时间线（含工具卡），刷新后
    工具卡不再消失；坏处是查询与聚合要按 JSON 字段处理，因此审计类
    查询走 `AgentToolCall`（存放所有工具调用的**可聚合**投影）。

    `(session, seq)` 唯一：序号重复会让回放顺序错乱，必须由数据库兜住。
    """

    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        related_name="messages",
        db_column="session_id",
    )
    run = models.ForeignKey(
        AgentRun,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="messages",
        db_column="run_id",
    )
    role = models.CharField("角色", max_length=20)
    content_redacted = models.TextField("脱敏内容", default="", blank=True)
    #: 助手消息内联的工具调用（含参数、结果、状态、风险等级）。前端历史
    #: 投影直接读它渲染工具卡；结构与实时 WS 事件一致，避免两套渲染路径。
    tool_calls = models.JSONField("工具调用", null=True, blank=True)
    tool_call_id = models.CharField("工具调用标识", max_length=100, default="", blank=True)
    seq = models.PositiveIntegerField("序号", default=0)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)

    class Meta:
        db_table = "agent_message"
        db_table_comment = "Agent 会话消息"
        ordering = ["seq", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["session", "seq"], name="uniq_agent_message_session_seq",
            ),
        ]
        indexes = [
            models.Index(fields=["session", "seq"], name="agent_message_session_seq_idx"),
            models.Index(fields=["run"], name="agent_message_run_idx"),
        ]

    def __str__(self) -> str:
        """消息的显示名。"""
        return f"message:{self.pk}:{self.role}"


class AgentToolCall(models.Model):
    """一次工具调用的**可聚合投影**，同时充当工具调用级审计。

    为什么与 `AgentMessage.tool_calls` 并存两份：消息表里的内联结构负责
    「渲染一个会话」，形态是 JSON、无法高效聚合；本表负责「跨会话统计与
    审计筛选」（按用户/会话/风险等级/状态 count、group by）。

    写入范围是**全部工具调用**，不只是走审批的那些——只写审批路径会让
    审计页漏掉所有只读调用，"谁做了什么"只剩一半。权限拒绝与档位拒绝也
    落行（`denied`）：只记成功会把"被挡住的尝试"整段抹掉，而那恰恰是
    安全排查最需要的信息。

    注意 `operation_id` 是 **operation module 里的动作标识**，不是本表主键。
    原实现里 Approval 用 `tool_call_id` 指向它，语义混乱；这里让 Approval
    指向本表主键，`operation_id` 只作为业务标识保留。
    """

    id = models.BigAutoField(primary_key=True)
    run = models.ForeignKey(
        AgentRun,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="tool_calls",
        db_column="run_id",
    )
    #: 归属用户：审计页按它过滤，管理员身份不扩大作用域。
    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="agent_tool_calls",
        db_column="user_id",
    )
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="tool_calls",
        db_column="session_id",
    )
    #: 模型侧的工具调用标识（pydantic_ai 的 `tool_call_id`）。消息表里的
    #: 内联 tool_calls 用它与本行对应，也是审批恢复时的匹配键。
    call_id = models.CharField("调用标识", max_length=100, default="", blank=True)
    operation_id = models.CharField("动作标识", max_length=100, default="", blank=True)
    tool_name = models.CharField("工具名", max_length=100)
    args_redacted = models.JSONField("脱敏参数", default=dict, blank=True)
    result_redacted = models.JSONField("脱敏结果", null=True, blank=True)
    risk_level = models.CharField("风险等级", max_length=20, default="write")
    status = models.CharField(
        "状态", max_length=20, default=ToolCallStatus.PLANNED, db_index=True,
    )
    source_plugin_id = models.CharField("来源模块", max_length=100, default="", blank=True)
    error_message = models.TextField("错误信息", default="", blank=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_tool_call"
        db_table_comment = "Agent 工具调用与审计"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["run", "status"], name="agent_tool_call_run_status_idx"),
            models.Index(fields=["user", "-created_at"], name="agent_tool_call_user_idx"),
            models.Index(fields=["session", "-created_at"], name="agent_tool_call_session_idx"),
            models.Index(fields=["risk_level", "-created_at"], name="agent_tool_call_risk_idx"),
        ]

    def __str__(self) -> str:
        """工具调用的显示名。"""
        return f"tool_call:{self.pk}:{self.tool_name}"


class AgentApproval(models.Model):
    """高危工具的审批请求。

    审批是三层状态机之一（另两层是 ToolCall 与 Run），决策必须与
    tool_call 状态同步推进，否则会出现"已批准但工具仍在等待"。
    """

    id = models.BigAutoField(primary_key=True)
    tool_call = models.ForeignKey(
        AgentToolCall,
        on_delete=models.CASCADE,
        related_name="approvals",
        db_column="tool_call_id",
    )
    run = models.ForeignKey(
        AgentRun,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="approvals",
        db_column="run_id",
    )
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="approvals",
        db_column="session_id",
    )
    #: 审批人；列表查询必须按它过滤，否则会看到他人的待审批。
    approver = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="agent_approvals",
        db_column="approver_user_id",
    )
    status = models.CharField(
        "状态", max_length=20, default=ApprovalStatus.PENDING, db_index=True,
    )
    decision_at = models.DateTimeField("决策时间", null=True, blank=True)
    otp_verified = models.BooleanField("已验证二次验证", default=False)
    reason = models.TextField("理由", default="", blank=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "agent_approval"
        db_table_comment = "Agent 工具审批"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["approver", "status"], name="agent_appr_approver_idx"),
            models.Index(fields=["session", "status"], name="agent_appr_session_idx"),
        ]

    def __str__(self) -> str:
        """审批的显示名。"""
        return f"approval:{self.pk}:{self.status}"


class AgentJob(models.Model):
    """后台任务队列条目（outbox 投影）。"""

    id = models.BigAutoField(primary_key=True)
    owner = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="agent_jobs",
        db_column="owner_id",
    )
    scope = models.CharField("作用域", max_length=50, default="", blank=True)
    status = models.CharField("状态", max_length=20, default="queued", db_index=True)
    retry_count = models.PositiveIntegerField("重试次数", default=0)
    cancel_token = models.CharField("取消令牌", max_length=64, default="", blank=True)
    timeout_seconds = models.PositiveIntegerField("超时秒数", default=300)
    payload = models.JSONField("载荷", default=dict, blank=True)
    result = models.JSONField("结果", null=True, blank=True)
    error_message = models.TextField("错误信息", default="", blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_job"
        db_table_comment = "Agent 后台任务"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["owner", "status", "-created_at"], name="agent_job_owner_status_idx"),
        ]

    def __str__(self) -> str:
        """后台任务的显示名。"""
        return f"job:{self.pk}:{self.status}"


def _default_confirm_modes() -> list[str]:
    """默认允许的确认模式。

    用模块级函数而不是 lambda：Django 迁移序列化器无法序列化 lambda，
    会导致 makemigrations 直接失败。
    """
    return ["approve", "full-auto"]


class AgentRolePermission(models.Model):
    """按角色配置的 Agent 权限规则。

    `role_id` 指向宿主角色表；用 `unique` 保证一个角色只有一份规则。
    """

    id = models.BigAutoField(primary_key=True)
    #: 一个角色只有一份 Agent 权限规则，因此是一对一而非外键。
    role = models.OneToOneField(
        "permission_manager.PermissionGroup",
        on_delete=models.CASCADE,
        related_name="agent_permissions",
        db_column="role_id",
    )
    can_override_confirm_mode = models.BooleanField("可覆盖确认模式", default=False)
    allowed_confirm_modes = models.JSONField(
        "允许的确认模式", default=_default_confirm_modes,
    )
    allowed_node_groups = models.JSONField("允许的集群", default=list)
    allowed_nodes = models.JSONField("允许的节点", default=list)
    allowed_tools = models.JSONField("允许的工具", default=list)
    blocked_tools = models.JSONField("禁止的工具", default=list)
    max_concurrent_sessions = models.PositiveIntegerField("最大并发会话", default=3)
    max_commands_per_hour = models.PositiveIntegerField("每小时最大命令数", default=100)

    class Meta:
        db_table = "agent_role_permission"
        db_table_comment = "Agent 角色权限规则"
        ordering = ["id"]

    def __str__(self) -> str:
        """角色权限规则的显示名。"""
        return f"role_permission:{self.role_id}"


class AgentSkill(models.Model):
    """全局共享或当前用户私有的提示词技能。"""

    id = models.BigAutoField(primary_key=True)
    skill_key = models.CharField("技能标识", max_length=100)
    scope = models.CharField("作用域", max_length=10, choices=(("global", "全局"), ("user", "个人")), default="global")
    owner = models.ForeignKey("user_manager.User", null=True, blank=True, on_delete=models.CASCADE, related_name="agent_skills")
    creation_hash = models.CharField("创建请求摘要", max_length=64, default="", blank=True)
    deleted_at = models.DateTimeField("删除时间", null=True, blank=True)
    display_name = models.CharField("显示名称", max_length=200, default="", blank=True)
    description = models.TextField("描述", default="", blank=True)
    prompt_template = models.TextField("提示词模板", default="", blank=True)
    allowed_tools = models.JSONField("允许的工具", default=list)
    #: 系统内置技能不允许被管理员改删。
    is_system = models.BooleanField("系统内置", default=False)
    enabled = models.BooleanField("启用", default=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_skill"
        db_table_comment = "Agent 技能"
        ordering = ["id"]
        constraints = [
            models.CheckConstraint(condition=models.Q(scope="global", owner__isnull=True) | models.Q(scope="user", owner__isnull=False), name="agent_skill_scope_owner"),
            models.UniqueConstraint(fields=("skill_key",), condition=models.Q(scope="global", deleted_at__isnull=True), name="agent_skill_global_key"),
            models.UniqueConstraint(fields=("owner", "skill_key"), condition=models.Q(scope="user", deleted_at__isnull=True), name="agent_skill_user_key"),
        ]
        indexes = [
            models.Index(fields=["enabled"], name="agent_skill_enabled_idx"),
        ]

    def __str__(self) -> str:
        """技能的显示名。"""
        return f"skill:{self.skill_key}"


class MemoryType:
    """记忆条目的分类（对齐成熟 Agent 的四类语义）。

    Attributes
    ----------
    USER:
        用户是谁：角色、偏好、长期约束。
    FEEDBACK:
        用户对工作方式的纠正与确认（含 why——只有纠正没有原因，
        下次还会犯）。
    PROJECT:
        进行中的工作、目标、非代码可推导的约束；相对日期必须转绝对日期。
    REFERENCE:
        外部资源指针（URL、工单、文档）。
    """

    USER = "user"
    FEEDBACK = "feedback"
    PROJECT = "project"
    REFERENCE = "reference"

    ALL = frozenset({USER, FEEDBACK, PROJECT, REFERENCE})


class AgentMemory(models.Model):
    """跨会话的用户级记忆（按事实分条）。

    为什么按条而不是一个大文档：检索是按相关性挑条注入的——大文档每次
    全量注入会撑爆上下文，且一条过期拖累整篇。

    为什么按用户隔离而不是全局：记忆里是"这个用户怎么工作、这个用户的
    环境长什么样"，跨用户共享等于把 A 的偏好强加给 B。

    防污染约束（写入侧由工具层强制）：
    - 不存仓库本身已记录的东西（代码结构、过往修复、git 历史）
    - 不存只对当前对话有意义的内容
    - 修正/删除走 forget，不是再写一条"之前那条作废了"
    """

    id = models.BigAutoField(primary_key=True)
    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="agent_memories",
        db_column="user_id",
    )
    memory_type = models.CharField("类型", max_length=16, default=MemoryType.PROJECT)
    #: 用户内的稳定 slug；同一 user + name 唯一，覆盖式更新。
    name = models.CharField("标识", max_length=80)
    description = models.CharField("一句话摘要", max_length=300, default="", blank=True)
    content = models.TextField("内容")
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_memory"
        db_table_comment = "Agent 用户记忆"
        ordering = ["-updated_at", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["user", "name"], name="uniq_agent_memory_user_name",
            ),
        ]
        indexes = [
            models.Index(fields=["user", "memory_type"], name="agent_memory_user_type_idx"),
        ]

    def __str__(self) -> str:
        """记忆条目的显示名。"""
        return f"memory:{self.user_id}:{self.name}"


class AgentMcpServer(models.Model):
    """MCP 连接配置（本表只存声明，不保存活动连接）。"""

    id = models.BigAutoField(primary_key=True)
    server_key = models.CharField("连接标识", max_length=100)
    scope = models.CharField("作用域", max_length=10, choices=(("global", "全局"), ("user", "个人")), default="global")
    owner = models.ForeignKey("user_manager.User", null=True, blank=True, on_delete=models.CASCADE, related_name="agent_mcp_servers")
    creation_hash = models.CharField("创建请求摘要", max_length=64, default="", blank=True)
    deleted_at = models.DateTimeField("删除时间", null=True, blank=True)
    display_name = models.CharField("显示名称", max_length=200, default="", blank=True)
    transport_type = models.CharField("传输方式", max_length=50, default="stdio")
    endpoint_url = models.CharField("服务地址", max_length=500, default="", blank=True)
    enabled = models.BooleanField("启用", default=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_mcp_server"
        db_table_comment = "Agent MCP 连接"
        ordering = ["id"]
        constraints = [
            models.CheckConstraint(condition=models.Q(scope="global", owner__isnull=True) | models.Q(scope="user", owner__isnull=False), name="agent_mcp_scope_owner"),
            models.UniqueConstraint(fields=("server_key",), condition=models.Q(scope="global", deleted_at__isnull=True), name="agent_mcp_global_key"),
            models.UniqueConstraint(fields=("owner", "server_key"), condition=models.Q(scope="user", deleted_at__isnull=True), name="agent_mcp_user_key"),
        ]

    def __str__(self) -> str:
        """MCP 连接的显示名。"""
        return f"mcp:{self.server_key}"


class AgentMcpCredential(models.Model):
    """MCP 连接的访问凭据（加密存储，不回显明文）。

    与 `LLMProviderSecret` 同一套加密服务，但以固定逻辑身份参与
    密钥派生，与供应商凭据、插件密钥都不共享派生上下文。连接删除
    时凭据一并删除（`server` 外键 CASCADE）。
    """

    id = models.BigAutoField(primary_key=True)
    server = models.OneToOneField("AgentMcpServer", on_delete=models.CASCADE, related_name="credential")
    encrypted_value = models.TextField("加密值")
    key_version = models.PositiveIntegerField("密钥版本", default=0)
    value_fingerprint = models.CharField("明文指纹", max_length=64, blank=True, default="")
    header_name = models.CharField("请求头名", max_length=100, default="Authorization")
    header_prefix = models.CharField("请求头前缀", max_length=32, default="Bearer")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_mcp_credential"
        db_table_comment = "Agent MCP 连接凭据"

    def __str__(self) -> str:
        """MCP 凭据的显示名。"""
        return f"mcp-credential:{self.server_id}"


class AgentOperationModule(models.Model):
    """外部模块注册的工具能力清单。

    `source_plugin_id` 标识提供方；本表是 Agent 侧的能力投影，
    不含插件内部实现。
    """

    id = models.BigAutoField(primary_key=True)
    module_id = models.CharField("模块标识", max_length=100, unique=True)
    source_plugin_id = models.CharField("来源模块", max_length=100, default="", blank=True)
    display_name = models.CharField("显示名称", max_length=200, default="", blank=True)
    description = models.TextField("描述", default="", blank=True)
    operations = models.JSONField("动作清单", default=list)
    enabled = models.BooleanField("启用", default=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    registered_at = models.DateTimeField("注册时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_operation_module"
        db_table_comment = "Agent 操作模块注册"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["enabled"], name="agent_op_module_enabled_idx"),
            models.Index(fields=["source_plugin_id"], name="agent_op_module_source_idx"),
        ]

    def __str__(self) -> str:
        """操作模块的显示名。"""
        return f"op_module:{self.module_id}"


class AgentArtifact(models.Model):
    """会话产物（临时文件）。

    对象存 S3存储，本表只存元数据与对象键。`expires_at` 到期后由清理任务
    删除对象与行。
    """

    id = models.BigAutoField(primary_key=True)
    artifact_uuid = models.CharField("产物标识", max_length=64, unique=True)
    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="agent_artifacts",
        db_column="user_id",
    )
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="artifacts",
        db_column="session_id",
    )
    file_name = models.CharField("文件名", max_length=255)
    virtual_path = models.CharField(
        "会话内虚拟路径",
        max_length=255,
        default="",
        blank=True,
        help_text="Agent 工作区文件在会话内的相对路径；空串表示扁平上传（用户直传等）",
    )
    object_key = models.CharField("对象键", max_length=500, unique=True)
    content_type = models.CharField("内容类型", max_length=120, default="application/octet-stream")
    size_bytes = models.PositiveBigIntegerField("大小", default=0)
    sha256 = models.CharField("内容指纹", max_length=64, default="", blank=True)
    status = models.CharField("状态", max_length=20, default="pending", db_index=True)
    expires_at = models.DateTimeField("过期时间", null=True, blank=True, db_index=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_artifact"
        db_table_comment = "Agent 会话产物"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["user", "status"], name="agent_artifact_user_status_idx"),
            models.Index(fields=["session", "status"], name="agent_art_session_idx"),
            models.Index(fields=["status", "expires_at"], name="agent_artifact_expiry_idx"),
        ]
        constraints = [
            # 会话工作区内的路径唯一：同一会话不允许两条**有效**记录占同一个
            # 虚拟路径。只约束 Agent 写入且处于 pending/ready 的行——failed、
            # deleted、expired 行不占路径（否则一次上传失败就永久投毒该路径），
            # 用户直传的扁平文件（virtual_path 为空）也不受影响。
            models.UniqueConstraint(
                fields=["session", "virtual_path"],
                condition=models.Q(
                    session__isnull=False,
                    virtual_path__gt="",
                    status__in=("pending", "ready"),
                ),
                name="agent_artifact_session_path_uq",
            ),
        ]

    def __str__(self) -> str:
        """会话产物的显示名。"""
        return f"artifact:{self.artifact_uuid}"


class AgentActivity(models.Model):
    """每次 LLM 请求一行——所有用量统计的唯一来源。

    为什么单独一张表而不是从消息表推导：子代理、压缩摘要、行内补全、
    终端审计都会发请求但不产生"会话消息"，从消息表统计会漏掉它们；
    而计费口径必须覆盖全部真实调用。
    """

    id = models.BigAutoField(primary_key=True)
    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="agent_activities",
        db_column="user_id",
    )
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="activities",
        db_column="session_id",
    )
    run = models.ForeignKey(
        AgentRun,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="activities",
        db_column="run_id",
    )
    purpose = models.CharField("用途", max_length=32, default=ActivityPurpose.CHAT, db_index=True)
    provider_key = models.CharField("供应商", max_length=100, default="", db_index=True)
    model_name = models.CharField("模型", max_length=200, default="", db_index=True)
    connector_id = models.CharField("协议", max_length=100, default="", blank=True)
    input_tokens = models.PositiveIntegerField("输入 token", default=0)
    output_tokens = models.PositiveIntegerField("输出 token", default=0)
    cached_tokens = models.PositiveIntegerField("缓存命中 token", default=0)
    cache_creation_tokens = models.PositiveIntegerField("缓存写入 token", default=0)
    reasoning_tokens = models.PositiveIntegerField("推理 token", default=0)
    duration_ms = models.PositiveIntegerField("耗时毫秒", default=0)
    #: 首个 token 的到达耗时；-1 表示上游未提供可信的首字边界。
    first_token_ms = models.IntegerField("首字毫秒", default=-1)
    streamed = models.BooleanField("流式", default=False)
    status = models.CharField("状态", max_length=20, default=ActivityStatus.SUCCESS)
    error_class = models.CharField("错误类别", max_length=64, default="", blank=True)
    #: 成本是**估算**（由定价表推算），不是账单；`cost_estimated` 标记这一点。
    estimated_cost = models.DecimalField(
        "估算成本", max_digits=18, decimal_places=8, default=0,
    )
    cost_estimated = models.BooleanField("成本为估算", default=True)
    client_ip = models.CharField("来源 IP", max_length=45, default="", blank=True)
    request_finished_at=models.DateTimeField("请求完成时间",null=True,blank=True)
    request_started_at=models.DateTimeField("请求发起时间",null=True,blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)

    class Meta:
        db_table = "agent_activity"
        db_table_comment = "Agent LLM 请求用量"
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["user", "-created_at"], name="agent_activity_user_time_idx"),
            models.Index(fields=["provider_key", "-created_at"], name="agent_act_provider_idx"),
            models.Index(fields=["model_name", "-created_at"], name="agent_activity_model_time_idx"),
            models.Index(fields=["purpose", "-created_at"], name="agent_act_purpose_idx"),
            models.Index(fields=["session"], name="agent_activity_session_idx"),
        ]

    def __str__(self) -> str:
        """用量活动行的显示名。"""
        return f"activity:{self.pk}:{self.provider_key}/{self.model_name}"


class AgentAuditBlock(models.Model):
    """内容寻址的正文块。

    参照 llama-swap：会话正文按消息边界切块、压缩、哈希去重后存对象存储。
    累积上下文每轮重发时只新增新块，已存块靠 `sha256` 命中复用，因此
    `refcount` 是"有多少条审计记录引用这个块"。

    为什么独立成表而不是把正文塞进 `AgentAuditRecord`：
    同一条消息在后续每轮请求里都会再次出现，直接存会让存储量随轮次平方增长。
    """

    id = models.BigAutoField(primary_key=True)
    sha256 = models.CharField("内容哈希", max_length=64, unique=True)
    original_bytes = models.PositiveBigIntegerField("原始字节", default=0)
    compressed_bytes = models.PositiveBigIntegerField("压缩字节", default=0)
    storage_key = models.CharField("对象键", max_length=500, default="", blank=True)
    #: 引用计数：删除审计记录时递减，归零才真正删对象。
    refcount = models.PositiveIntegerField("引用计数", default=0)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "agent_audit_block"
        db_table_comment = "Agent 审计正文块（内容寻址）"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["refcount"], name="agent_audit_block_refcount_idx"),
            models.Index(fields=["created_at"], name="agent_audit_block_created_idx"),
        ]

    def __str__(self) -> str:
        """正文块的显示名。"""
        return f"block:{self.sha256[:12]}:{self.compressed_bytes}B"


class AgentAuditRecord(models.Model):
    """一次请求的审计记录，与 `AgentActivity` 一对一。

    活动行记"花了多少"，审计行记"说了什么"——两者保留期不同：
    活动行通常长期保留（计费与趋势），正文按合规要求定期删除。
    """

    id = models.BigAutoField(primary_key=True)
    activity = models.OneToOneField(
        AgentActivity,
        on_delete=models.CASCADE,
        related_name="audit_record",
        db_column="activity_id",
    )
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_records",
        db_column="session_id",
    )
    request_id = models.CharField("请求标识", max_length=64, default="", blank=True)
    #: 请求/响应正文对应的块哈希；为空表示该侧没有内容。
    #:
    #: 单块时就是该块的哈希；多块时这里存「清单哈希」（对块列表再哈希），
    #: 完整清单在 `request_blocks` / `response_blocks` 里。
    request_hash = models.CharField("请求块哈希", max_length=64, default="", blank=True)
    response_hash = models.CharField("响应块哈希", max_length=64, default="", blank=True)
    #: 块哈希清单。分开存的原因：清理时必须逐个释放引用，靠单个哈希字段
    #: 无法反解出多块场景下的全部块，会导致对象永远不被删除。
    request_blocks = models.JSONField("请求块清单", default=list, blank=True)
    response_blocks = models.JSONField("响应块清单", default=list, blank=True)
    request_bytes = models.PositiveBigIntegerField("请求原始字节", default=0)
    response_bytes = models.PositiveBigIntegerField("响应原始字节", default=0)
    #: 本次记录实际新增的存储量（压缩后）；去重命中时为 0。
    stored_bytes = models.PositiveBigIntegerField("新增存储字节", default=0)
    #: 因去重复用而节省的字节数，用于展示去重收益。
    shared_bytes = models.PositiveBigIntegerField("复用字节", default=0)
    complete = models.BooleanField("完整", default=False)
    retention_expires_at = models.DateTimeField("保留到期", null=True, blank=True, db_index=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)

    class Meta:
        db_table = "agent_audit_record"
        db_table_comment = "Agent 会话审计记录"
        ordering = ["id"]
        indexes = [
            models.Index(fields=["session", "-created_at"], name="agent_audit_record_session_idx"),
            models.Index(fields=["retention_expires_at"], name="agent_arec_retention_idx"),
        ]

    def __str__(self) -> str:
        """审计记录的显示名。"""
        return f"audit_record:{self.pk}"


class AgentUsageRollup(models.Model):
    """小时级用量聚合，供趋势图快速读取。

    直接扫 `AgentActivity` 画一年的趋势图会全表扫描，因此按
    （小时, 供应商, 模型, 用途, 用户）预聚合；`unique` 保证重跑折叠幂等。
    """

    id = models.BigAutoField(primary_key=True)
    bucket_start = models.DateTimeField("小时桶", db_index=True)
    provider_key = models.CharField("供应商", max_length=100, default="", blank=True)
    model_name = models.CharField("模型", max_length=200, default="", blank=True)
    purpose = models.CharField("用途", max_length=32, default="", blank=True)
    user_id = models.IntegerField("用户", default=0, db_index=True)
    requests = models.PositiveIntegerField("请求数", default=0)
    input_tokens = models.PositiveBigIntegerField("输入 token", default=0)
    output_tokens = models.PositiveBigIntegerField("输出 token", default=0)
    cached_tokens = models.PositiveBigIntegerField("缓存 token", default=0)
    cost = models.DecimalField("成本", max_digits=18, decimal_places=8, default=0)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_usage_rollup"
        db_table_comment = "Agent 用量小时聚合"
        ordering = ["-bucket_start"]
        constraints = [
            models.UniqueConstraint(
                fields=["bucket_start", "provider_key", "model_name", "purpose", "user_id"],
                name="uniq_agent_usage_rollup_bucket",
            ),
        ]
        indexes = [
            models.Index(fields=["-bucket_start", "purpose"], name="agent_rollup_bucket_idx"),
        ]

    def __str__(self) -> str:
        """用量聚合行的显示名。"""
        return f"rollup:{self.bucket_start:%Y%m%d%H}:{self.model_name}"


class AgentModelPricing(models.Model):
    """模型定价目录，用于估算成本。

    刻意与外部目录（models.dev）解耦：手工维护为主，`source` 标记来源，
    生产环境不因外部服务不可用而失效。
    """

    id = models.BigAutoField(primary_key=True)
    model_name = models.CharField("模型", max_length=200, unique=True)
    provider_key = models.CharField("供应商", max_length=100, default="", blank=True)
    input_per_million = models.DecimalField(
        "输入单价/百万 token", max_digits=18, decimal_places=8, default=0,
    )
    output_per_million = models.DecimalField(
        "输出单价/百万 token", max_digits=18, decimal_places=8, default=0,
    )
    cache_read_per_million = models.DecimalField(
        "缓存读取单价/百万 token", max_digits=18, decimal_places=8, default=0,
    )
    currency = models.CharField("币种", max_length=8, default="USD")
    #: manual = 手工维护；synced = 从外部目录同步。
    source = models.CharField("来源", max_length=16, default="manual")
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_model_pricing"
        db_table_comment = "Agent 模型定价目录"
        ordering = ["model_name"]

    def __str__(self) -> str:
        """定价条目的显示名。"""
        return f"pricing:{self.model_name}"


class GoalStatus:
    """持久目标的生命周期。

    与 `RunStatus` 的区别：run 是"一次问答"，goal 是"一件要做完的事"。
    一个 goal 可以跨多次 run、跨会话、跨用户回来继续处理。
    """

    ACTIVE = "active"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    ABANDONED = "abandoned"

    ALL = frozenset({ACTIVE, COMPLETED, BLOCKED, ABANDONED})
    TERMINAL = frozenset({COMPLETED, ABANDONED})


class SubagentStatus:
    """子代理的生命周期。

    对齐成熟 Agent 的"生命周期管理"：不只创建，还能追加任务、发消息、
    中断、回收。
    """

    PENDING = "pending"
    RUNNING = "running"
    WAITING = "waiting"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    ALL = frozenset({PENDING, RUNNING, WAITING, COMPLETED, FAILED, CANCELLED})
    TERMINAL = frozenset({COMPLETED, FAILED, CANCELLED})


class QuestionStatus:
    """提问的生命周期。

    `DEFERRED` 是异步提问的关键状态：Agent 问了但**不等**，继续做别的；
    用户回答后再回来修正。这正是用户要求的"无论用户是否回答都先做"。
    """

    PENDING = "pending"
    DEFERRED = "deferred"
    ANSWERED = "answered"
    EXPIRED = "expired"
    CANCELLED = "cancelled"

    ALL = frozenset({PENDING, DEFERRED, ANSWERED, EXPIRED, CANCELLED})
    #: 已经有结论（无论有没有答案）。
    SETTLED = frozenset({ANSWERED, EXPIRED, CANCELLED})


class BackgroundTaskStatus:
    """后台执行任务的状态。"""

    RUNNING = "running"
    WAITING_INPUT = "waiting_input"
    EXITED = "exited"
    FAILED = "failed"
    TERMINATED = "terminated"

    ALL = frozenset({RUNNING, WAITING_INPUT, EXITED, FAILED, TERMINATED})
    TERMINAL = frozenset({EXITED, FAILED, TERMINATED})


class AgentGoal(models.Model):
    """持久目标：跨多次运行追踪"这件要做完的事"。

    为什么需要独立于 `AgentRun`：用户说"帮我把集群升级到 2.0"，这件事会
    跨几十轮对话、可能跨天。run 只能表达"这一轮问答"，会话结束后没人知道
    任务到底完成没有。

    `consumed_*` 字段是**已用量**而不是余额：预算改动时余额会跳，已用量
    永远单调递增，做进度展示更可靠。
    """

    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        related_name="goals",
        db_column="session_id",
    )
    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="agent_goals",
        db_column="user_id",
    )
    objective = models.TextField("目标")
    status = models.CharField(
        "状态", max_length=20, default=GoalStatus.ACTIVE, db_index=True,
    )
    #: 完成判定标准由用户/模型显式写下，避免"感觉做完了"。
    success_criteria = models.TextField("完成标准", default="", blank=True)
    blocked_reason = models.TextField("阻塞原因", default="", blank=True)
    #: 预算上限；0 表示不限。
    budget_tokens = models.PositiveBigIntegerField("token 预算", default=0)
    budget_seconds = models.PositiveIntegerField("时间预算（秒）", default=0)
    budget_cost_micros = models.PositiveBigIntegerField("费用预算（微单位）", default=0)
    #: 已用量（单调递增）。
    consumed_tokens = models.PositiveBigIntegerField("已用 token", default=0)
    consumed_seconds = models.PositiveIntegerField("已用秒数", default=0)
    consumed_cost_micros = models.PositiveBigIntegerField("已用费用", default=0)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField(
        "幂等键", max_length=128, null=True, blank=True, unique=True,
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_goal"
        db_table_comment = "Agent 持久目标"
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["user", "status"], name="agent_goal_user_status_idx"),
            models.Index(fields=["session", "status"], name="agent_goal_session_idx"),
        ]

    def __str__(self) -> str:
        """持久目标的显示名。"""
        return f"goal:{self.pk}:{self.status}"

    def budget_exhausted(self) -> str:
        """检查预算是否已耗尽。

        Returns
        -------
        str
            耗尽的原因（`tokens` / `seconds` / `cost`）；未耗尽返回空串。
        """
        if self.budget_tokens and self.consumed_tokens >= self.budget_tokens:
            return "tokens"
        if self.budget_seconds and self.consumed_seconds >= self.budget_seconds:
            return "seconds"
        if self.budget_cost_micros and self.consumed_cost_micros >= self.budget_cost_micros:
            return "cost"
        return ""


class AgentSubagentProfile(models.Model):
    """系统共享或用户私有的子智能体配置。"""

    scope=models.CharField("作用域",max_length=10,choices=(("system","系统"),("user","用户")))
    owner=models.ForeignKey("user_manager.User",null=True,blank=True,on_delete=models.CASCADE,related_name="agent_subagent_profiles")
    name=models.CharField("名称",max_length=80)
    description=models.CharField("描述",max_length=1000,default="",blank=True)
    color=models.CharField("颜色",max_length=12,default="yellow")
    provider_key=models.CharField("供应商",max_length=100,default="",blank=True)
    model_name=models.CharField("模型",max_length=200,default="",blank=True)
    thinking_mode=models.CharField("思考级别",max_length=12,default="auto")
    tool_mode=models.CharField("工具范围",max_length=10,default="all")
    allowed_tools=models.JSONField("可用工具",default=list,blank=True)
    system_prompt=models.TextField("系统提示词",default="",blank=True)
    inject_instructions=models.BooleanField("注入指令文档",default=True)
    enabled=models.BooleanField("启用",default=True)
    builtin_key=models.CharField("内置角色",max_length=32,null=True,blank=True,unique=True)
    version=models.PositiveIntegerField("版本",default=1)
    idempotency_key=models.CharField("请求标识",max_length=64,null=True,blank=True,unique=True)
    creation_hash=models.CharField("创建内容摘要",max_length=64,default="",blank=True)
    deleted_at=models.DateTimeField("删除时间",null=True,blank=True)
    created_at=models.DateTimeField("创建时间",auto_now_add=True)
    updated_at=models.DateTimeField("更新时间",auto_now=True)

    class Meta:
        db_table="agent_subagent_profile"
        constraints=[
            models.CheckConstraint(condition=(models.Q(scope="system",owner__isnull=True)|models.Q(scope="user",owner__isnull=False)),name="agent_profile_scope_owner"),
            models.UniqueConstraint(fields=["scope","name"],condition=models.Q(scope="system",deleted_at__isnull=True),name="agent_profile_system_name"),
            models.UniqueConstraint(fields=["owner","name"],condition=models.Q(scope="user",deleted_at__isnull=True),name="agent_profile_user_name"),
        ]


class AgentInstructionDocument(models.Model):
    """系统级和用户级 AGENTS.md 的持久化内容。"""

    scope=models.CharField("作用域",max_length=10,choices=(("system","系统"),("user","用户")))
    owner=models.ForeignKey("user_manager.User",null=True,blank=True,on_delete=models.CASCADE,related_name="agent_instruction_documents")
    content=models.TextField("内容",default="",blank=True)
    version=models.PositiveIntegerField("版本",default=1)
    updated_at=models.DateTimeField("更新时间",auto_now=True)

    class Meta:
        db_table="agent_instruction_document"
        constraints=[
            models.CheckConstraint(condition=(models.Q(scope="system",owner__isnull=True)|models.Q(scope="user",owner__isnull=False)),name="agent_document_scope_owner"),
            models.UniqueConstraint(fields=["scope"],condition=models.Q(scope="system"),name="agent_document_system"),
            models.UniqueConstraint(fields=["owner"],condition=models.Q(scope="user"),name="agent_document_user"),
        ]


#: 回答基础风格选项。键集合固定；`default` 表示不附加风格指令。
AGENT_BASE_STYLE_DEFAULT="default"
AGENT_BASE_STYLES=(
    ("default","默认"),
    ("professional","专业可靠"),
    ("friendly","亲和友善"),
    ("blunt","直言不讳"),
    ("whimsical","天马行空"),
    ("efficient","高效务实"),
    ("sarcastic","吐槽达人"),
)

#: 三档强度选项（亲切程度 / 热情程度 / 表情符号 / 可视化回答共用）。
AGENT_PREFERENCE_LEVEL_DEFAULT="default"
AGENT_PREFERENCE_LEVELS=(
    ("default","默认"),
    ("enhanced","增强"),
    ("reduced","减弱"),
)

#: 标题和列表选项。
AGENT_HEADER_LIST_STYLES=(
    ("default","默认"),
    ("concise","简洁"),
)


class AgentUserPreference(models.Model):
    """每个用户的 Agent 个性化设置（回答风格与悬浮按钮等界面偏好）。

    为什么用显式列而不是 JSON：字段集合固定且逐项有枚举语义，显式列
    配合 ChoiceField 白名单可以把未知字段挡在序列化层，避免自由 JSON
    把提示词注入面扩大。每用户一行，`user` 唯一约束兜底并发首建。
    """

    user=models.OneToOneField("user_manager.User",on_delete=models.CASCADE,related_name="agent_preference",verbose_name="用户")
    base_style=models.CharField("基础风格和语气",max_length=16,choices=AGENT_BASE_STYLES,default=AGENT_BASE_STYLE_DEFAULT)
    warmth=models.CharField("亲切程度",max_length=16,choices=AGENT_PREFERENCE_LEVELS,default=AGENT_PREFERENCE_LEVEL_DEFAULT)
    enthusiasm=models.CharField("热情程度",max_length=16,choices=AGENT_PREFERENCE_LEVELS,default=AGENT_PREFERENCE_LEVEL_DEFAULT)
    emoji_usage=models.CharField("表情符号",max_length=16,choices=AGENT_PREFERENCE_LEVELS,default=AGENT_PREFERENCE_LEVEL_DEFAULT)
    visual_answers=models.CharField("可视化回答",max_length=16,choices=AGENT_PREFERENCE_LEVELS,default=AGENT_PREFERENCE_LEVEL_DEFAULT)
    headers_lists=models.CharField("标题和列表",max_length=16,choices=AGENT_HEADER_LIST_STYLES,default="default")
    custom_instructions=models.TextField("自定义指令",default="",blank=True)
    show_dock=models.BooleanField("显示悬浮按钮",default=True)
    updated_at=models.DateTimeField("更新时间",auto_now=True)

    class Meta:
        db_table="agent_user_preference"
        verbose_name="Agent 个性化设置"
        verbose_name_plural="Agent 个性化设置"

    def __str__(self) -> str:
        """个性化设置的显示名。"""
        return f"preference:{self.pk}:{self.user_id}"


class AgentSubagent(models.Model):
    """子代理：一个有独立角色与提示词的执行单元。

    为什么用表而不是内存对象：子代理可能跑几分钟到几小时，进程重启后
    必须能恢复"它在做什么、做到哪了"。内存对象在重启后只剩一个空 run。

    角色与提示词存在表里而不是硬编码：不同子代理需要不同视角——审查者
    要挑错、执行者要动手、调研者要广搜。硬编码一种视角等于只有一种视角。
    """

    id = models.BigAutoField(primary_key=True)
    #: 派生该子代理的运行；会话级委派（无运行上下文）时为空。
    parent_run = models.ForeignKey(
        AgentRun,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="subagents",
        db_column="parent_run_id",
    )
    parent_session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        related_name="subagents",
        db_column="parent_session_id",
    )
    #: 子代理自己的会话；便于把它的完整轨迹单独查看。
    child_session = models.ForeignKey(
        AgentSession,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="as_subagent",
        db_column="child_session_id",
    )
    role_key = models.CharField("角色标识", max_length=64, default="general")
    role_prompt = models.TextField("角色提示词", default="", blank=True)
    task = models.TextField("委派任务")
    status = models.CharField(
        "状态", max_length=20, default=SubagentStatus.PENDING, db_index=True,
    )
    result_redacted = models.TextField("结果摘要", default="", blank=True)
    error_message = models.TextField("错误信息", default="", blank=True)
    #: 给该子代理的 token 上限；0 表示不限。
    budget_tokens = models.PositiveBigIntegerField("token 上限", default=0)
    consumed_tokens = models.PositiveBigIntegerField("已用 token", default=0)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_subagent"
        db_table_comment = "Agent 子代理"
        ordering = ["id"]
        indexes = [
            models.Index(
                fields=["parent_run", "status"], name="agent_subagent_run_idx",
            ),
            models.Index(
                fields=["parent_session", "status"], name="agent_subagent_parent_idx",
            ),
        ]

    def __str__(self) -> str:
        """子代理的显示名。"""
        return f"subagent:{self.pk}:{self.role_key}:{self.status}"


class AgentQuestion(models.Model):
    """向用户提出的结构化问题。

    两种模式共存：
    - **阻塞**（`deferred=False`）：Agent 停下来等答案。适合"要操作哪台节点"
      这种不定就没法继续的情况。
    - **异步**（`deferred=True`）：Agent 先按当前最佳判断继续做，用户回答后
      再回头修正那一处。适合"这个参数值你更想要 A 还是 B"——先选个合理的
      往下走，用户改主意了再调整。

    存表的原因：异步提问的答案可能在**几小时后**才到，那时原 run 已经结束；
    只有落库才能在后续 run 里读到"用户当时怎么答的"。
    """

    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        related_name="questions",
        db_column="session_id",
    )
    run = models.ForeignKey(
        AgentRun,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="questions",
        db_column="run_id",
    )
    request_id = models.CharField("请求标识", max_length=64, unique=True)
    questions = models.JSONField("问题清单", default=list)
    answers = models.JSONField("回答", default=dict, blank=True)
    status = models.CharField(
        "状态", max_length=20, default=QuestionStatus.PENDING, db_index=True,
    )
    #: True 表示异步提问：Agent 不等，先继续。
    deferred = models.BooleanField("异步提问", default=False)
    #: 异步提问时 Agent 先行采用的假设，便于用户对照修正。
    assumed_answer = models.JSONField("先行假设", default=dict, blank=True)
    expires_at = models.DateTimeField("过期时间", null=True, blank=True, db_index=True)
    answered_at = models.DateTimeField("回答时间", null=True, blank=True)
    #: 附加信息；`consumed=True` 表示答案已注入过上下文，不再重复注入。
    metadata = models.JSONField("元数据", default=dict, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)

    class Meta:
        db_table = "agent_question"
        db_table_comment = "Agent 结构化提问"
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["session", "status"], name="agent_question_session_idx"),
            models.Index(fields=["status", "expires_at"], name="agent_question_expiry_idx"),
        ]

    def __str__(self) -> str:
        """提问的显示名。"""
        return f"question:{self.pk}:{self.status}"


class AgentBackgroundTask(models.Model):
    """后台执行的长任务（命令会话）。

    为什么需要它：`command_execute` 是"提交并返回 task_uuid"，查询靠轮询。
    但真实运维里经常需要"起一个长命令，之后往里输入（如确认提示）、
    中途看输出、必要时终止"——那需要可交互的会话，不是一次性任务。

    `external_session_id` 是节点侧会话标识；本表只做宿主侧的投影。
    `output_cursor` 记录已读到的位置，避免每次把全部输出重发。
    """

    id = models.BigAutoField(primary_key=True)
    session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        related_name="background_tasks",
        db_column="session_id",
    )
    run = models.ForeignKey(
        AgentRun,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="background_tasks",
        db_column="run_id",
    )
    node = models.ForeignKey(
        "node_manager.Node",
        on_delete=models.CASCADE,
        related_name="agent_background_tasks",
        db_column="node_id",
    )
    external_session_id = models.CharField("节点会话标识", max_length=128, default="", blank=True)
    command = models.TextField("命令")
    status = models.CharField(
        "状态", max_length=20, default=BackgroundTaskStatus.RUNNING, db_index=True,
    )
    #: 已读到的输出位置（字符偏移），用于增量读取。
    output_cursor = models.PositiveBigIntegerField("输出游标", default=0)
    output_redacted = models.TextField("输出", default="", blank=True)
    exit_code = models.IntegerField("退出码", null=True, blank=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "agent_background_task"
        db_table_comment = "Agent 后台执行任务"
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["session", "status"], name="agent_bgtask_session_idx"),
            models.Index(fields=["node", "status"], name="agent_bgtask_node_idx"),
        ]

    def __str__(self) -> str:
        """后台执行任务的显示名。"""
        return f"bgtask:{self.pk}:{self.status}"


class AgentInbox(models.Model):
    """跨会话消息队列。

    为什么需要它：一个 Agent 要能给"另一个会话"发消息（转交任务、催进度、
    通知结果），也要能读别的会话上下文。直接改对方会话的消息表会让两条
    时间线错乱——对方的重放游标、seq 都会跳。

    因此跨会话通信走独立队列：发送方写一条待处理消息，接收方在自己的
    下一轮运行里去取。这样两边的时间线各自线性，且天然可审计。
    """

    id = models.BigAutoField(primary_key=True)
    target_session = models.ForeignKey(
        AgentSession,
        on_delete=models.CASCADE,
        related_name="inbox",
        db_column="target_session_id",
    )
    #: 来源会话；为空表示来自系统或用户直接输入。
    source_session = models.ForeignKey(
        AgentSession,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="outbox",
        db_column="source_session_id",
    )
    source_run = models.ForeignKey(
        AgentRun,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="sent_messages",
        db_column="source_run_id",
    )
    content = models.TextField("内容")
    #: 是否已投递（被目标会话取走）。
    delivered = models.BooleanField("已投递", default=False, db_index=True)
    delivered_at = models.DateTimeField("投递时间", null=True, blank=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True, db_index=True)

    class Meta:
        db_table = "agent_inbox"
        db_table_comment = "Agent 跨会话消息"
        ordering = ["id"]
        indexes = [
            models.Index(
                fields=["target_session", "delivered"], name="agent_inbox_target_idx",
            ),
        ]

    def __str__(self) -> str:
        """跨会话消息的显示名。"""
        return f"inbox:{self.pk}:{self.delivered}"


class AgentHostOperation(models.Model):
    """宿主副作用操作的持久执行回执，不保存命令或文件正文。

    `heartbeat_at` 是执行期间的心跳：执行进程被杀（或面板在
    `execute()` 期间重启）时终态更新永不发生，回执会永远停在
    running。查询侧把心跳停滞超过阈值的 running 行判为已死——
    否则该幂等键会被永久锁死，同键请求只能得到"未确认"。
    """

    user = models.ForeignKey("user_manager.User", on_delete=models.SET_NULL, null=True, related_name="agent_host_operations")
    operation = models.CharField("操作", max_length=32)
    idempotency_key = models.CharField("请求标识", max_length=96)
    request_hash = models.CharField("请求摘要", max_length=64)
    status = models.CharField("状态", max_length=16, choices=(("running", "执行中"), ("succeeded", "成功"), ("failed", "失败")), default="running")
    result = models.JSONField("回执", default=dict)
    created_at = models.DateTimeField("开始时间", auto_now_add=True)
    finished_at = models.DateTimeField("结束时间", null=True)
    heartbeat_at = models.DateTimeField("心跳时间", null=True)

    class Meta:
        db_table = "agent_host_operation"
        constraints = [models.UniqueConstraint(fields=("user", "operation", "idempotency_key"), name="agent_host_operation_request")]


__all__ = [
    "AgentHostOperation",
    "ActivityPurpose",
    "ActivityStatus",
    "AgentActivity",
    "AgentApproval",
    "AgentArtifact",
    "AgentAuditBlock",
    "AgentAuditRecord",
    "AgentBackgroundTask",
    "AgentGoal",
    "AgentInbox",
    "AgentInstructionDocument",
    "AgentJob",
    "AgentMcpServer",
    "AgentMcpCredential",
    "AgentMemory",
    "AgentMessage",
    "AgentModelPricing",
    "AgentOperationModule",
    "AgentQuestion",
    "AgentRolePermission",
    "AgentRun",
    "AgentSession",
    "AgentSessionShare",
    "AgentSharedMessage",
    "AgentSkill",
    "AgentSubagent",
    "AgentSubagentProfile",
    "AgentToolCall",
    "AgentUsageRollup",
    "AgentUserPreference",
    "ApprovalStatus",
    "BackgroundTaskStatus",
    "GoalStatus",
    "MemoryType",
    "QuestionStatus",
    "Role",
    "RunStatus",
    "SessionMode",
    "SessionState",
    "SubagentStatus",
    "ToolCallStatus",
]
