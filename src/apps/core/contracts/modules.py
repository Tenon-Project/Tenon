"""模块 manifest 的类型化契约：权限、路由、WS action、仪表盘、调度、审计与消息规格。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from src.apps.core.contracts.audit_payload import AuditPayloadSchema

if TYPE_CHECKING:
    from src.apps.core.plugin_services.contracts import SystemServiceSpec
    from src.apps.core.guard.contracts import (
        GuardKindSpec,
        ReviewerSourceSpec,
        RiskAssessorSpec,
        ScopeProviderSpec,
    )
    from src.apps.core.guard.registry import GuardBackendRegistration


PermissionRisk = Literal["read", "write", "admin", "danger"]
PermissionMode = Literal["all", "any", "public", "internal"]
ResourceScopeType = Literal["global", "node_group", "node"]
AdmissionClass = Literal["base", "standard", "heavy"]

# 审计注册式 spec 的受控类型

AuditSeverity = Literal["info", "warn", "critical"]
AuditCategory = Literal["operation", "access", "system", "file", "session"]
BusinessLogStreamMode = Literal["none", "fixed", "stdout_stderr"]


@dataclass(frozen=True)
class BusinessLogKindSpec:
    """业务日志类别本地声明规格：由所属模块或插件在 manifest.py 中声明。"""

    owner: str
    kind: str
    label_key: str
    stream_mode: BusinessLogStreamMode = "none"
    allowed_streams: tuple[str, ...] = ()
    filterable_attrs: tuple[str, ...] = ()
    critical_audit: bool = False
    retention_days: int | None = None
    permission_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class PermissionCategorySpec:
    """权限分类规格：模块声明权限树节点（可挂父级与排序）。"""

    id: str
    module_id: str
    label_key: str
    parent_id: str | None = None
    order: int = 100


@dataclass(frozen=True)
class PermissionSpec:
    """权限项规格：模块声明的单个权限码及其风险、依赖与作用域。"""

    code: str
    module_id: str
    label_key: str
    description_key: str = ""
    category_id: str = ""
    risk_level: PermissionRisk = "read"
    # 展示用建议角色；实际默认授权以 permission_manager.default_roles 蓝图节点为准。
    default_roles: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()
    scopes: tuple[ResourceScopeType, ...] = ("global",)
    default_resource_roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class PermissionPresetSpec:
    """权限组预设规格，由模块或插件声明后供权限管理页面消费。"""

    key: str
    module_id: str
    label_key: str
    description_key: str = ""
    permission_codes: tuple[str, ...] = ()
    permission_prefixes: tuple[str, ...] = ()
    risk_levels: tuple[PermissionRisk, ...] = ()
    nodes: tuple[str, ...] = ()
    icon: str = "mdi-shield-key-outline"
    order: int = 100


@dataclass(frozen=True)
class PermissionRequirement:
    """接口/路由的权限要求：模式（all/any/public/internal）与权限码集合。"""

    mode: PermissionMode
    codes: tuple[str, ...] = ()
    reason: str = ""

    @classmethod
    def public(cls, reason: str = "") -> PermissionRequirement:
        """构造公开访问要求（登录即可）。"""
        return cls(mode="public", reason=reason)

    @classmethod
    def internal(cls, reason: str = "") -> PermissionRequirement:
        """构造内部调用要求（不对普通用户开放）。"""
        return cls(mode="internal", reason=reason)

    @classmethod
    def any(cls, *codes: str) -> PermissionRequirement:
        """构造任一权限码满足即可的要求。"""
        return cls(mode="any", codes=tuple(codes))

    @classmethod
    def all(cls, *codes: str) -> PermissionRequirement:
        """构造全部权限码都需满足的要求。"""
        return cls(mode="all", codes=tuple(codes))


@dataclass(frozen=True)
class RouteSpec:
    """路由规格：模块声明的 URL 前缀、路径、方法、权限与并发准入类别。"""

    name: str
    path: str
    methods: tuple[str, ...] = ()
    permission: PermissionRequirement = field(default_factory=PermissionRequirement.public)
    admission_class: AdmissionClass = "standard"


@dataclass(frozen=True)
class WebSocketActionSpec:
    """WebSocket action 规格：命名空间、action、方向、权限与关键标记。"""

    namespace: str
    action: str
    direction: str
    permission: PermissionRequirement = field(default_factory=PermissionRequirement.internal)
    critical: bool = False


@dataclass(frozen=True)
class DashboardProviderSpec:
    """仪表盘 provider 规格：key 与访问权限要求。"""

    key: str
    permission: PermissionRequirement = field(default_factory=PermissionRequirement.public)


@dataclass(frozen=True)
class SchedulerJobSpec:
    """调度任务规格：job_id、权限要求、间隔与目标 worker 队列。"""

    job_id: str
    permission: PermissionRequirement = field(default_factory=PermissionRequirement.internal)
    interval_seconds: int = 0
    worker_queue: str = ""


@dataclass(frozen=True)
class AuditCategorySpec:
    """审计顶层分类规格，决定走哪张表 / 哪个前端 tab。"""

    id: AuditCategory
    label_key: str
    order: int = 100


@dataclass(frozen=True)
class AuditModuleSpec:
    """审计模块规格：一个 app 或插件可注册多个审计模块，对应筛选下拉中的模块项。"""

    id: str
    module_id: str
    label_key: str
    category: AuditCategory = "operation"
    permission_to_view: str = "audit.read"


@dataclass(frozen=True)
class AuditActionSpec:
    """审计动作规格：业务代码写审计时必须传 action_id，publisher 据此校验。

    message_key/message_params_schema 用于描述审计详情的本地化模板和参数形状。
    content 仅作为历史兼容快照，不再作为新 UI 展示的唯一来源。
    """

    id: str
    audit_module_id: str
    module_id: str
    label_key: str
    severity: AuditSeverity = "info"
    sensitive: bool = False
    requires_actor: bool = True
    payload_schema_id: str | None = None
    description_key: str = ""
    message_key: str = ""
    message_params_schema: tuple[str, ...] = ()


@dataclass(frozen=True)
class MessageCategorySpec:
    """站内信分类规格：由宿主模块本地声明，Core 注册表聚合与校验。"""

    id: str
    module_id: str
    label_key: str
    description_key: str = ""
    icon: str = "mdi-bell-outline"
    color: str = "primary"
    order: int = 100
    allow_admin_compose: bool = False


@dataclass(frozen=True)
class MessageTemplateVariableSpec:
    """消息模板变量规格，用于文档、校验与前端变量插入/预览。"""

    name: str
    label_key: str = ""
    example: str = ""
    required: bool = False


@dataclass(frozen=True)
class ChannelTemplateDefaultSpec:
    """渠道默认模板规格：为特定外部渠道（邮件/短信/飞书/企微等）提供默认渲染或映射。"""

    channel_id: str
    format: str = "text"
    title_template: str = ""
    content_template: str = ""
    external_template_code: str = ""
    sign_name: str = ""
    param_mapping: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class MessageTemplateSpec:
    """消息模板规格：由实现业务的宿主模块本地声明，支持按渠道覆写。"""

    key: str
    module_id: str
    category: str
    name_key: str
    title_template: str
    content_template: str
    description_key: str = ""
    default_level: str = "info"
    link_label_template: str = ""
    variables: tuple[MessageTemplateVariableSpec, ...] = ()
    default_channels: tuple[str, ...] = ()
    channel_defaults: tuple[ChannelTemplateDefaultSpec, ...] = ()


@dataclass(frozen=True)
class ModuleManifest:
    """模块 manifest 聚合契约：一个 app/插件在本地声明的全部注册项。"""

    module_id: str
    label: str
    url_prefix: str = ""
    urls_module: str = ""
    permissions: tuple[PermissionSpec, ...] = ()
    permission_categories: tuple[PermissionCategorySpec, ...] = ()
    permission_presets: tuple[PermissionPresetSpec, ...] = ()
    routes: tuple[RouteSpec, ...] = ()
    websocket_actions: tuple[WebSocketActionSpec, ...] = ()
    dashboard_providers: tuple[DashboardProviderSpec, ...] = ()
    scheduler_jobs: tuple[SchedulerJobSpec, ...] = ()
    audit_categories: tuple[AuditCategorySpec, ...] = ()
    audit_modules: tuple[AuditModuleSpec, ...] = ()
    audit_actions: tuple[AuditActionSpec, ...] = ()
    audit_payload_schemas: tuple[AuditPayloadSchema, ...] = ()
    message_categories: tuple[MessageCategorySpec, ...] = ()
    message_templates: tuple[MessageTemplateSpec, ...] = ()
    plugin_services: tuple["SystemServiceSpec", ...] = ()
    guard_kinds: tuple["GuardKindSpec", ...] = ()
    guard_scope_providers: tuple["ScopeProviderSpec", ...] = ()
    guard_reviewer_sources: tuple["ReviewerSourceSpec", ...] = ()
    guard_risk_assessors: tuple["RiskAssessorSpec", ...] = ()
    guard_backends: tuple["GuardBackendRegistration", ...] = ()
    business_log_kinds: tuple[BusinessLogKindSpec, ...] = ()
