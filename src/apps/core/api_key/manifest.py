"""api_key 模块清单（外部 API 凭据 / MCP 通道授权）。

声明 URL 前缀、权限路由、审计动作。OAuth AS（``/api/oauth/*``）与
well-known 元数据是全局公共端点，挂在 ``Tenon/urls.py`` 静态
入口，不纳入本 manifest 的 ``url_prefix`` 聚合。
"""
from __future__ import annotations

from src.apps.core.api_key.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
)

MODULE_MANIFEST = ModuleManifest(
    module_id="api_key",
    label="外部 API 凭据",
    url_prefix="api/api_keys/",
    urls_module="src.apps.core.api_key.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec(
            "api-key-list",
            "api/api_keys/",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("openapi.key.manage"),
        ),
        RouteSpec(
            "api-key-detail",
            "api/api_keys/<uuid:key_id>",
            methods=("GET",),
            permission=PermissionRequirement.any("openapi.key.manage"),
        ),
        RouteSpec(
            "api-key-calls",
            "api/api_keys/calls/<uuid:key_id>",
            methods=("GET",),
            permission=PermissionRequirement.any("openapi.key.manage"),
        ),
        RouteSpec(
            "api-key-rotate",
            "api/api_keys/rotate/<uuid:key_id>",
            methods=("POST",),
            permission=PermissionRequirement.any("openapi.key.manage"),
        ),
        RouteSpec(
            "api-key-revoke",
            "api/api_keys/revoke/<uuid:key_id>",
            methods=("POST",),
            permission=PermissionRequirement.any("openapi.key.manage"),
        ),
        RouteSpec(
            "api-key-grant",
            "api/api_keys/grants/",
            methods=("POST",),
            # 自授权窄端点：登录身份即可，不依赖 manageOpenApi（用户自己的
            # 非 MCP 通道必须有获取 2FA grant 的能力）。安全边界收口在
            # service：请求者=执行主体（self 授权）、TOTP 严格验证（无
            # trust window）、工具必须在主体目录内。internal 表示无对应
            # 权限码（先例 node_manager 的节点上报/run_scheduler）。
            permission=PermissionRequirement.internal("登录用户自授权 2FA grant 签发"),
        ),
    ),
    # operation 分类由 audit 模块拥有并注册（唯一声明处）；本模块只引用，
    # 不得重复声明，否则注册表 validate() 会报 DUP_AUDIT_CATEGORY。
    audit_categories=(),
    audit_modules=(
        AuditModuleSpec(
            id="api_key.credential",
            module_id="api_key",
            label_key="audit.module.apiKeyCredential",
            category="operation",
            permission_to_view="openapi.key.manage",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="api_key.create",
            audit_module_id="api_key.credential",
            module_id="api_key",
            label_key="audit.action.apiKeyCreate",
            severity="warning",
            sensitive=True,
            message_key="audit.content.apiKeyCreate",
            message_params_schema=("client_id", "risk_max", "subject_user_id"),
        ),
        AuditActionSpec(
            id="api_key.rotate",
            audit_module_id="api_key.credential",
            module_id="api_key",
            label_key="audit.action.apiKeyRotate",
            severity="critical",
            sensitive=True,
            message_key="audit.content.apiKeyRotate",
            message_params_schema=("client_id",),
        ),
        AuditActionSpec(
            id="api_key.revoke",
            audit_module_id="api_key.credential",
            module_id="api_key",
            label_key="audit.action.apiKeyRevoke",
            severity="critical",
            sensitive=True,
            message_key="audit.content.apiKeyRevoke",
            message_params_schema=("client_id",),
        ),
        AuditActionSpec(
            id="api_key.grant_issue",
            audit_module_id="api_key.credential",
            module_id="api_key",
            label_key="audit.action.apiKeyGrantIssue",
            severity="warning",
            sensitive=True,
            message_key="audit.content.apiKeyGrantIssue",
            message_params_schema=("grant_jti", "tool_name", "subject_user_id"),
        ),
    ),
)
