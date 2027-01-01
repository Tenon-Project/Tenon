from src.apps.core.contracts.modules import (
    MessageCategorySpec,
    MessageTemplateSpec,
    MessageTemplateVariableSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.auth.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="auth",
    label="认证",
    url_prefix="api/auth/",
    urls_module="src.apps.auth.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec("auth", "api/auth/", permission=PermissionRequirement.public("认证入口自行校验"), admission_class="base"),
        RouteSpec("node-ca", "api/auth/node/ca", methods=("GET",), permission=PermissionRequirement.public("节点 CA 公钥只读发现"), admission_class="base"),
        RouteSpec("node-enroll", "api/auth/node/enroll", methods=("POST",), permission=PermissionRequirement.public("节点一次性引导注册")),
        RouteSpec("node-renew-cert", "api/auth/node/renew-cert", methods=("POST",), permission=PermissionRequirement.internal("Go 网关内部密钥校验")),
        RouteSpec("node-method-policies", "api/auth/node/method-policies", methods=("GET",), permission=PermissionRequirement.internal("Go 网关内部密钥校验"), admission_class="base"),
    ),
    scheduler_jobs=(
        # 会话撤销事件补投：通过 identity 事件总线重推 pending 的
        # user_sessions_revoked 事件（幂等键保留成功记录 24h）。
        SchedulerJobSpec(
            "auth.dispatch_user_session_revocations",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
    message_categories=(
        MessageCategorySpec(
            id="security",
            module_id="auth",
            label_key="messages.categories.security",
            icon="mdi-shield-alert-outline",
            color="warning",
            order=50,
            allow_admin_compose=True,
        ),
    ),
    message_templates=(
        MessageTemplateSpec(
            key="auth.verify_code",
            module_id="auth",
            category="security",
            name_key="messages.templates.authVerifyCode",
            title_template="安全验证码",
            content_template="您的验证码为 {code}，{expire_minutes} 分钟内有效，请勿泄露给他人。",
            default_level="info",
            variables=(
                MessageTemplateVariableSpec("code", example="482910", required=True),
                MessageTemplateVariableSpec("expire_minutes", example="5", required=True),
            ),
        ),
    ),
)
