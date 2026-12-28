"""scm-gitea 插件的宿主注册入口。

集中声明插件向宿主注册的全部能力：plugin_api、HTTP 路由、事件订阅、
前端组件、数据模型、审计动作与调度任务；函数体均为占位，实际语义
由装饰器与宿主注册表承载。
"""

from __future__ import annotations

from src.plugin_sdk.hooks import (
    audit_action,
    event,
    frontend_component,
    model,
    plugin_api,
    route,
    scheduler_job,
)
from src.plugin_sdk.runtime import get_caller_plugin_id, get_plugin

from .model_definitions import DATABASE_MODELS_BY_NAME


@plugin_api(
    "scm.settings.public_endpoint.validate",
    description="验证 Gitea 公共 HTTP/SSH 入口设置",
)
def _validate_public_endpoint_settings(value):
    """校验 Gitea 公共 HTTP/SSH 入口设置。

    Args:
        value: 待校验的设置值。

    Returns:
        设置校验结果。
    """
    from .settings_validation import validate_public_endpoint_settings

    return validate_public_endpoint_settings(value)


@model(**DATABASE_MODELS_BY_NAME["GiteaUserMapping"])
class _GiteaUserMapping:
    """Gitea 用户映射模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaObjectMapping"])
class _GiteaObjectMapping:
    """Gitea 对象（组织等）映射模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaTeamMapping"])
class _GiteaTeamMapping:
    """Gitea 团队映射模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaRepositoryBinding"])
class _GiteaRepositoryBinding:
    """Gitea 仓库绑定模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaDesiredMembership"])
class _GiteaDesiredMembership:
    """期望成员关系模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaMembershipOutbox"])
class _GiteaMembershipOutbox:
    """成员同步 outbox 模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaWebhookDelivery"])
class _GiteaWebhookDelivery:
    """Webhook 投递记录模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaCredentialGrant"])
class _GiteaCredentialGrant:
    """凭据 grant 模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaOAuthUserGrant"])
class _GiteaOAuthUserGrant:
    """OAuth 用户 grant 模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaOAuthAuthorizationState"])
class _GiteaOAuthAuthorizationState:
    """OAuth 授权状态模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaSsoTicketNonce"])
class _GiteaSsoTicketNonce:
    """SSO 票据 nonce 模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaSsoAssertion"])
class _GiteaSsoAssertion:
    """SSO 断言模型注册占位。"""

    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaProviderBootstrap"])
class _GiteaProviderBootstrap:
    """Provider 引导操作模型注册占位。"""

    pass


@frontend_component(
    component_type="page",
    name="GiteaLauncher",
    entry="GiteaLauncher.vue",
    route="/plugins/scm-gitea",
    title="Gitea 代码仓库",
    required_permission="authenticated",
    props={"navigation_role": "source-control"},
)
def _frontend_gitea_launcher():
    """注册 Gitea 代码仓库前端页面组件。

    Returns:
        恒为 ``None``（前端组件由宿主按装饰器声明加载）。
    """
    return None


@frontend_component(
    component_type="page",
    name="GiteaProviderAdmin",
    entry="GiteaProviderAdmin.vue",
    route="/plugins/scm-gitea/provider",
    title="Gitea Provider 管理",
    icon="mdi-source-repository-multiple",
    # 管理配置入口统一走 config_entry（插件管理详情 / 设置中心），不再占用侧边栏菜单
    required_permission="plugin.scm-gitea.admin",
)
def _frontend_gitea_provider_admin():
    """注册 Gitea Provider 管理前端页面组件。

    Returns:
        恒为 ``None``（前端组件由宿主按装饰器声明加载）。
    """
    return None


def verify_repository_webhook(request):
    """校验仓库 Webhook 请求签名，供路由层在处理器前调用。

    Args:
        request: Webhook 请求对象。

    Returns:
        校验结果（由插件实现决定）。
    """
    return get_plugin("scm-gitea").verify_repository_webhook(request)


@route(
    path="webhooks/repository",
    methods=["POST"],
    authentication="signed_webhook",
    max_body_bytes=1024 * 1024,
    webhook_verifier=verify_repository_webhook,
)
def repository_webhook(request):
    """接收 Gitea 仓库 Webhook 投递。

    Args:
        request: Webhook 请求对象。

    Returns:
        插件处理结果。
    """
    return get_plugin("scm-gitea").api_repository_webhook(request)


@route(path="sso-ticket", methods=["POST"], required_permission="authenticated")
def issue_sso_ticket(request):
    """为已登录用户签发 Gitea SSO 票据。

    Args:
        request: SSO 票据签发请求。

    Returns:
        插件签发结果。
    """
    return get_plugin("scm-gitea").api_issue_sso_ticket(request)


@route(path="sso/rotate-secret", methods=["POST"], required_permission="plugin.scm-gitea.admin")
def rotate_sso_secret(request):
    """轮换 Gitea SSO 签名密钥（仅管理员）。

    Args:
        request: 密钥轮换请求。

    Returns:
        插件轮换结果。
    """
    return get_plugin("scm-gitea").api_rotate_sso_secret(request)


@route(path="sso/exchange", methods=["POST"], required_permission="allowAny")
def exchange_sso_ticket(request):
    """兑换 SSO 票据为会话断言。

    Args:
        request: 票据兑换请求。

    Returns:
        插件兑换结果。
    """
    return get_plugin("scm-gitea").api_exchange_sso_ticket(request)


@route(path="sso/auth", methods=["GET"], required_permission="allowAny")
def authenticate_gitea_ui(request):
    """处理 Gitea 原生界面的 SSO 登录入口。

    Args:
        request: SSO 认证请求。

    Returns:
        插件认证结果。
    """
    return get_plugin("scm-gitea").api_authenticate_gitea_ui(request)


@route(path="sso/logout", methods=["POST"], required_permission="allowAny")
def logout_gitea_ui(request):
    """处理 Gitea 原生界面的 SSO 登出并撤销会话。

    Args:
        request: SSO 登出请求。

    Returns:
        插件登出结果。
    """
    return get_plugin("scm-gitea").api_logout_gitea_ui(request)


@event(name="identity.user_sessions_revoked")
def revoke_user_sso_sessions(event):
    """响应宿主的用户会话撤销事件，清理 Gitea 侧派生 SSO 会话。

    Args:
        event: 会话撤销事件对象。

    Returns:
        插件事件处理结果。
    """
    return get_plugin("scm-gitea").handle_user_sessions_revoked(event)


@route(path="oauth/application", methods=["POST"], required_permission="plugin.scm-gitea.admin")
def initialize_oauth_application(request):
    """初始化共享 Gitea OAuth 应用（仅管理员）。

    Args:
        request: OAuth 应用初始化请求。

    Returns:
        插件初始化结果。
    """
    return get_plugin("scm-gitea").api_initialize_oauth_application(request)


@route(path="oauth/authorize", methods=["POST"], required_permission="authenticated")
def begin_oauth_authorization(request):
    """发起用户 Gitea OAuth 授权（PKCE）。

    Args:
        request: 授权发起请求。

    Returns:
        插件授权发起结果。
    """
    return get_plugin("scm-gitea").api_begin_oauth_authorization(request)


@route(path="oauth/callback", methods=["GET"], required_permission="allowAny")
def complete_oauth_authorization(request):
    """完成 OAuth 回调并持久化用户 grant。

    Args:
        request: OAuth 回调请求。

    Returns:
        插件回调处理结果。
    """
    return get_plugin("scm-gitea").api_complete_oauth_authorization(request)


@route(
    path="provider/bootstrap",
    methods=["GET", "POST"],
    required_permission="plugin.scm-gitea.admin",
)
def bootstrap_provider(request):
    """Provider 引导：查询状态或受理管理员引导请求。

    Args:
        request: 引导请求（GET 查询状态 / POST 发起引导）。

    Returns:
        插件引导结果。
    """
    return get_plugin("scm-gitea").api_provider_bootstrap(request)


@plugin_api(name="scm.project_delete.inspect", description="Inspect exact project-owned repositories for approval")
def project_delete_inspect(payload):
    """检查项目独占仓库的不可逆回收范围（供审批前确认）。

    Args:
        payload: 检查请求（含 project_id）。

    Returns:
        可回收仓库快照列表结果。
    """
    from .services.project_delete import ProjectRepositoryRetirement
    return ProjectRepositoryRetirement(plugin=get_plugin("scm-gitea")).inspect(payload)


@plugin_api(name="scm.project_delete.reclaim", description="Retire only exactly approved project-owned repositories")
def project_delete_reclaim(payload):
    """回收经精确审批的项目独占仓库。

    Args:
        payload: 回收请求（含项目、审批与仓库清单）。

    Returns:
        回收结果与进度字典。
    """
    from .services.project_delete import ProjectRepositoryRetirement
    return ProjectRepositoryRetirement(plugin=get_plugin("scm-gitea")).reclaim(payload)


@plugin_api(name="scm.repository.create", description="创建或幂等修复调用插件拥有的 Gitea repository")
def repository_create(payload) -> dict[str, object]:
    """创建或幂等修复调用插件拥有的 Gitea 仓库。

    Args:
        payload: 仓库创建请求。

    Returns:
        仓库绑定视图字典。
    """
    return get_plugin("scm-gitea").plugin_repository_create(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.repository.get", description="读取调用插件拥有的 repository binding")
def repository_get(payload) -> dict[str, object]:
    """读取调用插件拥有的仓库绑定。

    Args:
        payload: 仓库查询请求。

    Returns:
        仓库绑定视图字典。
    """
    return get_plugin("scm-gitea").plugin_repository_get(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.repository.list", description="列出调用插件在项目内拥有的 repository binding")
def repository_list(payload) -> list[dict[str, object]]:
    """列出调用插件在项目内拥有的仓库绑定。

    Args:
        payload: 仓库列表请求。

    Returns:
        仓库绑定视图字典列表。
    """
    return get_plugin("scm-gitea").plugin_repository_list(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.repository.archive", description="归档调用插件拥有的 Gitea repository")
def repository_archive(payload) -> dict[str, object]:
    """归档调用插件拥有的 Gitea 仓库。

    Args:
        payload: 仓库归档请求。

    Returns:
        归档后的仓库绑定视图字典。
    """
    return get_plugin("scm-gitea").plugin_repository_archive(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.credential.issue", description="签发调用插件 Workspace 的短期 Git 凭据")
def credential_issue(payload) -> dict[str, object]:
    """签发调用插件 Workspace 的短期 Git 凭据。

    Args:
        payload: 凭据签发请求。

    Returns:
        凭据信息字典。
    """
    return get_plugin("scm-gitea").plugin_credential_issue(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.credential.revoke", description="撤销调用插件 Workspace 的 Git 凭据")
def credential_revoke(payload) -> dict[str, object]:
    """撤销调用插件 Workspace 的 Git 凭据。

    Args:
        payload: 凭据撤销请求。

    Returns:
        撤销结果字典。
    """
    return get_plugin("scm-gitea").plugin_credential_revoke(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@audit_action(action="scm.gitea.repository.provision", module="ScmGitea", description="创建或修复 Gitea 仓库")
def _audit_repository_provision():
    """注册仓库创建/修复审计动作占位。"""

    pass


@audit_action(action="scm.gitea.repository.archive", module="ScmGitea", description="归档 Gitea 仓库")
def _audit_repository_archive():
    """注册仓库归档审计动作占位。"""

    pass


@audit_action(action="scm.gitea.repository.project_delete", module="ScmGitea", description="回收项目专属 Gitea 仓库")
def _audit_repository_project_delete():
    """注册项目仓库回收审计动作占位。"""

    pass


@audit_action(action="scm.gitea.membership.sync", module="ScmGitea", description="同步 Gitea team 成员权限")
def _audit_membership_sync():
    """注册成员同步审计动作占位。"""

    pass


@audit_action(action="scm.gitea.webhook.receive", module="ScmGitea", description="接收并验证 Gitea repository webhook")
def _audit_webhook_receive():
    """注册 Webhook 接收审计动作占位。"""

    pass


@audit_action(action="scm.gitea.credential.issue", module="ScmGitea", description="签发 Workspace Git 凭据")
def _audit_credential_issue():
    """注册凭据签发审计动作占位。"""

    pass


@audit_action(action="scm.gitea.credential.revoke", module="ScmGitea", description="撤销 Workspace Git 凭据")
def _audit_credential_revoke():
    """注册凭据撤销审计动作占位。"""

    pass


@audit_action(action="scm.gitea.deploy_key.ensure", module="ScmGitea", description="创建或确认消费者独立的 Gitea Deploy Key")
def _audit_deploy_key_ensure():
    """注册 Deploy Key 创建/确认审计动作占位。"""

    pass


@audit_action(action="scm.gitea.deploy_key.status", module="ScmGitea", description="查询消费者独立的 Gitea Deploy Key 状态")
def _audit_deploy_key_status():
    """注册 Deploy Key 状态查询审计动作占位。"""

    pass


@audit_action(action="scm.gitea.deploy_key.revoke", module="ScmGitea", description="撤销消费者独立的 Gitea Deploy Key")
def _audit_deploy_key_revoke():
    """注册 Deploy Key 撤销审计动作占位。"""

    pass


@audit_action(action="scm.gitea.oauth.application.initialize", module="ScmGitea", description="初始化共享 Gitea OAuth Application")
def _audit_oauth_application_initialize():
    """注册 OAuth 应用初始化审计动作占位。"""

    pass


@audit_action(action="scm.gitea.oauth.authorize", module="ScmGitea", description="完成用户 Gitea OAuth 授权")
def _audit_oauth_authorize():
    """注册 OAuth 授权审计动作占位。"""

    pass


@audit_action(action="scm.gitea.provider.bootstrap", module="ScmGitea", description="初始化 Gitea Provider 服务账号")
def _audit_provider_bootstrap():
    """注册 Provider 引导审计动作占位。"""

    pass


@audit_action(action="scm.gitea.sso_secret.rotate", module="ScmGitea", description="轮换 Gitea SSO 签名密钥")
def _audit_sso_secret_rotate():
    """注册 SSO 密钥轮换审计动作占位。"""

    pass


@scheduler_job(
    id="membership-reconcile",
    schedule={"interval_seconds": 30},
    task_type="scm_gitea.membership_sync",
    payload={"batch_size": 20},
    single_instance=True,
)
def _scheduler_membership_reconcile():
    """注册成员关系对账调度任务占位。"""

    pass


@scheduler_job(
    id="sso-cleanup",
    schedule={"interval_seconds": 3600},
    task_type="scm_gitea.sso_cleanup",
    payload={"limit": 1000},
    single_instance=True,
)
def _scheduler_sso_cleanup():
    """注册 SSO 过期数据清理调度任务占位。"""

    pass


@scheduler_job(
    id="provider-bootstrap-reconcile",
    schedule={"interval_seconds": 60},
    task_type="scm_gitea.provider_bootstrap",
    payload={},
    single_instance=True,
)
def _scheduler_provider_bootstrap_reconcile():
    """注册 Provider 引导对账调度任务占位。"""

    pass


@scheduler_job(
    id="credential-revocation-reconcile",
    schedule={"interval_seconds": 15},
    task_type="scm_gitea.credential_revocation",
    payload={"batch_size": 20},
    single_instance=True,
)
def _scheduler_credential_revocation_reconcile():
    """注册凭据撤销 outbox 对账调度任务占位。"""

    pass


@scheduler_job(
    id="deploy-key-reconcile",
    schedule={"interval_seconds": 30},
    task_type="scm_gitea.deploy_key",
    payload={"batch_size": 20},
    single_instance=True,
)
def _scheduler_deploy_key_reconcile():
    """注册 Deploy Key outbox 对账调度任务占位。"""

    pass


@scheduler_job(
    id="workspace-ssh-key-cleanup",
    schedule={"interval_seconds": 60},
    task_type="scm_gitea.workspace_ssh_cleanup",
    payload={"page": 1},
    single_instance=True,
)
def _scheduler_workspace_ssh_key_cleanup():
    """回收到期的宿主专用用户公钥。"""

    pass


@scheduler_job(
    id="pat-revocation-reconcile",
    schedule={"interval_seconds": 30},
    task_type="scm_gitea.pat_revocation",
    payload={"batch_size": 20},
    single_instance=True,
)
def _scheduler_pat_revocation_reconcile():
    """注册 PAT 撤销 outbox 对账调度任务占位。"""

    pass
