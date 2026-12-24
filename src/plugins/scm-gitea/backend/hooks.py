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
    from .settings_validation import validate_public_endpoint_settings

    return validate_public_endpoint_settings(value)


@model(**DATABASE_MODELS_BY_NAME["GiteaUserMapping"])
class _GiteaUserMapping:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaObjectMapping"])
class _GiteaObjectMapping:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaTeamMapping"])
class _GiteaTeamMapping:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaRepositoryBinding"])
class _GiteaRepositoryBinding:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaDesiredMembership"])
class _GiteaDesiredMembership:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaMembershipOutbox"])
class _GiteaMembershipOutbox:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaWebhookDelivery"])
class _GiteaWebhookDelivery:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaCredentialGrant"])
class _GiteaCredentialGrant:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaOAuthUserGrant"])
class _GiteaOAuthUserGrant:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaOAuthAuthorizationState"])
class _GiteaOAuthAuthorizationState:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaSsoTicketNonce"])
class _GiteaSsoTicketNonce:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaSsoAssertion"])
class _GiteaSsoAssertion:
    pass


@model(**DATABASE_MODELS_BY_NAME["GiteaProviderBootstrap"])
class _GiteaProviderBootstrap:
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
    return None


def verify_repository_webhook(request):
    return get_plugin("scm-gitea").verify_repository_webhook(request)


@route(
    path="webhooks/repository",
    methods=["POST"],
    authentication="signed_webhook",
    max_body_bytes=1024 * 1024,
    webhook_verifier=verify_repository_webhook,
)
def repository_webhook(request):
    return get_plugin("scm-gitea").api_repository_webhook(request)


@route(path="sso-ticket", methods=["POST"], required_permission="authenticated")
def issue_sso_ticket(request):
    return get_plugin("scm-gitea").api_issue_sso_ticket(request)


@route(path="sso/rotate-secret", methods=["POST"], required_permission="plugin.scm-gitea.admin")
def rotate_sso_secret(request):
    return get_plugin("scm-gitea").api_rotate_sso_secret(request)


@route(path="sso/exchange", methods=["POST"], required_permission="allowAny")
def exchange_sso_ticket(request):
    return get_plugin("scm-gitea").api_exchange_sso_ticket(request)


@route(path="sso/auth", methods=["GET"], required_permission="allowAny")
def authenticate_gitea_ui(request):
    return get_plugin("scm-gitea").api_authenticate_gitea_ui(request)


@route(path="sso/logout", methods=["POST"], required_permission="allowAny")
def logout_gitea_ui(request):
    return get_plugin("scm-gitea").api_logout_gitea_ui(request)


@event(name="identity.user_sessions_revoked")
def revoke_user_sso_sessions(event):
    return get_plugin("scm-gitea").handle_user_sessions_revoked(event)


@route(path="oauth/application", methods=["POST"], required_permission="plugin.scm-gitea.admin")
def initialize_oauth_application(request):
    return get_plugin("scm-gitea").api_initialize_oauth_application(request)


@route(path="oauth/authorize", methods=["POST"], required_permission="authenticated")
def begin_oauth_authorization(request):
    return get_plugin("scm-gitea").api_begin_oauth_authorization(request)


@route(path="oauth/callback", methods=["GET"], required_permission="allowAny")
def complete_oauth_authorization(request):
    return get_plugin("scm-gitea").api_complete_oauth_authorization(request)


@route(
    path="provider/bootstrap",
    methods=["GET", "POST"],
    required_permission="plugin.scm-gitea.admin",
)
def bootstrap_provider(request):
    return get_plugin("scm-gitea").api_provider_bootstrap(request)


@plugin_api(name="scm.project_delete.inspect", description="Inspect exact project-owned repositories for approval")
def project_delete_inspect(payload):
    from .services.project_delete import ProjectRepositoryRetirement
    return ProjectRepositoryRetirement(plugin=get_plugin("scm-gitea")).inspect(payload)


@plugin_api(name="scm.project_delete.reclaim", description="Retire only exactly approved project-owned repositories")
def project_delete_reclaim(payload):
    from .services.project_delete import ProjectRepositoryRetirement
    return ProjectRepositoryRetirement(plugin=get_plugin("scm-gitea")).reclaim(payload)


@plugin_api(name="scm.repository.create", description="创建或幂等修复调用插件拥有的 Gitea repository")
def repository_create(payload) -> dict[str, object]:
    return get_plugin("scm-gitea").plugin_repository_create(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.repository.get", description="读取调用插件拥有的 repository binding")
def repository_get(payload) -> dict[str, object]:
    return get_plugin("scm-gitea").plugin_repository_get(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.repository.list", description="列出调用插件在项目内拥有的 repository binding")
def repository_list(payload) -> list[dict[str, object]]:
    return get_plugin("scm-gitea").plugin_repository_list(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.repository.archive", description="归档调用插件拥有的 Gitea repository")
def repository_archive(payload) -> dict[str, object]:
    return get_plugin("scm-gitea").plugin_repository_archive(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.credential.issue", description="签发调用插件 Workspace 的短期 Git 凭据")
def credential_issue(payload) -> dict[str, object]:
    return get_plugin("scm-gitea").plugin_credential_issue(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@plugin_api(name="scm.credential.revoke", description="撤销调用插件 Workspace 的 Git 凭据")
def credential_revoke(payload) -> dict[str, object]:
    return get_plugin("scm-gitea").plugin_credential_revoke(
        payload,
        caller_plugin_id=get_caller_plugin_id(),
    )


@audit_action(action="scm.gitea.repository.provision", module="ScmGitea", description="创建或修复 Gitea 仓库")
def _audit_repository_provision():
    pass


@audit_action(action="scm.gitea.repository.archive", module="ScmGitea", description="归档 Gitea 仓库")
def _audit_repository_archive():
    pass


@audit_action(action="scm.gitea.repository.project_delete", module="ScmGitea", description="回收项目专属 Gitea 仓库")
def _audit_repository_project_delete():
    pass


@audit_action(action="scm.gitea.membership.sync", module="ScmGitea", description="同步 Gitea team 成员权限")
def _audit_membership_sync():
    pass


@audit_action(action="scm.gitea.webhook.receive", module="ScmGitea", description="接收并验证 Gitea repository webhook")
def _audit_webhook_receive():
    pass


@audit_action(action="scm.gitea.credential.issue", module="ScmGitea", description="签发 Workspace Git 凭据")
def _audit_credential_issue():
    pass


@audit_action(action="scm.gitea.credential.revoke", module="ScmGitea", description="撤销 Workspace Git 凭据")
def _audit_credential_revoke():
    pass


@audit_action(action="scm.gitea.deploy_key.ensure", module="ScmGitea", description="创建或确认消费者独立的 Gitea Deploy Key")
def _audit_deploy_key_ensure():
    pass


@audit_action(action="scm.gitea.deploy_key.status", module="ScmGitea", description="查询消费者独立的 Gitea Deploy Key 状态")
def _audit_deploy_key_status():
    pass


@audit_action(action="scm.gitea.deploy_key.revoke", module="ScmGitea", description="撤销消费者独立的 Gitea Deploy Key")
def _audit_deploy_key_revoke():
    pass


@audit_action(action="scm.gitea.oauth.application.initialize", module="ScmGitea", description="初始化共享 Gitea OAuth Application")
def _audit_oauth_application_initialize():
    pass


@audit_action(action="scm.gitea.oauth.authorize", module="ScmGitea", description="完成用户 Gitea OAuth 授权")
def _audit_oauth_authorize():
    pass


@audit_action(action="scm.gitea.provider.bootstrap", module="ScmGitea", description="初始化 Gitea Provider 服务账号")
def _audit_provider_bootstrap():
    pass


@audit_action(action="scm.gitea.sso_secret.rotate", module="ScmGitea", description="轮换 Gitea SSO 签名密钥")
def _audit_sso_secret_rotate():
    pass


@scheduler_job(
    id="membership-reconcile",
    schedule={"interval_seconds": 30},
    task_type="scm_gitea.membership_sync",
    payload={"batch_size": 20},
    single_instance=True,
)
def _scheduler_membership_reconcile():
    pass


@scheduler_job(
    id="sso-cleanup",
    schedule={"interval_seconds": 3600},
    task_type="scm_gitea.sso_cleanup",
    payload={"limit": 1000},
    single_instance=True,
)
def _scheduler_sso_cleanup():
    pass


@scheduler_job(
    id="provider-bootstrap-reconcile",
    schedule={"interval_seconds": 60},
    task_type="scm_gitea.provider_bootstrap",
    payload={},
    single_instance=True,
)
def _scheduler_provider_bootstrap_reconcile():
    pass


@scheduler_job(
    id="credential-revocation-reconcile",
    schedule={"interval_seconds": 15},
    task_type="scm_gitea.credential_revocation",
    payload={"batch_size": 20},
    single_instance=True,
)
def _scheduler_credential_revocation_reconcile():
    pass


@scheduler_job(
    id="deploy-key-reconcile",
    schedule={"interval_seconds": 30},
    task_type="scm_gitea.deploy_key",
    payload={"batch_size": 20},
    single_instance=True,
)
def _scheduler_deploy_key_reconcile():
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
    pass
