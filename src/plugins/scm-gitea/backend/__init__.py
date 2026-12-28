"""SCM Gitea 插件后端入口。

本模块承载 ``scm-gitea`` 插件的宿主集成：注册后台 worker 任务、SCM
Provider 能力路由，并装配仓库、成员、凭据、deploy key 与 SSO 各控制面。
"""

from __future__ import annotations

import re
import time

from src.plugin_sdk import Log, PluginService
from src.plugin_sdk.errors import PluginUnavailableError, PluginValidationError
from src.plugin_sdk.request import load_request
from src.plugin_sdk.response import (
    api_fail,
    api_success,
    empty_response,
    redirect_with_host_cookie,
)

from .client import DEFAULT_API_BASE_URL, GiteaApiError, GiteaClient
from .services.public_endpoint import deployment_gitea_public_base_path

try:
    from . import hooks as _hooks  # noqa: F401
except ImportError:
    if str(__package__ or "").startswith("plugins."):
        raise
    _hooks = None


_plugin_instance: "ScmGiteaPlugin | None" = None
SERVICE_SECRET_NAMESPACE_SETTING = "service_secret_namespace"
SERVICE_SECRET_KEY_SETTING = "service_secret_key"
DEFAULT_SERVICE_SECRET_NAMESPACE = "service"
DEFAULT_SERVICE_SECRET_KEY = "gitea-service-token"
COMPLETED_BOOTSTRAP_STATE = "completed"
SERVICE_TOKEN_REPAIR_PURPOSE = "gitea_provider_service_token_repair"


def _membership_sync_worker(payload=None):
    """批量处理成员同步 Outbox 条目。"""
    if _plugin_instance is None:
        raise RuntimeError("scm-gitea plugin is not loaded")
    from .services.membership import MembershipService
    from .services.membership_outbox import MembershipOutboxWorker
    from .services.membership_credentials import MembershipCredentialService
    from src.plugin_sdk.time import system_now

    data = {} if payload is None else payload
    if type(data) is not dict or set(data) - {'batch_size'}:
        raise ValueError('membership worker payload fields are invalid')
    raw_batch_size = data.get("batch_size", 20)
    if type(raw_batch_size) is not int:
        raise ValueError("batch_size must be an integer")
    batch_size = raw_batch_size
    if batch_size < 1 or batch_size > 100:
        raise ValueError("batch_size must be between 1 and 100")
    store = _plugin_instance._data_repository()
    worker = MembershipOutboxWorker(
        store=store,
        membership_service=MembershipService(
            client=_plugin_instance.build_client(),
            store=store,
        ),
        revoke_credentials=MembershipCredentialService(
            store=store, now=system_now,
            dispatch=lambda task, data, key: _plugin_instance.host_enqueue_task('default', task, data, idempotency_key=key),
            audit=lambda content: _plugin_instance.write_audit(_plugin_instance.host_get_system_audit_user_id(), 'scm.gitea.credential.revoke', 'ScmGitea', content),
        ).revoke,
    )
    completed = 0
    retried = 0
    for _ in range(batch_size):
        result = worker.process_one()
        if result["status"] == "idle":
            break
        if result["status"] == "completed":
            completed += 1
        elif result["status"] == "retry":
            retried += 1
    return {"completed": completed, "retried": retried}


def _credential_revocation_worker(payload=None):
    """处理凭据撤销 outbox 条目。

    Args:
        payload: 可选，含 batch_size（默认 20）。

    Returns:
        处理统计。
    """
    if _plugin_instance is None:
        raise RuntimeError("scm-gitea plugin is not loaded")
    from .services.credential import CredentialService
    from .services.credential_outbox import CredentialRevocationOutboxWorker

    raw_batch_size = (payload or {}).get("batch_size", 20)
    if isinstance(raw_batch_size, bool):
        raise ValueError("batch_size must be an integer")
    batch_size = int(raw_batch_size)
    if batch_size < 1 or batch_size > 100:
        raise ValueError("batch_size must be between 1 and 100")
    store = _plugin_instance._data_repository()
    worker = CredentialRevocationOutboxWorker(
        store=store,
        revoke_grant=CredentialService(
            client=_plugin_instance.build_client(),
            store=store,
        ).revoke,
    )
    completed = 0
    retried = 0
    for _ in range(batch_size):
        result = worker.process_one()
        if result["status"] == "idle":
            break
        if result["status"] == "completed":
            completed += 1
        elif result["status"] == "retry":
            retried += 1
    return {"completed": completed, "retried": retried}


def _workspace_ssh_cleanup_worker(payload=None):
    """短批回收过期 Workspace SSH 公钥，限流时延时从当前位置续跑。"""
    from src.plugin_sdk.data import DataQuery, DataSort, PageDTO
    from src.plugin_sdk.errors import PluginRateLimitError

    if _plugin_instance is None:
        raise RuntimeError("scm-gitea plugin is not loaded")
    data = {} if payload is None else payload
    if type(data) is not dict or set(data) - {"page", "offset", "key_page", "user_id", "lane"}:
        raise ValueError("workspace SSH cleanup payload is invalid")
    number, offset, key_page = data.get("page", 1), data.get("offset", 0), data.get("key_page", 1)
    user_id, lane = data.get("user_id"), data.get("lane", 0)
    if (type(number) is not int or not 1 <= number <= 2000
            or type(offset) is not int or not 0 <= offset < 20
            or type(key_page) is not int or not 1 <= key_page <= 20
            or (user_id is not None and (type(user_id) is not int or user_id < 1))
            or (key_page != 1 and user_id is None)
            or type(lane) is not int or lane not in (0, 1)):
        raise ValueError("workspace SSH cleanup cursor is invalid")
    service = _plugin_instance._workspace_ssh_session_service(create_secret=False)
    if service is None:
        return {"completed": 0, "failed": 0}
    directory = _plugin_instance.ctx.data.repository("GiteaUserMapping")

    def read_page(page_number):
        """读取用户目录映射的指定页并校验返回结构。"""
        result = directory.list(DataQuery(
            ordering=(DataSort("id"),), page=page_number, page_size=20, select=("user_id",),
        ))
        if type(result) is not PageDTO or type(result.total) is not int or result.total < 0:
            raise ValueError("workspace SSH cleanup directory is invalid")
        return result

    page = read_page(number)
    if number == 1 and set(data) <= {"page"}:
        # 周期调度每分钟只启动一个用户目录页，不能为 N 页用户每分钟
        # 再启动一条 N 页请求链。目录总数变化时重算，稳定目录每轮遍历
        # 全部页；既有 page>1 任务和带游标的续跑仍处理其指定页。
        page_count = max(1, min(2000, (page.total + 19) // 20))
        number = int(time.time()) // 60 % page_count + 1
        if number != 1:
            page = read_page(number)
    # 若前序新增/删除映射使 offset 对应用户改变，重新扫描本页而不将
    # 旧公钥页码应用于新用户；轮转会再次覆盖跨页移动的映射。
    if user_id is not None and (offset >= len(page.records) or page.records[offset].fields["user_id"] != user_id):
        offset, key_page, user_id = 0, 1, None
    completed = failed = 0
    remaining = 10  # 留出至少 2/3 的宿主 30 次/10s 网络窗口给其他业务。
    delay = 11
    throttled = False
    while offset < len(page.records) and remaining >= 2:
        current = page.records[offset].fields["user_id"]
        if current != user_id:
            # 用户目录变化时不得把上一用户的 key_page 用于其他用户。
            user_id, key_page = current, 1
        try:
            count, next_key_page, used = service.cleanup_user_step(
                user_id, page=key_page, request_budget=remaining,
            )
            completed += count
            remaining -= used
            if next_key_page is not None:
                key_page = next_key_page
                continue
        except PluginRateLimitError as error:
            delay = max(delay, error.retry_after or 0)
            throttled = True
            break  # 部分 DELETE 可能成功；重读当前页保证幂等、不遗漏。
        except GiteaApiError as error:
            if error.status_code != 404:
                failed += 1
            remaining = 0  # 异常路径上的已用预算未知，下批再处理其他用户。
        except (PermissionError, ValueError, LookupError):
            failed += 1
            remaining = 0
        offset += 1
        user_id, key_page = None, 1
    deferred = offset < len(page.records)
    if deferred:
        if user_id is None:
            user_id = page.records[offset].fields["user_id"]
        # 双 lane 允许同一游标在当前投递 ACK 前成功持久化续跑；重复的待
        # 执行补偿任务可合并，但不会把本次续跑与自身合并。凭据仅在真实
        # Gitea 页面重新核验后删除，旧周期或重复游标也是安全的。
        next_lane = 1 - lane
        _plugin_instance.host_enqueue_task("default", "scm_gitea.workspace_ssh_cleanup",
            {"page": number, "offset": offset, "key_page": key_page, "user_id": user_id, "lane": next_lane},
            delay_seconds=delay,
            coalesce_key=f"workspace-ssh-cleanup:{number}:{offset}:{key_page}:{user_id}:{next_lane}")
    if throttled:
        Log.warning(f"scm-gitea workspace SSH key cleanup deferred by rate limit for {delay}s")
    if failed:
        Log.warning(f"scm-gitea workspace SSH key cleanup failed for {failed} users on page {page.page}")
    return {"completed": completed, "failed": failed, "deferred": deferred, "throttled": throttled}


def _deploy_key_worker(payload=None):
    """处理 deploy key 创建、撤销与到期回收条目。

    Args:
        payload: 可选，含 batch_size（默认 20）。

    Returns:
        处理统计。
    """
    if _plugin_instance is None:
        raise RuntimeError("scm-gitea plugin is not loaded")
    from datetime import datetime, timezone
    from .services.deploy_key import DeployKeyOutboxWorker, DeployKeyService

    if payload is not None and (type(payload) is not dict or set(payload) - {'batch_size'}):
        raise ValueError('deploy key worker payload is invalid')
    raw_batch_size = (payload or {}).get("batch_size", 20)
    if type(raw_batch_size) is not int:
        raise ValueError("batch_size must be an integer")
    batch_size = raw_batch_size
    if batch_size < 1 or batch_size > 100:
        raise ValueError("batch_size must be between 1 and 100")
    store = _plugin_instance._data_repository()
    store.requeue_deploy_key_expiry_checks(datetime.now(timezone.utc), limit=batch_size)
    worker = DeployKeyOutboxWorker(
        store=store,
        deploy_key_service=DeployKeyService(
            client=_plugin_instance.build_client(),
            store=store,
        ),
    )
    completed = 0
    retried = 0
    for _ in range(batch_size):
        result = worker.process_one()
        if result["status"] == "idle":
            break
        if result["status"] == "completed":
            completed += 1
        elif result["status"] == "retry":
            retried += 1
    return {"completed": completed, "retried": retried}


def _pat_revocation_worker(payload=None):
    """处理 PAT 撤销 outbox 条目。

    Args:
        payload: 可选，含 batch_size（默认 20）。

    Returns:
        处理统计。
    """
    if _plugin_instance is None:
        raise RuntimeError("scm-gitea plugin is not loaded")
    from .services.pat_fallback import PatFallbackService, PatRevocationOutboxWorker

    raw_batch_size = (payload or {}).get("batch_size", 20)
    if isinstance(raw_batch_size, bool):
        raise ValueError("batch_size must be an integer")
    batch_size = int(raw_batch_size)
    if batch_size < 1 or batch_size > 100:
        raise ValueError("batch_size must be between 1 and 100")
    store = _plugin_instance._data_repository()
    allow_fallback = _plugin_instance.get_setting("allow_pat_fallback", False) is True
    raw_ttl = _plugin_instance.get_setting("pat_ttl_seconds", 600)
    ttl_seconds = int(raw_ttl) if not isinstance(raw_ttl, bool) else 600
    worker = PatRevocationOutboxWorker(
        store=store,
        pat_service=PatFallbackService(
            client=_plugin_instance.build_client(),
            store=store,
            allow_fallback=allow_fallback,
            ttl_seconds=ttl_seconds,
        ),
    )
    completed = 0
    retried = 0
    for _ in range(batch_size):
        result = worker.process_one()
        if result["status"] == "idle":
            break
        if result["status"] == "completed":
            completed += 1
        elif result["status"] == "retry":
            retried += 1
    return {"completed": completed, "retried": retried}


def _sso_cleanup_worker(payload=None):
    """清理过期 SSO 票据/断言与 OAuth PKCE 状态及其 SecretRef。"""
    import time
    from datetime import datetime, timezone

    if _plugin_instance is None:
        raise RuntimeError("scm-gitea plugin is not loaded")
    raw_limit = (payload or {}).get("limit", 1000)
    if isinstance(raw_limit, bool):
        raise ValueError("limit must be an integer")
    limit = int(raw_limit)
    if limit < 1 or limit > 5000:
        raise ValueError("limit must be between 1 and 5000")
    store = _plugin_instance._data_repository()
    result = store.cleanup_sso(now=int(time.time()), limit=limit)
    oauth_states = store.list_oauth_authorization_states_for_cleanup(
        now=datetime.now(timezone.utc),
        limit=limit,
    )
    deleted = 0
    for state in oauth_states:
        try:
            _plugin_instance._delete_oauth_secret_ref(state["secret_ref"])
            store.delete_oauth_authorization_state(
                state["id"],
                secret_ref=state["secret_ref"],
            )
            deleted += 1
        except (KeyError, LookupError, RuntimeError, ValueError):
            Log.warning("scm-gitea OAuth PKCE cleanup could not delete one SecretRef")
    return {**result, "oauth_states": len(oauth_states), "oauth_secrets_deleted": deleted}


def _provider_bootstrap_worker(payload=None):
    """处理 Provider 引导操作；未指定 operation_id 时批量对账。"""
    from datetime import datetime, timezone

    if _plugin_instance is None:
        raise RuntimeError("scm-gitea plugin is not loaded")
    data = payload or {}
    if not isinstance(data, dict) or set(data) - {"operation_id"}:
        raise ValueError("provider bootstrap payload is invalid")
    worker = _plugin_instance._provider_bootstrap_worker_service()
    operation_id = str(data.get("operation_id") or "")
    if operation_id:
        operation_ids = (operation_id,)
    else:
        operation_ids = _plugin_instance._data_repository().list_bootstrap_operation_ids_for_reconcile(
            now=datetime.now(timezone.utc),
            limit=20,
        )
    completed = 0
    pending = 0
    for item in operation_ids:
        result = worker.process(item)
        if result is None:
            pending += 1
            continue
        if result.get("state") == "completed":
            completed += 1
        else:
            pending += 1
        try:
            operation = _plugin_instance._data_repository().get_bootstrap_operation(item)
            _plugin_instance.write_audit(
                int(operation["requested_by_user_id"]),
                "scm.gitea.provider.bootstrap",
                "ScmGitea",
                (
                    f"operation_id={item} state={result.get('state')} "
                    f"attempts={result.get('attempts')}"
                ),
            )
        except (KeyError, LookupError, RuntimeError, TypeError, ValueError):
            Log.warning("scm-gitea provider bootstrap audit failed")
    return {"completed": completed, "pending": pending}


class ScmGiteaPlugin(PluginService):
    """SCM Gitea 插件服务：托管仓库、成员、凭据与 SSO 的宿主集成入口。"""

    plugin_id = "scm-gitea"
    plugin_name = "Gitea SCM Provider"
    version = "0.1.0"
    author = "Tenon"
    description = "通过受控 Gitea API 管理代码仓库、成员权限、Webhook 和凭据。"

    def on_load(self):
        """加载时注册 worker 任务与 SCM Provider 能力路由。"""
        global _plugin_instance
        _plugin_instance = self
        self.host_register_worker_handler(
            "scm_gitea.membership_sync",
            _membership_sync_worker,
        )
        self.host_register_worker_handler(
            "scm_gitea.credential_revocation",
            _credential_revocation_worker,
        )
        self.host_register_worker_handler(
            "scm_gitea.deploy_key",
            _deploy_key_worker,
        )
        self.host_register_worker_handler(
            "scm_gitea.workspace_ssh_cleanup",
            _workspace_ssh_cleanup_worker,
        )
        self.host_register_worker_handler(
            "scm_gitea.pat_revocation",
            _pat_revocation_worker,
        )
        self.host_register_worker_handler(
            "scm_gitea.sso_cleanup",
            _sso_cleanup_worker,
        )
        self.host_register_worker_handler(
            "scm_gitea.provider_bootstrap",
            _provider_bootstrap_worker,
        )
        self.host_register_scm_provider({
            'training.repository.create': lambda payload, caller: self.plugin_repository_create(payload, caller_plugin_id=caller, training_managed=True),
            'training.repository.get': lambda payload, caller: self._repository_control_plane(caller, training_managed=True).get_training_snapshot(payload),
            'training.membership.directory': lambda payload, caller: self.plugin_membership_directory(payload, caller_plugin_id=caller, training_managed=True),
            'training.membership.progress': lambda payload, caller: self.plugin_membership_progress(payload, caller_plugin_id=caller, training_managed=True),
            'training.membership.change': lambda payload, caller: self.plugin_membership_change(payload, caller_plugin_id=caller, training_managed=True),
            'project.directory': lambda payload, caller: self.plugin_project_directory(payload, caller_plugin_id=caller),
            'membership.progress': lambda payload, caller: self.plugin_membership_progress(payload, caller_plugin_id=caller),
            'repository.capabilities': lambda payload, caller: self.plugin_repository_capabilities(payload, caller_plugin_id=caller),
            "membership.directory": lambda payload, caller: self.plugin_membership_directory(payload, caller_plugin_id=caller),
            "membership.change": lambda payload, caller: self.plugin_membership_change(
                payload, caller_plugin_id=caller,
            ),
            "project.web_entry": lambda payload, caller: self.plugin_project_web_entry(
                payload,
                caller_plugin_id=caller,
            ),
            "repository.create": lambda payload, caller: self.plugin_repository_create(
                payload,
                caller_plugin_id=caller,
            ),
            "repository.get": lambda payload, caller: self.plugin_repository_get(
                payload,
                caller_plugin_id=caller,
            ),
            "repository.list": lambda payload, caller: self.plugin_repository_list(
                payload,
                caller_plugin_id=caller,
            ),
            "repository.archive": lambda payload, caller: self.plugin_repository_archive(
                payload,
                caller_plugin_id=caller,
            ),
            "repository.branches": lambda payload, caller: self.plugin_repository_branches(
                payload,
                caller_plugin_id=caller,
            ),
            "repository.commits": lambda payload, caller: self.plugin_repository_commits(
                payload,
                caller_plugin_id=caller,
            ),
            "repository.tree": lambda payload, caller: self.plugin_repository_tree(
                payload,
                caller_plugin_id=caller,
            ),
            "repository.file": lambda payload, caller: self.plugin_repository_file(
                payload,
                caller_plugin_id=caller,
            ),
            "training.snapshot.key.policy": lambda payload, caller: self._deploy_key_control_plane(caller, training_snapshot=True).policy(payload),
            "training.snapshot.key.ensure": lambda payload, caller: self._deploy_key_control_plane(caller, training_snapshot=True).ensure(payload),
            "training.snapshot.key.status": lambda payload, caller: self._deploy_key_control_plane(caller, training_snapshot=True).status(payload),
            "training.snapshot.key.revoke": lambda payload, caller: self._deploy_key_control_plane(caller, training_snapshot=True).revoke(payload),
            "credential.deploy_key.ensure": lambda payload, caller: self.plugin_deploy_key_ensure(
                payload,
                caller_plugin_id=caller,
            ),
            'credential.deploy_key.policy': lambda payload, caller: self._deploy_key_control_plane(caller).policy(payload),
            "credential.deploy_key.status": lambda payload, caller: self.plugin_deploy_key_status(
                payload,
                caller_plugin_id=caller,
            ),
            "credential.deploy_key.revoke": lambda payload, caller: self.plugin_deploy_key_revoke(
                payload,
                caller_plugin_id=caller,
            ),
            "training.credential.git_identity": lambda payload, caller: self.plugin_git_author_identity(
                payload, caller_plugin_id=caller,
            ),
            "training.credential.user_ssh.ensure": lambda payload, caller: self.plugin_user_ssh_key(
                payload,caller_plugin_id=caller,operation="ensure"),
            "training.credential.user_ssh.status": lambda payload, caller: self.plugin_user_ssh_key(
                payload,caller_plugin_id=caller,operation="status"),
            "training.credential.user_ssh.revoke": lambda payload, caller: self.plugin_user_ssh_key(
                payload,caller_plugin_id=caller,operation="revoke"),
            "credential.editor_ssh.issue": lambda payload, caller: self.plugin_editor_ssh_issue(payload, caller_plugin_id=caller),
            "credential.editor_ssh.revoke": lambda payload, caller: self.plugin_editor_ssh_revoke(payload, caller_plugin_id=caller),
            "credential.workspace_ssh.issue": lambda payload, caller: self.plugin_workspace_ssh_issue(
                payload, caller_plugin_id=caller,
            ),
            "credential.workspace_ssh.revoke": lambda payload, caller: self.plugin_workspace_ssh_revoke(
                payload, caller_plugin_id=caller,
            ),
            "training.repository.git_access": lambda payload, caller: self.plugin_training_git_access(
                payload, caller_plugin_id=caller),
            "repository.workspace_user_access": lambda payload, caller: self.plugin_workspace_user_access(
                payload, caller_plugin_id=caller,
            ),
            "repository.workspace_lfs_metadata": lambda payload, caller: self.plugin_workspace_lfs_metadata(
                payload, caller_plugin_id=caller,
            ),
            "credential.issue": lambda payload, caller: self.plugin_credential_issue(
                payload,
                caller_plugin_id=caller,
            ),
            "credential.revoke": lambda payload, caller: self.plugin_credential_revoke(
                payload,
                caller_plugin_id=caller,
            ),
        })
        Log.info("scm-gitea provider loaded")

    def on_disable(self):
        """禁用时注销 Provider 路由并清空实例引用。"""
        global _plugin_instance
        self.host_unregister_scm_provider()
        _plugin_instance = None

    def on_unload(self):
        """卸载时注销 Provider 路由并清空实例引用。"""
        global _plugin_instance
        self.host_unregister_scm_provider()
        _plugin_instance = None

    def build_client(self) -> GiteaClient:
        """按设置构造携带服务 token 的 Gitea API 客户端。"""
        return GiteaClient(
            request=self.http_request,
            token_provider=self._service_token,
            base_url=str(self.get_setting("api_base_url", DEFAULT_API_BASE_URL)),
        )

    def _data_repository(self):
        """构造绑定当前上下文的声明式数据仓储。"""
        from .repositories import ScmDataRepository

        return ScmDataRepository(self.context.data)

    def _service_secret_location(self) -> tuple[str, str]:
        """读取服务 token 的 Secret 命名空间与键名（含默认值回退）。"""
        return (
            str(
                self.get_setting(
                    SERVICE_SECRET_NAMESPACE_SETTING,
                    DEFAULT_SERVICE_SECRET_NAMESPACE,
                )
                or DEFAULT_SERVICE_SECRET_NAMESPACE
            ),
            str(
                self.get_setting(
                    SERVICE_SECRET_KEY_SETTING,
                    DEFAULT_SERVICE_SECRET_KEY,
                )
                or DEFAULT_SERVICE_SECRET_KEY
            ),
        )

    def _latest_completed_bootstrap_operation(self) -> dict[str, object] | None:
        """读取最近一次已完成的引导操作；异常或未完成时返回 None。"""
        try:
            operation = self._data_repository().latest_bootstrap_operation()
        except (KeyError, LookupError, RuntimeError, ValueError):
            return None
        if not isinstance(operation, dict):
            return None
        if str(operation.get("state") or "") != COMPLETED_BOOTSTRAP_STATE:
            return None
        return operation

    def _clear_bootstrap_service_token_fallback(self, operation: dict[str, object]) -> None:
        """清理引导操作遗留的临时 service token Secret 与状态行。"""
        secret_ref = str(operation.get("service_token_secret_ref") or "")
        if not secret_ref:
            return
        try:
            fallback_location = self._plugin_secret_parts(secret_ref)
        except (TypeError, ValueError):
            return
        if fallback_location == self._service_secret_location():
            return
        try:
            self._delete_plugin_secret_ref(secret_ref)
        except (KeyError, LookupError, RuntimeError, ValueError):
            return
        try:
            self._data_repository().update_bootstrap_operation(
                str(operation["id"]),
                service_token_secret_ref="",
            )
        except (KeyError, LookupError, RuntimeError, ValueError):
            Log.warning("scm-gitea bootstrap 临时 service token 已删除，但状态行清理失败")

    def _resolve_named_service_token(self) -> str:
        """从宿主 Secret 存储解析命名 service token。"""
        namespace, key = self._service_secret_location()
        resolved = self.host_resolve_secret(namespace, key)
        return str(resolved.value or "")

    def _repair_service_token_from_bootstrap_fallback(self) -> str:
        """命名 Secret 缺失时，从引导操作的回退副本修复 service token。"""
        operation = self._latest_completed_bootstrap_operation()
        if operation is None:
            return ""
        secret_ref = str(operation.get("service_token_secret_ref") or "")
        if not secret_ref:
            return ""
        try:
            token = str(self._resolve_plugin_secret_ref(secret_ref) or "")
        except (KeyError, LookupError, RuntimeError, ValueError):
            return ""
        if not token:
            return ""
        namespace, key = self._service_secret_location()
        try:
            self.host_store_secret(
                namespace,
                key,
                token,
                metadata={
                    "purpose": SERVICE_TOKEN_REPAIR_PURPOSE,
                    "bootstrap_operation_id": str(operation["id"]),
                    "gitea_token_id": int(operation["service_token_id"]),
                    "gitea_token_name": str(operation["service_token_name"]),
                },
            )
        except (KeyError, LookupError, RuntimeError, ValueError) as exc:
            Log.warning(f"scm-gitea service token 命名 Secret 修复失败: {exc}")
            return token
        self._clear_bootstrap_service_token_fallback(operation)
        return token

    def _service_token(self) -> str:
        """客户端 token 提供者：Provider 未就绪返回空串，否则解析或修复 token。"""
        try:
            if not self._data_repository().provider_ready():
                return ""
        except (KeyError, LookupError, RuntimeError, ValueError):
            return ""
        try:
            token = self._resolve_named_service_token()
        except (KeyError, LookupError, RuntimeError, ValueError):
            token = ""
        if token:
            operation = self._latest_completed_bootstrap_operation()
            if operation is not None:
                self._clear_bootstrap_service_token_fallback(operation)
            return token
        return self._repair_service_token_from_bootstrap_fallback()

    def _provider_bootstrap_control_plane(self):
        """装配 Provider 引导控制面（含 worker 派发闭包）。"""
        from .services.bootstrap import ProviderBootstrapControlPlane

        def dispatch(payload):
            """把引导任务派发到宿主 default 队列。"""
            return self.host_enqueue_task(
                "default",
                "scm_gitea.provider_bootstrap",
                payload,
                idempotency_key=f"scm-gitea-provider-bootstrap:{payload['operation_id']}",
            )

        return ProviderBootstrapControlPlane(
            store=self._data_repository(),
            bootstrap_username=str(
                self.get_setting("bootstrap_admin_username", "sm-bootstrap-admin")
                or "sm-bootstrap-admin"
            ),
            store_secret=lambda namespace, key, value, **kwargs: self.host_store_secret(
                namespace,
                key,
                value,
                **kwargs,
            ),
            delete_secret=lambda ref: self._delete_plugin_secret_ref(ref),
            dispatch=dispatch,
        )

    def _plugin_secret_parts(self, secret_ref: str) -> tuple[str, str]:
        """解析 plugin-secret:// 引用为（命名空间, 键）二元组。"""
        from urllib.parse import unquote, urlsplit

        parsed = urlsplit(str(secret_ref or ""))
        parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
        if parsed.scheme != "plugin-secret" or parsed.netloc != self.plugin_id or len(parts) != 2:
            raise ValueError("plugin SecretRef is invalid")
        return parts[0], parts[1]

    def _resolve_plugin_secret_ref(self, secret_ref: str) -> str:
        """解析 plugin SecretRef 的明文值。"""
        namespace, key = self._plugin_secret_parts(secret_ref)
        resolved = self.host_resolve_secret(namespace, key)
        return str(resolved.value or "")

    def _delete_plugin_secret_ref(self, secret_ref: str):
        """删除 plugin SecretRef 对应的宿主 Secret。"""
        namespace, key = self._plugin_secret_parts(secret_ref)
        return self.host_delete_secret(namespace, key)

    def _provider_bootstrap_worker_service(self):
        """装配 Provider 引导 worker 服务（Basic/Token 客户端工厂与 Secret 适配）。"""
        from .client import GiteaClient
        from .services.bootstrap import GiteaBasicClient, ProviderBootstrapWorker

        base_url = str(self.get_setting("api_base_url", DEFAULT_API_BASE_URL))
        final_secret_namespace, final_secret_key = self._service_secret_location()
        return ProviderBootstrapWorker(
            store=self._data_repository(),
            basic_client_factory=lambda username, password: GiteaBasicClient(
                request=self.http_request,
                username=username,
                password=password,
                base_url=base_url,
            ),
            token_client_factory=lambda token: GiteaClient(
                request=self.http_request,
                token_provider=lambda value=token: value,
                base_url=base_url,
            ),
            resolve_secret=self._resolve_plugin_secret_ref,
            store_secret=lambda namespace, key, value, **kwargs: self.host_store_secret(
                namespace,
                key,
                value,
                **kwargs,
            ),
            delete_secret=self._delete_plugin_secret_ref,
            final_secret_namespace=final_secret_namespace,
            final_secret_key=final_secret_key,
        )

    def api_provider_bootstrap(self, request):
        """Provider 引导 API：GET 查询状态，POST 发起引导（需显式确认）。"""
        normalized = load_request(request)
        try:
            user_id = int(normalized.user_id or 0)
        except (TypeError, ValueError):
            user_id = 0
        if user_id < 1:
            response = api_fail(
                message="Authentication required",
                code="AUTHENTICATION_REQUIRED",
                http_status=401,
            )
        elif normalized.method == "GET":
            if normalized.query_dict():
                response = api_fail(
                    message="Unknown query fields",
                    code="INVALID_REQUEST",
                    http_status=400,
                )
            else:
                try:
                    response = api_success(
                        data=self._provider_bootstrap_control_plane().status()
                    )
                except (KeyError, LookupError, RuntimeError, ValueError):
                    response = api_fail(
                        message="Gitea Provider bootstrap status is unavailable",
                        code="PROVIDER_BOOTSTRAP_UNAVAILABLE",
                        http_status=503,
                    )
        elif normalized.method == "POST":
            data = normalized.data_dict()
            if (
                set(data) != {"confirm", "password", "idempotency_key"}
                or data.get("confirm") != "BOOTSTRAP"
            ):
                response = api_fail(
                    message="Provider bootstrap request fields are invalid",
                    code="INVALID_REQUEST",
                    http_status=400,
                )
            else:
                try:
                    result = self._provider_bootstrap_control_plane().request(
                        requested_by_user_id=user_id,
                        password=data["password"],
                        confirm=data["confirm"],
                        idempotency_key=data["idempotency_key"],
                    )
                    self.write_audit(
                        user_id,
                        "scm.gitea.provider.bootstrap",
                        "ScmGitea",
                        f"operation_id={result['operation_id']} state={result['state']}",
                    )
                    response = api_success(data=result)
                except ValueError:
                    response = api_fail(
                        message="Provider bootstrap request is invalid",
                        code="INVALID_REQUEST",
                        http_status=400,
                    )
                except (KeyError, LookupError, RuntimeError):
                    response = api_fail(
                        message="Gitea Provider bootstrap could not be queued",
                        code="PROVIDER_BOOTSTRAP_UNAVAILABLE",
                        http_status=503,
                    )
        else:
            response = api_fail(
                message="Method not allowed",
                code="METHOD_NOT_ALLOWED",
                http_status=405,
            )
        response["Cache-Control"] = "no-store, max-age=0"
        response["Pragma"] = "no-cache"
        return response

    def _repository_webhook_receiver(self):
        """构造仓库 Webhook 接收器。"""
        from .services.webhook import RepositoryWebhookReceiver

        return RepositoryWebhookReceiver(
            store=self._data_repository(),
            resolve_secret=self.host_resolve_secret,
        )

    def verify_repository_webhook(self, request) -> bool:
        """由宿主在路由处理器前调用，验证原始 body 后缓存可信结果。"""
        headers = {str(key): str(value) for key, value in request.headers.items()}
        verified = self._repository_webhook_receiver().verify(
            headers=headers,
            body=bytes(request.body),
        )
        request.META["sm_scm_gitea_verified_repository_webhook"] = verified
        return True

    def api_repository_webhook(self, request):
        """仓库 Webhook 接收 API：复用前置验签结果或自行验签后落库。"""
        from .repositories import DeliveryConflictError
        from .services.webhook import (
            VerifiedRepositoryWebhook,
            WebhookVerificationError,
        )

        headers = {
            str(key): str(value)
            for key, value in request.headers.items()
        }
        try:
            receiver = self._repository_webhook_receiver()
            verified = request.META.pop(
                "sm_scm_gitea_verified_repository_webhook",
                None,
            )
            result = (
                receiver.apply(verified)
                if isinstance(verified, VerifiedRepositoryWebhook)
                else receiver.receive(headers=headers, body=bytes(request.body))
            )
        except DeliveryConflictError:
            return api_fail(
                message="Webhook delivery conflict",
                code="WEBHOOK_DELIVERY_CONFLICT",
                http_status=409,
            )
        except (WebhookVerificationError, LookupError, ValueError):
            return api_fail(
                message="Webhook rejected",
                code="WEBHOOK_REJECTED",
                http_status=400,
            )

        try:
            self.write_audit(
                self.host_get_system_audit_user_id(),
                "scm.gitea.webhook.receive",
                "ScmGitea",
                f"duplicate={bool(result['duplicate'])}",
            )
        except Exception as exc:
            Log.warning(f"scm-gitea webhook audit failed: {type(exc).__name__}")
        return api_success(data=result)

    def _repository_control_plane(self, caller_plugin_id: str, *, training_managed: bool = False):
        """装配仓库控制面（身份、团队、引用、Webhook 与审计）。"""
        from .services.identity import IdentityService
        from .services.membership import TeamService
        from .services.repository import RepositoryService
        from .services.repository_control_plane import RepositoryControlPlane
        from .services.repository_refs import RepositoryRefService
        from .services.webhook import RepositoryWebhookService

        store = self._data_repository()
        client = self.build_client()
        return RepositoryControlPlane(
            caller_plugin_id=caller_plugin_id,
            training_managed=training_managed,
            store=store,
            ref_service=RepositoryRefService(client=client, bindings=store),
            identity_service=IdentityService(client=client, store=store),
            team_service=TeamService(client=client, store=store),
            repository_service=RepositoryService(
                client=client,
                store=store,
                public_url=str(self.get_setting("public_url", "")),
                ssh_domain=str(self.get_setting("ssh_domain", "")),
                ssh_port=int(self.get_setting("ssh_port", 443)),
                public_url_style=str(
                    self.get_setting("public_url_style", "base_path")
                    or "base_path"
                ),
                public_base_path=deployment_gitea_public_base_path(
                    self.get_setting("public_base_path", "")
                ),
            ),
            webhook_service=RepositoryWebhookService(
                client=client,
                store=store,
                store_secret=self.host_store_secret,
                delete_secret=self.host_delete_secret,
                callback_url=str(self.get_setting("webhook_callback_url", "")),
            ),
            audit=lambda user_id, action, content: self.write_audit(
                user_id,
                action,
                "ScmGitea",
                content,
            ),
        )

    def _deploy_key_control_plane(self, caller_plugin_id: str, *, training_snapshot: bool = False):
        """装配 deploy key 控制面。"""
        from .services.deploy_key import DeployKeyService
        from .services.deploy_key_control_plane import DeployKeyControlPlane

        store = self._data_repository()
        return DeployKeyControlPlane(
            caller_plugin_id=caller_plugin_id,
            store=store,
            training_snapshot=training_snapshot,
            service=DeployKeyService(client=self.build_client(), store=store),
            enqueue_revoke=self._enqueue_deploy_key_operation,
            audit=lambda user_id, action, content: self.write_audit(
                user_id,
                action,
                "ScmGitea",
                content,
            ),
            ssh_known_hosts=str(self.get_setting("ssh_known_hosts", "")),
        )

    def _enqueue_deploy_key_operation(self, **kwargs) -> None:
        """入队 deploy key 创建/撤销操作到 outbox。

        Args:
            kwargs: owner_plugin_id/project_id/code_repository_id/
                gitea_repository_id/organization_name/repository_name/title/
                public_key/read_only/idempotency_key。
        """
        from datetime import datetime, timezone

        store = self._data_repository()
        operation = str(kwargs.get("operation") or "create")
        if operation not in {"create", "revoke", 'expire', 'revoke_matching'}:
            raise ValueError("deploy key operation is invalid")
        key_id = kwargs.get('key_id')
        if operation == 'revoke' and (type(key_id) is not int or key_id < 1):
            raise ValueError('deploy key revocation requires its native key ID')
        available_at = kwargs.get('available_at', datetime.now(timezone.utc))
        if type(available_at) is not datetime or available_at.tzinfo is None or available_at.utcoffset() is None:
            raise ValueError('deploy key operation schedule is invalid')
        record = {
            "owner_plugin_id": str(kwargs["owner_plugin_id"]),
            "project_id": str(kwargs["project_id"]),
            "code_repository_id": str(kwargs["code_repository_id"]),
            "consumer_resource_id": str(kwargs["consumer_resource_id"]),
            "purpose": str(kwargs["purpose"]),
            "gitea_repository_id": int(kwargs["gitea_repository_id"]),
            "organization_name": str(kwargs["organization_name"]),
            "repository_name": str(kwargs["repository_name"]),
            "key_id": key_id if operation == 'revoke' else None,
            "operation": operation,
            "title": str(kwargs["title"]),
            "public_key": str(kwargs["public_key"]),
            "read_only": bool(kwargs.get("read_only", True)),
            "idempotency_key": str(kwargs["idempotency_key"]),
            "available_at": available_at,
        }
        membership_guard = kwargs.get('membership_guard')
        if membership_guard is None:
            store.enqueue_deploy_key_operation(record)
        else:
            store.enqueue_deploy_key_operation(record, membership_guard=membership_guard)
        self.host_enqueue_task(
            "default",
            "scm_gitea.deploy_key",
            {"batch_size": 5},
            idempotency_key=f"deploy-key-drain:{kwargs['code_repository_id']}",
        )

    def plugin_repository_create(self, payload: object, *, caller_plugin_id: str, training_managed: bool = False) -> dict[str, object]:
        """创建托管仓库并将代码平台的临时故障返回给调用方。"""
        try:
            return (self._repository_control_plane(caller_plugin_id, training_managed=True) if training_managed else self._repository_control_plane(caller_plugin_id)).create(payload)
        except GiteaApiError as error:
            if error.status_code in {408, 429, 502, 503, 504}:
                raise PluginUnavailableError("代码平台暂时不可用") from error
            raise PluginValidationError("仓库开通失败，请检查代码平台配置和权限") from None

    def plugin_membership_change(self, payload, *, caller_plugin_id: str, training_managed: bool = False):
        """成员变更入口：校验后写期望成员关系并入队同步任务。"""
        from .services.identity import IdentityService
        from .services.membership_control_plane import MembershipControlPlane
        from .services.membership_outbox import MembershipOutboxService

        store = self._data_repository()
        identity = IdentityService(client=self.build_client(), store=store)

        def ensure_user(user_id: int) -> object:
            """后台同步仅核对目标账号状态，不读取最终用户摘要。"""
            status = self.host_get_user_account_status(user_id)
            if type(status) is not dict or type(status.get('user_id')) is not int or status['user_id'] != user_id or status.get('is_active') is not True:
                raise PermissionError('membership user is unavailable')
            return identity.ensure_user(user_id=user_id, email='', display_name=f'user-{user_id}')

        return MembershipControlPlane(
            caller_plugin_id=caller_plugin_id, store=store, training_managed=training_managed,
            changes=MembershipOutboxService(store=store),
            ensure_user=ensure_user,
            enqueue=lambda change: self.host_enqueue_task(
                'default', 'scm_gitea.membership_sync', {'batch_size': 20},
                idempotency_key=f'scm-membership:{change.project_id}:{change.user_id}:{change.membership_version}',
            ),
            audit=lambda actor, content: self.write_audit(actor, 'scm.gitea.membership.sync', 'ScmGitea', content),
        ).change(payload)

    def plugin_membership_progress(self, payload, *, caller_plugin_id: str, training_managed: bool = False):
        """成员同步进度查询入口。"""
        from .services.membership_control_plane import membership_progress
        return membership_progress(caller_plugin_id=caller_plugin_id, store=self._data_repository(), payload=payload, training_managed=training_managed)

    def plugin_repository_capabilities(self, payload, *, caller_plugin_id: str):
        """查询项目 SCM 能力可用性（校验调用方、项目范围与服务凭据）。"""
        from .services.repository_control_plane import _object, _uuid, _project_scope, _CALLER
        from .services.public_endpoint import GiteaPublicEndpoint
        from datetime import datetime, timezone

        if type(caller_plugin_id) is not str or _CALLER.fullmatch(caller_plugin_id) is None or caller_plugin_id in {'system', 'scm-gitea'}:
            raise PermissionError('trusted SCM caller is required')
        data = _object(payload, {'project_id'})
        project_id = _uuid(data.get('project_id'), 'project_id')
        _project_scope(project_id)
        if not self._data_repository().provider_ready():
            return {'project_id': project_id, 'available': False}
        try:
            GiteaPublicEndpoint(str(self.get_setting('public_url', '')),
                url_style=str(self.get_setting('public_url_style', 'base_path')),
                base_path=deployment_gitea_public_base_path(self.get_setting('public_base_path', '')))
        except (ValueError, TypeError):
            return {'project_id': project_id, 'available': False}
        locations = [self._service_secret_location()]
        fallback = self._latest_completed_bootstrap_operation()
        if fallback and fallback.get('service_token_secret_ref'):
            locations.append(self._plugin_secret_parts(fallback['service_token_secret_ref']))
        for namespace, key in locations:
            try:
                secret = self.host_describe_secret(namespace, key)
            except KeyError:
                continue
            fields = {'plugin_id', 'namespace', 'key', 'secret_ref', 'key_version', 'masked_value', 'metadata', 'expires_at', 'revoked'}
            if type(secret) is not dict or set(secret) != fields or secret['plugin_id'] != self.plugin_id or secret['namespace'] != namespace or secret['key'] != key or secret['secret_ref'] != f'plugin-secret://{self.plugin_id}/{namespace}/{key}' or type(secret['revoked']) is not bool:
                raise ValueError('service credential description is invalid')
            if type(secret['key_version']) is not int or secret['key_version'] < 0 or type(secret['masked_value']) is not str or not secret['masked_value'] or type(secret['metadata']) is not dict:
                raise ValueError('service credential metadata is invalid')
            expiry = secret.get('expires_at')
            parsed = datetime.fromisoformat(expiry.replace('Z', '+00:00')) if type(expiry) is str else None
            if expiry is not None and (parsed is None or parsed.tzinfo is None or parsed.utcoffset() is None):
                raise ValueError('service credential expiry is invalid')
            if not secret['revoked'] and (expiry is None or parsed > datetime.now(timezone.utc)):
                return {'project_id': project_id, 'available': True}
        return {'project_id': project_id, 'available': False}

    def plugin_project_directory(self, payload: object, *, caller_plugin_id: str) -> dict[str, object]:
        """提供受调用插件所有权限制的项目分页目录。"""
        from .services.project_directory import project_directory
        return project_directory(caller_plugin_id=caller_plugin_id, store=self._data_repository(), payload=payload)

    def plugin_membership_directory(self, payload, *, caller_plugin_id: str, training_managed: bool = False):
        """成员目录查询入口。"""
        from .services.membership_control_plane import membership_directory
        return membership_directory(caller_plugin_id=caller_plugin_id, store=self._data_repository(), payload=payload, training_managed=training_managed)

    def plugin_project_web_entry(self, payload, *, caller_plugin_id: str):
        """解析项目 Gitea Web 入口地址。"""
        from .services.project_entry import ProjectWebEntryService

        return ProjectWebEntryService(
            caller_plugin_id=caller_plugin_id,
            store=self._data_repository(),
            public_url=str(self.get_setting("public_url", "") or ""),
            public_url_style=str(
                self.get_setting("public_url_style", "base_path") or "base_path"
            ),
            public_base_path=deployment_gitea_public_base_path(
                self.get_setting("public_base_path", "")
            ),
        ).resolve(payload)

    def plugin_repository_get(self, payload, *, caller_plugin_id: str):
        """查询单个仓库详情。"""
        return self._repository_control_plane(caller_plugin_id).get(payload)

    def plugin_repository_list(self, payload, *, caller_plugin_id: str):
        """分页列出项目仓库。"""
        return self._repository_control_plane(caller_plugin_id).list(payload)

    def plugin_repository_archive(self, payload, *, caller_plugin_id: str):
        """归档或恢复仓库。"""
        return self._repository_control_plane(caller_plugin_id).archive(payload)

    def plugin_repository_branches(self, payload, *, caller_plugin_id: str):
        """列出仓库分支（只读）。"""
        return self._repository_control_plane(caller_plugin_id).branches(payload)

    def plugin_repository_commits(self, payload, *, caller_plugin_id: str):
        """列出指定引用上的提交（只读）。"""
        return self._repository_control_plane(caller_plugin_id).commits(payload)

    def plugin_repository_tree(self, payload, *, caller_plugin_id: str):
        """列出某个提交下指定目录的内容（只读）。"""
        return self._repository_control_plane(caller_plugin_id).tree(payload)

    def plugin_repository_file(self, payload, *, caller_plugin_id: str):
        """读取单个文件的只读内容。"""
        return self._repository_control_plane(caller_plugin_id).file(payload)

    def plugin_deploy_key_ensure(self, payload, *, caller_plugin_id: str):
        """确保 deploy key 存在（幂等创建）。"""
        return self._deploy_key_control_plane(caller_plugin_id).ensure(payload)

    def plugin_deploy_key_status(self, payload, *, caller_plugin_id: str):
        """查询 deploy key 状态。"""
        return self._deploy_key_control_plane(caller_plugin_id).status(payload)

    def plugin_deploy_key_revoke(self, payload, *, caller_plugin_id: str):
        """撤销 deploy key。"""
        return self._deploy_key_control_plane(caller_plugin_id).revoke(payload)

    def _workspace_ssh_session_service(self, *, create_secret: bool):
        """使用宿主持久密钥签名公钥标题，避免清理误伤其他用户密钥。"""
        import secrets
        import time
        from src.plugin_sdk.errors import PluginConflictError
        from .services.workspace_ssh_session import WorkspaceSshSessionService

        namespace, key = "workspace-ssh", "cleanup-signing-v1"
        try:
            secret = self.host_resolve_secret(namespace, key)
        except KeyError:
            if not create_secret:
                return None
            try:
                self.host_claim_secret(namespace, key, secrets.token_urlsafe(48),
                    "workspace-ssh-cleanup-signing-v1", allow_reclaim=False)
            except PluginConflictError:
                pass
            secret = self.host_resolve_secret(namespace, key)
        if (secret.plugin_id != self.plugin_id or secret.namespace != namespace
                or secret.key != key or type(secret.value) is not str):
            raise PermissionError("workspace SSH cleanup secret is invalid")
        return WorkspaceSshSessionService(client=self.build_client(), store=self._data_repository(),
                                          cleanup_secret=secret.value, now=lambda: int(time.time()))

    def plugin_workspace_ssh_issue(self, payload: object, *, caller_plugin_id: str) -> dict[str, object]:
        """只为可信 Agent 路由的原生 Git 操作登记实际用户一次性公钥。"""
        from src.plugin_sdk.runtime import get_actor_user_id, get_invocation_project_ids
        from .services.deploy_key_control_plane import _known_hosts

        fields = {"actor", "project_id", "repository_id", "request_id", "public_key", "expires_at", "operation"}
        if caller_plugin_id != "training-workspace" or type(payload) is not dict or set(payload) != fields:
            raise PermissionError("trusted workspace SSH request is required")
        actor = payload["actor"]
        if type(actor) is not dict or set(actor) != {"user_id"} or type(actor["user_id"]) is not int or actor["user_id"] < 1:
            raise PermissionError("workspace SSH actor is invalid")
        context_actor = get_actor_user_id(default=None)
        if context_actor is not None and context_actor != actor["user_id"]:
            raise PermissionError("workspace SSH actor differs")
        scope = get_invocation_project_ids()
        if scope and payload["project_id"] not in scope:
            raise PermissionError("workspace SSH project scope differs")
        account = self.host_get_user_account_status(actor["user_id"])
        if not account or account.get("is_active") is not True:
            raise PermissionError("workspace SSH account is unavailable")
        known_hosts = _known_hosts(str(self.get_setting("ssh_known_hosts", "")))
        if not known_hosts:
            raise PermissionError("workspace SSH host key is unavailable")
        service = self._workspace_ssh_session_service(create_secret=True)
        result = service.issue(caller=caller_plugin_id, user_id=actor["user_id"],
            project_id=payload["project_id"], repository_id=payload["repository_id"],
            request_id=payload["request_id"], public_key=payload["public_key"], expires_at=payload["expires_at"],
            operation=payload["operation"])
        self.write_audit(actor["user_id"], "scm.gitea.credential.issue", "ScmGitea",
                         f"workspace SSH repository_id={payload['repository_id']} key_id={result['key_id']}")
        return {**result, "ssh_known_hosts": known_hosts}

    def plugin_git_author_identity(self, payload, *, caller_plugin_id):
        """为可信 Training Core 提供当前用户的 Git 作者身份。"""
        from src.plugin_sdk.runtime import get_actor_user_id
        from .services.identity import IdentityService

        if caller_plugin_id != "training-core" or type(payload) is not dict or set(payload) != {"actor"}:
            raise PermissionError("trusted Training Core Git identity request required")
        actor = payload["actor"]
        if (type(actor) is not dict or set(actor) != {"user_id"} or type(actor["user_id"]) is not int
                or actor["user_id"] <= 0 or get_actor_user_id(default=None) != actor["user_id"]):
            raise PermissionError("Git author identity actor differs")
        user_id = actor["user_id"]
        account = self.host_get_user_account_status(user_id)
        if not account or account.get("is_active") is not True or account.get("user_id") != user_id:
            raise PermissionError("Git author identity user is unavailable")
        return IdentityService(client=self.build_client(), store=self._data_repository()).git_author_identity(user_id)

    def plugin_user_ssh_key(self,payload,*,caller_plugin_id,operation):
        """用户持久 SSH 公钥的确保/撤销/状态查询（仅限可信 Training Core）。"""
        from src.plugin_sdk.runtime import get_actor_user_id
        from .services.user_ssh_keys import PersistentUserSshKeys
        from .services.identity import IdentityService
        fields={"actor","key_id","fingerprint"}|({"public_key"} if operation=="ensure" else {"native_key_id"} if operation=="revoke" else set())
        if caller_plugin_id!="training-core" or type(payload) is not dict or set(payload)!=fields:
            raise PermissionError("trusted Training Core user SSH request required")
        actor=payload["actor"]
        if (type(actor) is not dict or set(actor)!={"user_id"} or type(actor["user_id"]) is not int
                or actor["user_id"]<=0 or get_actor_user_id(default=None)!=actor["user_id"]):
            raise PermissionError("Persistent SSH actor differs")
        uid=actor["user_id"]
        account=self.host_get_user_account_status(uid)
        if not account or account.get("is_active") is not True or account.get("user_id")!=uid:
            raise PermissionError("Persistent SSH user is unavailable")
        client=self.build_client();store=self._data_repository()
        if operation=="ensure":
            IdentityService(client=client,store=store).ensure_user(user_id=uid,email="",display_name=f"user-{uid}")
        service=PersistentUserSshKeys(client,store)
        if operation=="ensure":
            result=service.ensure(uid,payload["key_id"],payload["public_key"],payload["fingerprint"])
        elif operation=="revoke":
            result=service.revoke(uid,payload["key_id"],payload["fingerprint"],payload["native_key_id"])
        else:
            return service.status(uid,payload["key_id"],payload["fingerprint"])
        self.write_audit(uid,"scm.gitea.credential.issue" if operation=="ensure" else "scm.gitea.credential.revoke",
                         "ScmGitea",f"persistent SSH key record={payload['key_id']}")
        return result

    def plugin_editor_ssh_issue(self, payload, *, caller_plugin_id: str):
        """为代码编辑器签发一次性写权限 SSH 公钥。"""
        from src.plugin_sdk.runtime import get_actor_user_id, get_invocation_project_ids
        from .services.deploy_key_control_plane import _known_hosts
        from .services.identity import IdentityService
        fields = {"actor", "project_id", "repository_id", "request_id", "public_key", "expires_at"}
        if caller_plugin_id != "training-core" or type(payload) is not dict or set(payload) != fields:
            raise PermissionError("trusted code editor required")
        actor = payload["actor"]
        if type(actor) is not dict or set(actor) != {"user_id"} or type(actor["user_id"]) is not int or actor["user_id"] < 1 or get_actor_user_id(default=None) != actor["user_id"]:
            raise PermissionError("editor actor differs")
        scope = get_invocation_project_ids()
        if scope and payload["project_id"] not in scope:
            raise PermissionError("editor project scope differs")
        account = self.host_get_user_account_status(actor["user_id"])
        if not account or account.get("is_active") is not True:
            raise PermissionError("editor account is unavailable")
        known_hosts = _known_hosts(str(self.get_setting("ssh_known_hosts", "")))
        if not known_hosts:
            raise PermissionError("editor SSH host key is unavailable")
        identity = IdentityService(client=self.build_client(), store=self._data_repository()).git_author_identity(actor["user_id"])
        service = self._workspace_ssh_session_service(create_secret=True)
        result = service.issue(caller=caller_plugin_id, user_id=actor["user_id"],
            project_id=payload["project_id"], repository_id=payload["repository_id"],
            request_id=payload["request_id"], public_key=payload["public_key"],
            expires_at=payload["expires_at"], operation="write")
        binding = self._data_repository().get_repository_binding(payload["repository_id"])
        self.write_audit(actor["user_id"], "scm.gitea.credential.issue", "ScmGitea",
            f"editor SSH repository_id={payload['repository_id']} key_id={result['key_id']}")
        return {**result, "ssh_known_hosts": known_hosts, "ssh_clone_url": binding["ssh_clone_url"],
                "author": identity["name"], "email": identity["email"]}

    def plugin_editor_ssh_revoke(self, payload, *, caller_plugin_id: str):
        """撤销代码编辑器的会话 SSH 公钥。"""
        from src.plugin_sdk.runtime import get_actor_user_id
        if caller_plugin_id != "training-core" or type(payload) is not dict or set(payload) != {"actor", "key_id", "title"}:
            raise PermissionError("trusted code editor required")
        actor = payload["actor"]
        if type(actor) is not dict or set(actor) != {"user_id"} or type(actor["user_id"]) is not int or actor["user_id"] < 1 or get_actor_user_id(default=None) != actor["user_id"]:
            raise PermissionError("editor actor differs")
        service = self._workspace_ssh_session_service(create_secret=False)
        if service is None:
            raise PermissionError("editor SSH session cleanup unavailable")
        service.revoke(caller=caller_plugin_id, user_id=actor["user_id"], key_id=payload["key_id"], title=payload["title"])
        self.write_audit(actor["user_id"], "scm.gitea.credential.revoke", "ScmGitea",
            f"editor SSH key_id={payload['key_id']}")
        return {"revoked": True}

    def plugin_training_git_access(self, payload: object, *, caller_plugin_id: str) -> dict[str, object]:
        """Training Core Git 访问前复验用户仓库权限。"""
        if caller_plugin_id!="training-core":
            raise PermissionError("trusted Training Core Git caller required")
        return self._plugin_git_user_access(payload,caller_plugin_id=caller_plugin_id)

    def plugin_workspace_user_access(self, payload: object, *, caller_plugin_id: str) -> dict[str, object]:
        """Workspace Git 访问前复验用户仓库权限。"""
        if caller_plugin_id!="training-workspace":
            raise PermissionError("trusted workspace Git caller required")
        return self._plugin_git_user_access(payload,caller_plugin_id=caller_plugin_id)

    def _plugin_git_user_access(self, payload: object, *, caller_plugin_id: str) -> dict[str, object]:
        """在每次 Git HTTP/SSH 操作前复验实际用户的仓库权限。"""
        from src.plugin_sdk.runtime import get_actor_user_id, get_invocation_project_ids
        from .services.workspace_ssh_session import authorize_workspace_repository

        fields = {"actor", "project_id", "repository_id", "operation"}
        if caller_plugin_id not in {"training-workspace","training-core"} or type(payload) is not dict or set(payload) != fields:
            raise PermissionError("trusted workspace SSH request is required")
        actor = payload["actor"]
        if type(actor) is not dict or set(actor) != {"user_id"} or type(actor["user_id"]) is not int or actor["user_id"] < 1:
            raise PermissionError("workspace SSH actor is invalid")
        context_actor = get_actor_user_id(default=None)
        if context_actor is not None and context_actor != actor["user_id"]:
            raise PermissionError("workspace SSH actor differs")
        scope = get_invocation_project_ids()
        if scope and payload["project_id"] not in scope:
            raise PermissionError("workspace SSH project scope differs")
        account = self.host_get_user_account_status(actor["user_id"])
        if not account or account.get("is_active") is not True:
            raise PermissionError("workspace Git account is unavailable")
        authorize_workspace_repository(self.build_client(), self._data_repository(), caller=caller_plugin_id, user_id=actor["user_id"],
            project_id=payload["project_id"], repository_id=payload["repository_id"], operation=payload["operation"])
        return {"authorized": True}

    def plugin_workspace_lfs_metadata(self, payload: object, *, caller_plugin_id: str) -> dict[str, object]:
        """仅向经过实时授权的实际用户代理有限的 LFS 元数据。"""
        from .services.workspace_lfs_metadata import workspace_lfs_metadata
        from .serializers import stable_user_name

        if (type(payload) is not dict or set(payload) != {"actor", "project_id", "repository_id", "operation", "metadata"}
                or payload["operation"] not in {"download", "upload", "verify"}):
            raise PermissionError("workspace LFS request is invalid")
        self.plugin_workspace_user_access({
            "actor": payload["actor"], "project_id": payload["project_id"], "repository_id": payload["repository_id"],
            "operation": "read" if payload["operation"] == "download" else "write",
        }, caller_plugin_id=caller_plugin_id)
        repository = self._data_repository().get_repository_binding(payload["repository_id"])
        if (not repository or repository.get("owner_plugin_id") != caller_plugin_id
                or repository.get("project_id") != payload["project_id"] or repository.get("state") != "active"):
            raise PermissionError("workspace LFS repository is unavailable")
        return workspace_lfs_metadata(request=self.http_request, base_url=str(self.get_setting("api_base_url", DEFAULT_API_BASE_URL)),
            repository=repository, project_id=payload["project_id"], username=stable_user_name(payload["actor"]["user_id"]),
            operation=payload["operation"], metadata=payload["metadata"])

    def plugin_workspace_ssh_revoke(self, payload: object, *, caller_plugin_id: str) -> dict[str, object]:
        """仅删除通过签名标题确认的临时用户公钥。"""
        from src.plugin_sdk.runtime import get_actor_user_id

        fields = {"actor", "key_id", "title"}
        if caller_plugin_id != "training-workspace" or type(payload) is not dict or set(payload) != fields:
            raise PermissionError("trusted workspace SSH request is required")
        actor = payload["actor"]
        if type(actor) is not dict or set(actor) != {"user_id"} or type(actor["user_id"]) is not int or actor["user_id"] < 1:
            raise PermissionError("workspace SSH actor is invalid")
        context_actor = get_actor_user_id(default=None)
        if context_actor is not None and context_actor != actor["user_id"]:
            raise PermissionError("workspace SSH actor differs")
        service = self._workspace_ssh_session_service(create_secret=False)
        if service is None:
            raise PermissionError("workspace SSH session cleanup is unavailable")
        service.revoke(caller=caller_plugin_id, user_id=actor["user_id"],
                       key_id=payload["key_id"], title=payload["title"])
        self.write_audit(actor["user_id"], "scm.gitea.credential.revoke", "ScmGitea",
                         f"workspace SSH key_id={payload['key_id']}")
        return {"revoked": True}

    def plugin_credential_issue(self, payload, *, caller_plugin_id: str):
        """签发凭据：优先 OAuth，不可用时按设置降级到 PAT fallback。"""
        from .services.credential_control_plane import OAuthAuthorizationRequired

        try:
            return self._credential_control_plane(caller_plugin_id).issue(payload)
        except OAuthAuthorizationRequired:
            if self.get_setting("allow_pat_fallback", False) is not True:
                raise
            return self._pat_fallback_issue(caller_plugin_id, payload)
        except Exception as exc:
            # 仅记录异常类型和上游 HTTP 状态，避免把 OAuth token、SecretRef
            # 或第三方响应体写入日志；Provider 错误仍由调用方统一转换。
            detail = re.search(r"\bHTTP [1-5][0-9]{2}\b", str(exc))
            suffix = detail.group(0) if detail is not None else type(exc).__name__
            Log.error(f"scm-gitea credential issue failed: {suffix}")
            raise

    def _pat_fallback_issue(self, caller_plugin_id: str, payload: dict) -> dict:
        """PAT fallback 签发路径：OAuth 不可用时创建短期 PAT。"""
        from .services.pat_fallback import PatFallbackService

        store = self._data_repository()
        raw_ttl = self.get_setting("pat_ttl_seconds", 600)
        ttl_seconds = int(raw_ttl) if not isinstance(raw_ttl, bool) else 600
        service = PatFallbackService(
            client=self.build_client(),
            store=store,
            allow_fallback=True,
            ttl_seconds=ttl_seconds,
        )
        actor = payload.get("actor", {})
        user_id = int(actor.get("user_id", 0))
        if user_id <= 0:
            raise ValueError("actor user_id is invalid")
        repository_ids = tuple(str(item) for item in payload.get("repository_ids", ()))
        return service.issue(
            owner_plugin_id=caller_plugin_id,
            workspace_id=str(payload["workspace_id"]),
            project_id=str(payload["project_id"]),
            user_id=user_id,
            repository_ids=repository_ids,
            scope=str(payload.get("scope", "read:repository")),
            fencing_epoch=int(payload.get("fencing_epoch", 0)),
        )

    def plugin_credential_revoke(self, payload, *, caller_plugin_id: str):
        """撤销凭据授权。"""
        return self._credential_control_plane(caller_plugin_id).revoke(payload)

    def _credential_control_plane(self, caller_plugin_id: str):
        """装配凭据控制面（Secret 解析/存储/删除与刷新锁适配）。"""
        from urllib.parse import unquote, urlsplit

        from .services.credential import CredentialService
        from .services.credential_control_plane import CredentialControlPlane

        store = self._data_repository()

        def secret_parts(secret_ref: str) -> tuple[str, str]:
            """解析 OAuth SecretRef 为（命名空间, 键）。"""
            parsed = urlsplit(str(secret_ref or ""))
            parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
            if parsed.scheme != "plugin-secret" or parsed.netloc != self.plugin_id or len(parts) != 2:
                raise ValueError("OAuth secret reference is invalid")
            return parts[0], parts[1]

        def resolve_secret(secret_ref: str) -> str:
            """解析 OAuth SecretRef 的明文值。"""
            namespace, key = secret_parts(secret_ref)
            resolved = self.host_resolve_secret(namespace, key)
            return str(resolved.value or "")

        def store_secret(key: str, value: str) -> str:
            """存储 OAuth refresh Secret 并返回引用。"""
            result = self.host_store_secret(
                "oauth-refresh",
                key,
                value,
                metadata={"purpose": "workspace_git_oauth_refresh"},
            )
            if isinstance(result, dict):
                return str(result.get("secret_ref") or "")
            return str(result.secret_ref or "")

        def delete_secret(secret_ref: str):
            """删除 OAuth SecretRef 对应的宿主 Secret。"""
            namespace, key = secret_parts(secret_ref)
            return self.host_delete_secret(namespace, key)

        return CredentialControlPlane(
            caller_plugin_id=caller_plugin_id,
            store=store,
            resolve_secret=resolve_secret,
            store_secret=store_secret,
            delete_secret=delete_secret,
            exchange_refresh=self._exchange_oauth_refresh,
            refresh_lock=self.context.cache.namespace("oauth_refresh_lock"),
            revoke_grant=CredentialService(
                client=self.build_client(),
                store=store,
            ).revoke,
            enqueue_revocation=self._enqueue_credential_revocation,
            audit=lambda user_id, action, content: self.write_audit(
                user_id,
                action,
                "ScmGitea",
                content,
            ),
        )

    def _enqueue_credential_revocation(self, **kwargs) -> None:
        """入队凭据撤销任务到 outbox 并立即触发 worker。

        Args:
            kwargs: grant_id/owner_plugin_id/project_id/workspace_id/
                grant_kind/oauth_application_id/expires_at/reason/now。
        """
        from .services.credential_outbox import CredentialRevocationOutboxService

        store = self._data_repository()
        CredentialRevocationOutboxService(store=store).enqueue(**kwargs)
        self.host_enqueue_task(
            "default",
            "scm_gitea.credential_revocation",
            {"batch_size": 5},
            idempotency_key=f"credential-revoke-drain:{kwargs['grant_id']}",
        )

    def _exchange_oauth_refresh(self, refresh_token: str, scope: str) -> dict[str, object]:
        """用 refresh token 向 Gitea 换取新的访问令牌。"""
        client_id = str(self.get_setting("oauth_client_id", "") or "").strip()
        namespace = str(self.get_setting("oauth_client_secret_namespace", "oauth") or "oauth")
        key = str(self.get_setting("oauth_client_secret_key", "shared-client-secret") or "")
        resolved = self.host_resolve_secret(namespace, key)
        client_secret = str(resolved.value or "")
        if not client_id or not client_secret or not refresh_token:
            raise RuntimeError("Gitea OAuth client is not configured")
        response = self.http_request(
            "POST",
            "http://gitea:3000/login/oauth/access_token",
            egress="gitea_oauth_token",
            headers={"Accept": "application/json"},
            json={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "scope": scope,
            },
            timeout=15,
        )
        status_code = int(response.status_code or 0)
        if status_code != 200:
            raise RuntimeError(f"Gitea OAuth refresh failed: HTTP {status_code}")
        try:
            payload = response.json()
        except Exception as exc:
            raise RuntimeError("Gitea OAuth refresh returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("Gitea OAuth refresh returned invalid payload")
        return payload

    def _oauth_callback_url(self) -> str:
        """读取 OAuth 回调地址设置。"""
        return str(self.get_setting(
            "oauth_callback_url",
            "https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        ) or "")

    def _oauth_secret_parts(self, secret_ref: str) -> tuple[str, str]:
        """解析 OAuth SecretRef 为（命名空间, 键）二元组。"""
        from urllib.parse import unquote, urlsplit

        parsed = urlsplit(str(secret_ref or ""))
        parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
        if parsed.scheme != "plugin-secret" or parsed.netloc != self.plugin_id or len(parts) != 2:
            raise ValueError("OAuth secret reference is invalid")
        return parts[0], parts[1]

    @staticmethod
    def _secret_reference(result: object) -> str:
        """从宿主存储结果中提取 secret_ref 字符串。"""
        if isinstance(result, dict):
            return str(result.get("secret_ref") or "")
        return str(result.secret_ref or "")

    def _resolve_oauth_secret_ref(self, secret_ref: str) -> str:
        """解析 OAuth SecretRef 的明文值。"""
        namespace, key = self._oauth_secret_parts(secret_ref)
        resolved = self.host_resolve_secret(namespace, key)
        return str(resolved.value or "")

    def _delete_oauth_secret_ref(self, secret_ref: str):
        """删除 OAuth SecretRef 对应的宿主 Secret。"""
        namespace, key = self._oauth_secret_parts(secret_ref)
        return self.host_delete_secret(namespace, key)

    def _shared_oauth_application_service(self):
        """装配共享 OAuth 应用服务（客户端 ID/Secret 托管）。"""
        from .services.oauth import SharedOAuthApplicationService

        namespace = str(self.get_setting("oauth_client_secret_namespace", "oauth") or "oauth")
        key = str(self.get_setting("oauth_client_secret_key", "shared-client-secret") or "")

        def resolve_client_secret() -> str:
            """解析共享客户端 Secret。"""
            resolved = self.host_resolve_secret(namespace, key)
            return str(resolved.value or "")

        def store_client_secret(value: str) -> str:
            """存储共享客户端 Secret 并返回引用。"""
            result = self.host_store_secret(
                namespace,
                key,
                value,
                metadata={"purpose": "gitea_shared_oauth_client"},
            )
            return self._secret_reference(result)

        return SharedOAuthApplicationService(
            client=self.build_client(),
            get_client_id=lambda: str(self.get_setting("oauth_client_id", "") or ""),
            resolve_client_secret=resolve_client_secret,
            store_client_secret=store_client_secret,
            set_client_id=lambda value: self.set_setting("oauth_client_id", value),
            callback_url=self._oauth_callback_url(),
        )

    def _oauth_authorization_service(self, *, project_id: object | None = None):
        """装配 OAuth 授权服务（PKCE、回调与 Secret 适配）。"""
        from .services.oauth import OAuthAuthorizationService
        from .services.public_endpoint import GiteaPublicEndpoint

        def store_secret(namespace: str, key: str, value: str, purpose: str) -> str:
            """按用途存储 OAuth 相关 Secret 并返回引用。"""
            result = self.host_store_secret(
                namespace,
                key,
                value,
                metadata={"purpose": purpose},
            )
            return self._secret_reference(result)

        public_url = str(self.get_setting("public_url", "") or "")
        endpoint = GiteaPublicEndpoint(
            public_url,
            url_style=str(
                self.get_setting("public_url_style", "base_path")
                or "base_path"
            ),
            base_path=deployment_gitea_public_base_path(
                self.get_setting("public_base_path", "")
            ),
        )
        authorization_url = endpoint.url_for(project_id)
        return OAuthAuthorizationService(
            store=self._data_repository(),
            client_id_provider=lambda: str(self.get_setting("oauth_client_id", "") or ""),
            callback_url=self._oauth_callback_url(),
            public_url=authorization_url,
            store_pkce_secret=lambda key, value: store_secret(
                "oauth-pkce", key, value, "gitea_oauth_pkce_verifier"
            ),
            resolve_secret=self._resolve_oauth_secret_ref,
            store_refresh_secret=lambda key, value: store_secret(
                "oauth-refresh", key, value, "workspace_git_oauth_refresh"
            ),
            delete_secret=self._delete_oauth_secret_ref,
            exchange_code=self._exchange_oauth_code,
        )

    def _exchange_oauth_code(self, payload: object) -> dict[str, object]:
        """用授权码向 Gitea 换取访问令牌（校验客户端配置一致）。"""
        required = {
            "grant_type", "client_id", "redirect_uri", "code", "code_verifier",
        }
        if not isinstance(payload, dict) or set(payload) != required:
            raise ValueError("OAuth authorization-code payload is invalid")
        client_id = str(self.get_setting("oauth_client_id", "") or "").strip()
        namespace = str(self.get_setting("oauth_client_secret_namespace", "oauth") or "oauth")
        key = str(self.get_setting("oauth_client_secret_key", "shared-client-secret") or "")
        resolved = self.host_resolve_secret(namespace, key)
        client_secret = str(resolved.value or "")
        if (
            payload.get("grant_type") != "authorization_code"
            or payload.get("client_id") != client_id
            or payload.get("redirect_uri") != self._oauth_callback_url()
            or not client_id
            or not client_secret
        ):
            raise ValueError("OAuth authorization-code payload differs from configured client")
        response = self.http_request(
            "POST",
            "http://gitea:3000/login/oauth/access_token",
            egress="gitea_oauth_token",
            headers={"Accept": "application/json"},
            json={**payload, "client_secret": client_secret},
            timeout=15,
        )
        status_code = int(response.status_code or 0)
        if status_code != 200:
            raise RuntimeError(f"Gitea OAuth code exchange failed: HTTP {status_code}")
        try:
            result = response.json()
        except Exception as exc:
            raise RuntimeError("Gitea OAuth code exchange returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise RuntimeError("Gitea OAuth code exchange returned invalid payload")
        return result

    def api_initialize_oauth_application(self, request):
        """初始化共享 OAuth 应用（需显式确认）。"""
        normalized = load_request(request)
        try:
            user_id = int(normalized.user_id or 0)
        except (TypeError, ValueError):
            user_id = 0
        if user_id < 1:
            return api_fail(
                message="Authentication required",
                code="AUTHENTICATION_REQUIRED",
                http_status=401,
            )
        if normalized.data_dict() != {"confirm": "INITIALIZE"}:
            return api_fail(
                message="Explicit OAuth initialization confirmation is required",
                code="INVALID_REQUEST",
                http_status=400,
            )
        try:
            result = self._shared_oauth_application_service().ensure()
            self.write_audit(
                user_id,
                "scm.gitea.oauth.application.initialize",
                "ScmGitea",
                f"application_id={result['application_id']} created={result['created']}",
            )
        except (KeyError, LookupError, RuntimeError, ValueError) as exc:
            Log.error(
                "Gitea OAuth application initialization failed: "
                f"{type(exc).__name__}: {exc}"
            )
            return api_fail(
                message="Gitea OAuth application initialization failed",
                code="OAUTH_INITIALIZATION_FAILED",
                http_status=503,
            )
        return api_success(data=result)

    def api_begin_oauth_authorization(self, request):
        """开始 OAuth 授权：生成 PKCE 状态与授权跳转地址。"""
        normalized = load_request(request)
        try:
            user_id = int(normalized.user_id or 0)
        except (TypeError, ValueError):
            user_id = 0
        if user_id < 1:
            return api_fail(
                message="Authentication required",
                code="AUTHENTICATION_REQUIRED",
                http_status=401,
            )
        payload = normalized.data_dict()
        if set(payload) - {"project_id"}:
            return api_fail(message="Unknown request fields", code="INVALID_REQUEST", http_status=400)
        project_id = payload.get("project_id")
        try:
            service = (
                self._oauth_authorization_service(project_id=project_id)
                if project_id is not None
                else self._oauth_authorization_service()
            )
            result = service.begin(user_id=user_id)
        except (KeyError, LookupError, RuntimeError, ValueError) as exc:
            Log.error(
                "Gitea OAuth authorization start failed: "
                f"{type(exc).__name__}: {exc}"
            )
            return api_fail(
                message="Gitea OAuth authorization is unavailable",
                code="OAUTH_AUTHORIZATION_UNAVAILABLE",
                http_status=503,
            )
        response = api_success(data=result)
        response["Cache-Control"] = "no-store, max-age=0"
        response["Pragma"] = "no-cache"
        return response

    def api_complete_oauth_authorization(self, request):
        """完成 OAuth 授权回调：兑换令牌并落库用户授权。"""
        normalized = load_request(request)
        query = normalized.query_dict()
        allowed = {"state", "code", "error", "error_description"}
        if set(query) - allowed or "state" not in query:
            return api_fail(message="OAuth callback is invalid", code="INVALID_REQUEST", http_status=400)
        try:
            result = self._oauth_authorization_service().complete(
                state=query.get("state"),
                code=query.get("code") or "",
                error=query.get("error") or "",
            )
            self.write_audit(
                int(result["user_id"]),
                "scm.gitea.oauth.authorize",
                "ScmGitea",
                f"scope={result['scope']} version={result['version']}",
            )
            response = api_success(data=result)
        except PermissionError:
            response = api_fail(
                message="Gitea OAuth authorization was rejected",
                code="OAUTH_AUTHORIZATION_REJECTED",
                http_status=403,
            )
        except (KeyError, LookupError, RuntimeError, ValueError):
            response = api_fail(
                message="Gitea OAuth authorization failed",
                code="OAUTH_AUTHORIZATION_FAILED",
                http_status=503,
            )
        response["Cache-Control"] = "no-store, max-age=0"
        response["Pragma"] = "no-cache"
        return response

    def _sso_service(self):
        """装配 Gitea SSO 服务（票据签名密钥来自宿主 Secret）。"""
        from .services.sso import GiteaSsoService

        namespace = str(self.get_setting("sso_secret_namespace", "sso") or "sso")
        key = str(self.get_setting("sso_secret_key", "ticket-signing-key") or "")
        resolved = self.host_resolve_secret(namespace, key)
        return GiteaSsoService(
            store=self._data_repository(),
            signing_secret=str(resolved.value or ""),
        )

    def handle_user_sessions_revoked(self, event):
        """处理用户会话吊销事件：撤销其 SSO 断言。"""
        from .services.session_revocation import UserSessionsRevokedEvent

        revoked = UserSessionsRevokedEvent.parse(event)
        return {
            "event_id": revoked.event_id,
            "user_id": revoked.user_id,
            "revoked_assertions": self._sso_service().revoke_user_sessions(
                revoked.user_id,
                event_id=revoked.event_id,
                reason=revoked.reason,
                occurred_at=revoked.occurred_at,
            ),
        }

    def api_issue_sso_ticket(self, request):
        """为当前用户签发 Gitea SSO 票据与提交地址。"""
        from .serializers import stable_user_email, stable_user_name
        from .services.public_endpoint import GiteaPublicEndpoint
        from .services.sso import TICKET_TTL_SECONDS

        normalized = load_request(request)
        try:
            user_id = int(normalized.user_id or 0)
        except (TypeError, ValueError):
            user_id = 0
        if user_id <= 0:
            return api_fail(message="Authentication required", code="AUTHENTICATION_REQUIRED", http_status=401)
        payload = normalized.data_dict()
        unknown = set(payload) - {"next_path", "project_id"}
        if unknown:
            return api_fail(message="Unknown request fields", code="INVALID_REQUEST", http_status=400)
        summary = self.host_get_user_summary(user_id)
        if not summary:
            return api_fail(message="Account is unavailable", code="ACCOUNT_UNAVAILABLE", http_status=403)
        try:
            endpoint = GiteaPublicEndpoint(
                str(self.get_setting("public_url", "") or ""),
                url_style=str(
                    self.get_setting("public_url_style", "base_path")
                    or "base_path"
                ),
                base_path=deployment_gitea_public_base_path(
                    self.get_setting("public_base_path", "")
                ),
            )
            project_id = payload.get("project_id")
            public_path = endpoint.path_for(project_id)
            next_path = str(payload.get("next_path") or "/")
            if endpoint.url_style == "base_path":
                # Nginx 认证回退把原始 Gitea 公网路径透传给启动器；
                # 该路径已限定在本次配置的挂载点内，不能再叠加 base 前缀。
                if not (next_path == public_path or next_path.startswith(f"{public_path}/")):
                    next_path = (
                        f"{public_path}/{next_path.lstrip('/')}"
                        if next_path != "/"
                        else f"{public_path}/"
                    )
            ticket = self._sso_service().issue_ticket(
                user_id=user_id,
                gitea_username=stable_user_name(user_id),
                email=stable_user_email(user_id, summary.get("email")),
                next_path=next_path,
            )
            post_url = f"{endpoint.url_for(project_id).rstrip('/')}/_panel_sso"
        except PermissionError:
            return api_fail(
                message="Account is unavailable",
                code="ACCOUNT_UNAVAILABLE",
                http_status=403,
            )
        except (KeyError, RuntimeError, ValueError):
            return api_fail(message="Gitea SSO is not configured", code="SSO_NOT_CONFIGURED", http_status=503)
        return api_success(data={
            "ticket": ticket,
            "post_url": post_url,
            "expires_in": TICKET_TTL_SECONDS,
        })

    def api_rotate_sso_secret(self, request):
        """轮换 SSO 票据签名密钥（需显式确认；旧会话随之失效）。"""
        import secrets

        normalized = load_request(request)
        try:
            user_id = int(normalized.user_id or 0)
        except (TypeError, ValueError):
            user_id = 0
        payload = normalized.data_dict()
        if user_id <= 0:
            return api_fail(message="Authentication required", code="AUTHENTICATION_REQUIRED", http_status=401)
        if payload != {"confirm": "ROTATE"}:
            return api_fail(message="Explicit rotation confirmation is required", code="INVALID_REQUEST", http_status=400)
        namespace = str(self.get_setting("sso_secret_namespace", "sso") or "sso")
        key = str(self.get_setting("sso_secret_key", "ticket-signing-key") or "")
        try:
            self.host_store_secret(
                namespace,
                key,
                secrets.token_urlsafe(48),
                metadata={"purpose": "gitea_sso_ticket_signing"},
            )
            self.write_audit(
                user_id,
                "scm.gitea.sso_secret.rotate",
                "ScmGitea",
                "SSO signing secret rotated; active SSO sessions invalidated",
            )
        except (KeyError, RuntimeError, ValueError):
            return api_fail(message="SSO secret rotation failed", code="SSO_SECRET_ROTATION_FAILED", http_status=503)
        return api_success(data={"configured": True, "active_sessions_invalidated": True})

    def api_exchange_sso_ticket(self, request):
        """Gitea 侧用票据兑换 SSO 断言并写入 Host Cookie。"""
        normalized = load_request(request)
        if normalized.method != "POST" or not self._valid_sso_host(normalized.headers):
            return empty_response(status=400)
        content_type = str(normalized.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type not in {"application/json", "application/x-www-form-urlencoded"}:
            return empty_response(status=415)
        if not self._valid_sso_origin(normalized.headers.get("Origin")):
            return empty_response(status=403)
        payload = normalized.data_dict()
        if set(payload) - {"ticket"} or not str(payload.get("ticket") or ""):
            return empty_response(status=400)
        try:
            exchanged = self._sso_service().exchange_ticket(payload["ticket"])
        except (PermissionError, RuntimeError, ValueError):
            return empty_response(status=403)
        return redirect_with_host_cookie(
            location=exchanged["next_path"],
            cookie_name="__Host-sm-gitea-sso",
            cookie_value=exchanged["assertion"],
            max_age=exchanged["expires_in"],
        )

    def api_authenticate_gitea_ui(self, request):
        """Gitea UI 反向认证：校验 SSO Cookie 并返回 WEBAUTH 头。"""
        from http.cookies import CookieError, SimpleCookie

        normalized = load_request(request)
        if normalized.method != "GET" or not self._valid_sso_host(normalized.headers):
            return empty_response(status=401)
        cookie = SimpleCookie()
        try:
            cookie.load(str(normalized.headers.get("Cookie") or ""))
            assertion = cookie["__Host-sm-gitea-sso"].value
        except (CookieError, KeyError):
            return empty_response(status=401)
        try:
            identity = self._sso_service().resolve_assertion(assertion)
            summary = self.host_get_user_account_status(int(identity["user_id"]))
        except (KeyError, PermissionError, RuntimeError, ValueError):
            return self._expired_sso_cookie_response()
        if not summary or summary.get("is_active") is False:
            return self._expired_sso_cookie_response()
        return empty_response(status=204, headers={
            "X-WEBAUTH-USER": str(identity["gitea_username"]),
            "X-WEBAUTH-EMAIL": str(summary.get("email") or identity["email"]),
        })

    def api_logout_gitea_ui(self, request):
        """Gitea UI 登出：吊销 Cookie 对应的 SSO 会话。"""
        from http.cookies import CookieError, SimpleCookie

        normalized = load_request(request)
        if normalized.method != "POST" or not self._valid_sso_host(normalized.headers):
            return empty_response(status=204)
        cookie = SimpleCookie()
        try:
            cookie.load(str(normalized.headers.get("Cookie") or ""))
            assertion = cookie["__Host-sm-gitea-sso"].value
            self._sso_service().revoke_assertion_sessions(assertion)
        except (CookieError, KeyError, PermissionError, RuntimeError, ValueError):
            pass
        return empty_response(status=204)

    def _valid_sso_host(self, headers) -> bool:
        """校验请求 Host 与配置的公网地址一致。"""
        from urllib.parse import urlsplit

        expected = urlsplit(str(self.get_setting("public_url", "") or "")).netloc.lower()
        actual = str(headers.get("Host") or "").strip().lower()
        return bool(expected and actual == expected)

    def _valid_sso_origin(self, origin) -> bool:
        """校验 Origin 与面板公网地址的规范源一致。"""
        from urllib.parse import urlsplit
        from .services.external_url import normalized_origin, require_public_url_scheme

        configured = str(self.get_setting("panel_public_url", "") or "")
        parsed = urlsplit(configured)
        try:
            require_public_url_scheme(parsed, field="Panel public URL")
            if (
                not parsed.netloc
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
            ):
                return False
            expected = normalized_origin(parsed)
        except ValueError:
            return False
        return bool(expected and str(origin or "").rstrip("/") == expected)

    @staticmethod
    def _expired_sso_cookie_response():
        """返回清除 SSO Cookie 的 401 响应。"""
        return empty_response(status=401, headers={
            "Set-Cookie": "__Host-sm-gitea-sso=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax",
        })


Plugin = ScmGiteaPlugin
plugin = ScmGiteaPlugin()

__all__ = ["Plugin", "ScmGiteaPlugin", "plugin"]
